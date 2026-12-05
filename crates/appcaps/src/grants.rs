//! Version-aware minimal-grant resolution.
//!
//! This is the part of PermiShield that separates it from a plain permission
//! editor: it does not hard-code `--device=all`. It reads the installed Flatpak
//! version, then picks the *narrowest* grant that version actually understands,
//! and tells the truth when it has to fall back to a coarse flag.

use std::process::Command;

use crate::capabilities::{CapabilityDef, FlatpakVersion, GrantOption};

/// The outcome of resolving the smallest working grant for a capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantResolution {
    pub capability_id: &'static str,
    /// The chosen option (narrowest available on this Flatpak, or the fallback).
    pub option: &'static GrantOption,
    /// Detected Flatpak version, if `flatpak --version` was available.
    pub flatpak_version: Option<FlatpakVersion>,
    /// True when a narrower option existed but the installed Flatpak is too old.
    pub fallback: bool,
    /// Human-readable explanation of the choice / fallback.
    pub note: String,
}

impl GrantResolution {
    /// Exact flags that would be applied for this grant.
    pub fn flags(&self) -> &'static [&'static str] {
        self.option.flags
    }
}

/// Parse a version out of text such as `"Flatpak 1.18.4"` or `"v1.15.6"`.
///
/// Returns `None` when no `major.minor[.patch]` token is present.
pub fn parse_flatpak_version(text: &str) -> Option<FlatpakVersion> {
    for token in text.split_whitespace() {
        let cleaned = token.trim_start_matches('v');
        // Ignore trailing punctuation like `)` or `,`.
        let cleaned = cleaned.trim_end_matches(|c: char| !c.is_ascii_digit());
        let mut parts = cleaned.split('.');
        let (Some(major_str), Some(minor_str)) = (parts.next(), parts.next()) else {
            continue;
        };
        let (Ok(major), Ok(minor)) = (major_str.parse::<u32>(), minor_str.parse::<u32>()) else {
            continue;
        };
        let patch = parts
            .next()
            .and_then(|p| p.parse::<u32>().ok())
            .unwrap_or(0);
        return Some(FlatpakVersion::new(major, minor, patch));
    }
    None
}

/// Detect the installed Flatpak version via `flatpak --version`.
pub fn detect_flatpak_version() -> Option<FlatpakVersion> {
    let output = Command::new("flatpak").arg("--version").output().ok()?;
    if !output.status.success() {
        return None;
    }
    parse_flatpak_version(&String::from_utf8_lossy(&output.stdout))
}

fn option_available(option: &GrantOption, version: Option<FlatpakVersion>) -> bool {
    match option.min_flatpak {
        None => true,
        Some(min) => version.map(|v| v >= min).unwrap_or(false),
    }
}

/// Pick the narrowest grant that works on `version`.
///
/// `options` is ordered narrowest-first, so we take the first eligible one.
/// If the version is unknown, the safe broadest by-version path is used.
pub fn resolve_grant(cap: &CapabilityDef, version: Option<FlatpakVersion>) -> GrantResolution {
    let options = cap.minimal_grants;
    debug_assert!(!options.is_empty(), "capability must define a grant option");

    let mut chosen_index: Option<usize> = None;
    let mut skipped_index: Option<usize> = None;
    for (index, option) in options.iter().enumerate() {
        if option_available(option, version) {
            chosen_index = Some(index);
            break;
        }
        if skipped_index.is_none() {
            skipped_index = Some(index);
        }
    }

    // Fall back to the broadest option if nothing matched (e.g. unknown version).
    let chosen_index = chosen_index.unwrap_or(options.len() - 1);
    let option = &options[chosen_index];
    let fallback = chosen_index > 0;

    let note = if let Some(skipped) = skipped_index.map(|i| &options[i]) {
        let needs = skipped
            .min_flatpak
            .map(|v| v.to_string())
            .unwrap_or_else(|| "a newer Flatpak".to_string());
        match version {
            Some(v) => format!(
                "Narrower grant `{}` needs Flatpak >= {needs}; detected {v}, using `{}` instead.",
                skipped.label, option.label
            ),
            None => format!(
                "Could not detect the Flatpak version; the narrow `{}` grant needs >= {needs}, so using `{}` instead.",
                skipped.label, option.label
            ),
        }
    } else {
        let version_text = version
            .map(|v| format!("Flatpak {v}"))
            .unwrap_or_else(|| "this system".to_string());
        format!(
            "Smallest grant that works on {version_text}: {}.",
            option.label
        )
    };

    GrantResolution {
        capability_id: cap.id,
        option,
        flatpak_version: version,
        fallback,
        note,
    }
}

/// Resolve a capability by id, or `None` if the id is unknown.
pub fn resolve_capability(
    capability_id: &str,
    version: Option<FlatpakVersion>,
) -> Option<GrantResolution> {
    crate::capabilities::capability(capability_id).map(|cap| resolve_grant(cap, version))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::Precision;

    #[test]
    fn parses_flatpak_version_strings() {
        assert_eq!(
            parse_flatpak_version("Flatpak 1.18.4"),
            Some(FlatpakVersion::new(1, 18, 4))
        );
        assert_eq!(
            parse_flatpak_version("v1.15.6 (something)"),
            Some(FlatpakVersion::new(1, 15, 6))
        );
        assert_eq!(
            parse_flatpak_version("Flatpak 1.16"),
            Some(FlatpakVersion::new(1, 16, 0))
        );
        assert_eq!(parse_flatpak_version("no version here"), None);
    }

    #[test]
    fn modern_flatpak_gets_narrow_input_grant() {
        let cap = crate::capabilities::capability("gamepads").unwrap();
        let res = resolve_grant(cap, Some(FlatpakVersion::new(1, 18, 4)));
        assert_eq!(res.flags(), &["--device=input"]);
        assert_eq!(res.option.precision, Precision::Fine);
        assert!(!res.fallback);
    }

    #[test]
    fn old_flatpak_falls_back_to_all_devices() {
        let cap = crate::capabilities::capability("gamepads").unwrap();
        let res = resolve_grant(cap, Some(FlatpakVersion::new(1, 14, 0)));
        assert_eq!(res.flags(), &["--device=all"]);
        assert!(res.fallback);
        assert!(res.note.contains("1.15.6"));
    }

    #[test]
    fn usb_uses_narrow_usb_grant_only_on_supported_versions() {
        let cap = crate::capabilities::capability("usb-serial").unwrap();
        let modern = resolve_grant(cap, Some(FlatpakVersion::new(1, 18, 4)));
        assert_eq!(modern.flags(), &["--device=usb"]);
        assert!(!modern.fallback);

        let old = resolve_grant(cap, Some(FlatpakVersion::new(1, 15, 0)));
        assert_eq!(old.flags(), &["--device=all", "--filesystem=/dev/bus/usb"]);
        assert!(old.fallback);
    }

    #[test]
    fn single_option_capabilities_never_fall_back() {
        let cap = crate::capabilities::capability("microphone").unwrap();
        let res = resolve_grant(cap, Some(FlatpakVersion::new(1, 0, 0)));
        assert_eq!(res.flags(), &["--socket=pulseaudio"]);
        assert!(!res.fallback);
        assert!(res.note.contains("Smallest grant"));
    }
}
