use std::fs;
use std::path::PathBuf;
use std::process::Command;

use crate::capabilities::{CAPABILITIES, CapabilityDef, Precision};
use crate::flatpak::{BackendError, read_portal_camera_permission, user_overrides_dir};
use crate::grants::{GrantResolution, detect_flatpak_version, resolve_grant};

/// Exact, reviewable plan for a `flatpak override --user` write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverridePlan {
    pub app_id: String,
    pub capability_id: &'static str,
    pub capability_name: &'static str,
    pub enable: bool,
    pub precision: Precision,
    pub also_grants: &'static [&'static str],
    /// Arguments passed to `flatpak` (starting with `"override"`, `"--user"`, ...).
    pub args: Vec<String>,
    /// Optional `flatpak permission-set ...` arguments for portal-backed capabilities (e.g. camera).
    pub portal_args: Option<Vec<String>>,
    /// Exact CLI command rendered for the user before applying.
    pub command_display: String,
    /// Note when revoking `--device=all` also affects sibling device capabilities.
    pub shared_flag_note: Option<String>,
    /// Explanation of a version-aware grant choice (why this flag, or why it fell back).
    pub version_note: Option<String>,
}

/// Snapshot of `~/.local/share/flatpak/overrides/<appid>` taken right before a write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideSnapshot {
    pub app_id: String,
    pub path: PathBuf,
    pub previous_content: Option<String>,
    pub previous_portal_camera: Option<String>,
    pub restore_portal_camera: bool,
}

fn negate_flag(flag: &str) -> String {
    if let Some(rest) = flag.strip_prefix("--") {
        format!("--no{rest}")
    } else {
        flag.to_string()
    }
}

fn build_override_plan(
    app_id: &str,
    cap: &'static CapabilityDef,
    enable: bool,
    flags: Vec<String>,
    precision: Precision,
    also_grants: &'static [&'static str],
    version_note: Option<String>,
) -> OverridePlan {
    let shared_flag_note = if !enable && flags.iter().any(|f| f == "--nodevice=all") {
        Some(
            "Note: `--nodevice=all` revokes shared device access used by Gamepads / controllers, Camera, and USB / serial devices."
                .to_string(),
        )
    } else {
        None
    };

    let mut args = vec!["override".to_string(), "--user".to_string()];
    args.extend(flags);
    args.push(app_id.to_string());

    let portal_args = if cap.id == "camera" {
        Some(vec![
            "permission-set".to_string(),
            "devices".to_string(),
            "camera".to_string(),
            app_id.to_string(),
            if enable { "yes" } else { "no" }.to_string(),
        ])
    } else {
        None
    };

    let command_display = match &portal_args {
        Some(p_args) => format!("flatpak {} && flatpak {}", args.join(" "), p_args.join(" ")),
        None => format!("flatpak {}", args.join(" ")),
    };

    OverridePlan {
        app_id: app_id.to_string(),
        capability_id: cap.id,
        capability_name: cap.name,
        enable,
        precision,
        also_grants,
        args,
        portal_args,
        command_display,
        shared_flag_note,
        version_note,
    }
}

/// Build an exact, coarse (always-supported) `OverridePlan` for a capability toggle.
///
/// This keeps the historical `--device=all` behaviour. Prefer
/// [`plan_capability_grant_minimal`] when granting.
pub fn plan_capability_toggle(
    app_id: &str,
    capability_id: &str,
    enable: bool,
) -> Result<OverridePlan, String> {
    let Some(cap) = CAPABILITIES.iter().find(|c| c.id == capability_id) else {
        return Err(format!("Unknown capability id: {capability_id}"));
    };

    let flags: Vec<String> = if enable {
        cap.override_flags
            .iter()
            .map(|f| (*f).to_string())
            .collect()
    } else {
        cap.override_flags.iter().map(|f| negate_flag(f)).collect()
    };

    Ok(build_override_plan(
        app_id,
        cap,
        enable,
        flags,
        cap.precision,
        cap.also_grants,
        None,
    ))
}

/// Build a *minimal* grant plan, choosing the narrowest flag that the installed
/// Flatpak version understands. This is the version-aware path that avoids
/// `--device=all` on modern Flatpak.
pub fn plan_capability_grant_minimal(
    app_id: &str,
    capability_id: &str,
) -> Result<(OverridePlan, GrantResolution), String> {
    let Some(cap) = CAPABILITIES.iter().find(|c| c.id == capability_id) else {
        return Err(format!("Unknown capability id: {capability_id}"));
    };

    let resolution = resolve_grant(cap, detect_flatpak_version());
    let flags: Vec<String> = resolution
        .flags()
        .iter()
        .map(|flag| (*flag).to_string())
        .collect();
    let plan = build_override_plan(
        app_id,
        cap,
        true,
        flags,
        resolution.option.precision,
        resolution.option.also_grants,
        Some(resolution.note.clone()),
    );
    Ok((plan, resolution))
}

/// Snapshot the user override file for `app_id` before modifying it.
pub fn snapshot_override_file(app_id: &str) -> Result<OverrideSnapshot, BackendError> {
    let dir = user_overrides_dir().ok_or_else(|| {
        BackendError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "Could not determine user overrides directory",
        ))
    })?;
    let path = dir.join(app_id);
    let previous_content = match fs::read_to_string(&path) {
        Ok(content) => Some(content),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(BackendError::Io(err)),
    };
    Ok(OverrideSnapshot {
        app_id: app_id.to_string(),
        path,
        previous_content,
        previous_portal_camera: None,
        restore_portal_camera: false,
    })
}

/// Snapshot the existing override file, then run `flatpak override --user ...`.
pub fn apply_override_plan(plan: &OverridePlan) -> Result<OverrideSnapshot, BackendError> {
    let mut snapshot = snapshot_override_file(&plan.app_id)?;
    if plan.portal_args.is_some() {
        snapshot.previous_portal_camera = read_portal_camera_permission(&plan.app_id);
        snapshot.restore_portal_camera = true;
    }
    let output = Command::new("flatpak").args(&plan.args).output()?;
    if !output.status.success() {
        return Err(BackendError::CommandFailed {
            command: plan.command_display.clone(),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    if let Some(p_args) = &plan.portal_args {
        let p_output = Command::new("flatpak").args(p_args).output()?;
        if !p_output.status.success() {
            return Err(BackendError::CommandFailed {
                command: format!("flatpak {}", p_args.join(" ")),
                message: String::from_utf8_lossy(&p_output.stderr).trim().to_string(),
            });
        }
    }
    Ok(snapshot)
}

/// Restore the override file to the exact state captured in `snapshot`.
pub fn restore_override_snapshot(snapshot: &OverrideSnapshot) -> Result<(), BackendError> {
    match &snapshot.previous_content {
        Some(content) => {
            if let Some(parent) = snapshot.path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&snapshot.path, content)?;
        }
        None => match fs::remove_file(&snapshot.path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(BackendError::Io(err)),
        },
    }
    if snapshot.restore_portal_camera {
        match &snapshot.previous_portal_camera {
            Some(perm) => {
                let _ = Command::new("flatpak")
                    .args([
                        "permission-set",
                        "devices",
                        "camera",
                        &snapshot.app_id,
                        perm,
                    ])
                    .output();
            }
            None => {
                let _ = Command::new("flatpak")
                    .args(["permission-remove", "devices", "camera", &snapshot.app_id])
                    .output();
            }
        }
    }
    Ok(())
}
