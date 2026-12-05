//! Multi-layer, differential sandbox diagnosis.
//!
//! A plain probe answers "is the resource visible inside the sandbox?". This
//! module answers the more useful question: *which layer is actually blocking,
//! and will the proposed grant even fix it?* It walks the stack
//! host -> udev -> host access -> sandbox -> app/library and returns a verdict
//! that can say "no grant will help" instead of pretending.

use std::fs::File;
use std::path::{Path, PathBuf};

use crate::aur::probe_aur_capability;
use crate::capabilities::{CapabilityDef, capability};
use crate::grants::{GrantResolution, detect_flatpak_version, resolve_grant};
use crate::probe::{ProbeReport, ProbeVerdict, probe_capability, probe_host};
use crate::BackendKind;

/// Status of one layer in the diagnosis stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerStatus {
    Ok,
    Blocked,
    Caution,
    Unknown,
    NotApplicable,
}

impl LayerStatus {
    pub const fn label(self) -> &'static str {
        match self {
            LayerStatus::Ok => "OK",
            LayerStatus::Blocked => "BLOCKED",
            LayerStatus::Caution => "CAUTION",
            LayerStatus::Unknown => "UNKNOWN",
            LayerStatus::NotApplicable => "N/A",
        }
    }
}

/// One layer's finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerFinding {
    pub layer: &'static str,
    pub status: LayerStatus,
    pub detail: String,
}

/// The overall recommendation from a diagnosis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The blocking layer is the sandbox and a grant should fix it.
    Fixable { resolution: GrantResolution },
    /// Everything the sandbox can control is already in place.
    AlreadyAccessible,
    /// No sandbox grant can fix this (host or host-permission problem).
    NotFixable(String),
    /// We could not determine the answer (e.g. sandbox shell unavailable).
    Inconclusive(String),
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Fixable { .. } => "FIXABLE",
            Verdict::AlreadyAccessible => "ALREADY ACCESSIBLE",
            Verdict::NotFixable(_) => "NOT FIXABLE BY A GRANT",
            Verdict::Inconclusive(_) => "INCONCLUSIVE",
        }
    }
}

/// A full layered diagnosis for one capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnosis {
    pub capability_id: &'static str,
    pub capability_name: &'static str,
    pub findings: Vec<LayerFinding>,
    pub verdict: Verdict,
}

/// Map a probe verdict onto a sandbox layer status (pure helper for tests).
pub fn classify_probe_verdict(verdict: &ProbeVerdict) -> LayerStatus {
    match verdict {
        ProbeVerdict::AccessibleInSandbox(_) => LayerStatus::Ok,
        ProbeVerdict::BlockedInSandbox(_) => LayerStatus::Blocked,
        ProbeVerdict::HostMissing(_) => LayerStatus::NotApplicable,
        ProbeVerdict::SandboxShellUnavailable(_) => LayerStatus::Unknown,
    }
}

fn first_in_dir(dir: &str, prefixes: &[&str]) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut found: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            prefixes.iter().any(|p| name.starts_with(p))
        })
        .map(|entry| entry.path())
        .collect();
    found.sort();
    found.into_iter().next()
}

/// Representative host nodes we can try to open for a capability.
fn representative_host_paths(cap_id: &str) -> Vec<PathBuf> {
    match cap_id {
        "gamepads" => first_in_dir("/dev/input", &["js", "event"])
            .or_else(|| first_in_dir("/dev", &["hidraw"]))
            .into_iter()
            .collect(),
        "camera" => first_in_dir("/dev", &["video"]).into_iter().collect(),
        "usb-serial" => {
            let mut paths = Vec::new();
            if Path::new("/dev/bus/usb").is_dir() {
                paths.push(PathBuf::from("/dev/bus/usb"));
            }
            if let Some(tty) = first_in_dir("/dev", &["ttyUSB", "ttyACM"]) {
                paths.push(tty);
            }
            paths
        }
        "microphone" => {
            let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default();
            ["pulse/native", "pipewire-0"]
                .iter()
                .map(|name| Path::new(&runtime).join(name))
                .filter(|p| p.exists())
                .collect()
        }
        "files-home" => std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| p.exists())
            .into_iter()
            .collect(),
        "files-host" => vec![PathBuf::from("/etc")],
        _ => Vec::new(),
    }
}

/// Try to open the host nodes to learn whether the *current user* can use them.
fn check_host_readable(paths: &[PathBuf]) -> (LayerStatus, String) {
    let existing: Vec<&PathBuf> = paths.iter().filter(|p| p.exists()).collect();
    if existing.is_empty() {
        return (
            LayerStatus::NotApplicable,
            "No host node to test (the host layer already reports it missing).".to_string(),
        );
    }
    for path in existing {
        match File::open(path) {
            Ok(_) => {
                return (
                    LayerStatus::Ok,
                    format!("Your user can open {}.", path.display()),
                )
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                return (
                    LayerStatus::Blocked,
                    format!(
                        "Permission denied opening {} (check group membership or udev rules).",
                        path.display()
                    ),
                )
            }
            Err(_) => continue,
        }
    }
    (
        LayerStatus::Unknown,
        "Could not confirm host readability for the available node(s).".to_string(),
    )
}

fn udev_layer() -> LayerFinding {
    let data = Path::new("/run/udev/data");
    let udev = Path::new("/run/udev");
    let (status, detail) = if data.is_dir() {
        (
            LayerStatus::Ok,
            "/run/udev/data present on host.".to_string(),
        )
    } else if udev.is_dir() {
        (
            LayerStatus::Caution,
            "/run/udev present but /run/udev/data is missing; udev-aware apps may fail to identify devices."
                .to_string(),
        )
    } else {
        (
            LayerStatus::Caution,
            "/run/udev not present; udev-aware apps (e.g. the Chromium gamepad API) may fail even when /dev/input is visible."
                .to_string(),
        )
    };
    LayerFinding {
        layer: "udev",
        status,
        detail,
    }
}

fn library_layer(cap_id: &str) -> LayerFinding {
    match cap_id {
        "gamepads" | "usb-serial" | "camera" => LayerFinding {
            layer: "app/library",
            status: LayerStatus::Caution,
            detail: "An open grant can still not guarantee hotplug: apps that use libudev may not see devices plugged in after launch. SDL/libmanette fall back to /dev + /sys. Connect the device first, then restart the app."
                .to_string(),
        },
        _ => LayerFinding {
            layer: "app/library",
            status: LayerStatus::NotApplicable,
            detail: "No device/hotplug layer for this capability.".to_string(),
        },
    }
}

fn probe_for(backend: BackendKind, app_id: &str, cap: &CapabilityDef) -> ProbeReport {
    match backend {
        BackendKind::Flatpak => probe_capability(app_id, cap.id),
        BackendKind::Aur => probe_aur_capability(app_id, cap.id),
    }
}

/// Diagnose one capability across every layer. Returns `None` for an unknown id.
pub fn diagnose_capability(
    backend: BackendKind,
    app_id: &str,
    cap_id: &str,
) -> Option<Diagnosis> {
    let cap = capability(cap_id)?;
    let mut findings = Vec::new();

    // 1. Host: does the resource exist at all?
    let (host_present, host_detail) = probe_host(cap.id);
    findings.push(LayerFinding {
        layer: "host",
        status: if host_present {
            LayerStatus::Ok
        } else {
            LayerStatus::Blocked
        },
        detail: host_detail.clone(),
    });

    // 2. Udev: needed by device-aware apps.
    if matches!(cap.id, "gamepads" | "usb-serial" | "camera") {
        findings.push(udev_layer());
    } else {
        findings.push(LayerFinding {
            layer: "udev",
            status: LayerStatus::NotApplicable,
            detail: "Udev does not affect this capability.".to_string(),
        });
    }

    // 3. Host access: can *this user* read the node (groups/ownership)?
    let paths = representative_host_paths(cap.id);
    let (host_access_status, host_access_detail) = check_host_readable(&paths);
    findings.push(LayerFinding {
        layer: "host-access",
        status: host_access_status,
        detail: host_access_detail,
    });

    // 4. Sandbox: is it visible inside the sandbox?
    let report = probe_for(backend, app_id, cap);
    findings.push(LayerFinding {
        layer: "sandbox",
        status: classify_probe_verdict(&report.verdict),
        detail: report.sandbox_detail.clone(),
    });

    // 5. App/library: honest caveat about container hotplug.
    findings.push(library_layer(cap.id));

    // Verdict: be explicit about whether a grant can help.
    let resolution = resolve_grant(cap, detect_flatpak_version());
    let verdict = if !host_present {
        Verdict::NotFixable(format!(
            "{} is absent on the host; no sandbox grant can create it.",
            cap.name
        ))
    } else if host_access_status == LayerStatus::Blocked {
        Verdict::NotFixable(
            "Your user cannot read the host resource. Fix ownership, group membership, or a udev rule before granting anything inside the sandbox."
                .to_string(),
        )
    } else {
        match report.verdict {
            ProbeVerdict::BlockedInSandbox(_) => Verdict::Fixable { resolution },
            ProbeVerdict::AccessibleInSandbox(_) => Verdict::AlreadyAccessible,
            ProbeVerdict::SandboxShellUnavailable(_) => Verdict::Inconclusive(
                "Could not open a shell inside the sandbox; run the probe manually or install the app's SDK/--devel."
                    .to_string(),
            ),
            ProbeVerdict::HostMissing(_) => Verdict::NotFixable(host_detail),
        }
    };

    Some(Diagnosis {
        capability_id: cap.id,
        capability_name: cap.name,
        findings,
        verdict,
    })
}

/// Diagnose every capability for an app, skipping unknown ids.
pub fn diagnose_all(backend: BackendKind, app_id: &str) -> Vec<Diagnosis> {
    crate::capabilities::CAPABILITIES
        .iter()
        .filter_map(|cap| diagnose_capability(backend, app_id, cap.id))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_verdicts_map_to_layer_status() {
        assert_eq!(
            classify_probe_verdict(&ProbeVerdict::AccessibleInSandbox("x".into())),
            LayerStatus::Ok
        );
        assert_eq!(
            classify_probe_verdict(&ProbeVerdict::BlockedInSandbox("x".into())),
            LayerStatus::Blocked
        );
        assert_eq!(
            classify_probe_verdict(&ProbeVerdict::HostMissing("x".into())),
            LayerStatus::NotApplicable
        );
        assert_eq!(
            classify_probe_verdict(&ProbeVerdict::SandboxShellUnavailable("x".into())),
            LayerStatus::Unknown
        );
    }

    #[test]
    fn readable_temp_file_reports_ok_and_missing_reports_not_applicable() {
        let path = std::env::temp_dir().join(format!(
            "appcaps_diag_readable_{}",
            std::process::id()
        ));
        std::fs::write(&path, b"x").unwrap();
        let (status, _) = check_host_readable(std::slice::from_ref(&path));
        assert_eq!(status, LayerStatus::Ok);
        let _ = std::fs::remove_file(&path);

        let missing = std::env::temp_dir().join("appcaps_definitely_missing_node_xyz");
        let (status, _) = check_host_readable(&[missing]);
        assert_eq!(status, LayerStatus::NotApplicable);
    }

    #[test]
    fn files_host_has_a_representative_path() {
        let paths = representative_host_paths("files-host");
        assert!(paths.iter().any(|p| p == Path::new("/etc")));
    }
}
