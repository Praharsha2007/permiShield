use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::capabilities::CAPABILITIES;

/// Result of probing the host first and then the live Flatpak sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeVerdict {
    /// The resource is not present or readable on the host itself.
    HostMissing(String),
    /// The resource is present on the host and visible inside the sandbox.
    AccessibleInSandbox(String),
    /// The resource is present on the host, but blocked/absent inside the sandbox.
    BlockedInSandbox(String),
    /// The sandbox refused to spawn `sh` (e.g. missing `--devel` SDK or restricted runtime).
    SandboxShellUnavailable(String),
}

/// Detailed report for a capability probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    pub capability_id: &'static str,
    pub host_detail: String,
    pub sandbox_detail: String,
    pub command_run: String,
    pub verdict: ProbeVerdict,
}

#[derive(Debug, Clone, Copy)]
struct ProbeSpec {
    capability_id: &'static str,
    sandbox_sh: &'static str,
}

const PROBE_SPECS: &[ProbeSpec] = &[
    ProbeSpec {
        capability_id: "gamepads",
        sandbox_sh: "ls /dev/input 2>/dev/null; ls /dev/hidraw* 2>/dev/null",
    },
    ProbeSpec {
        capability_id: "microphone",
        sandbox_sh: "ls \"${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/pulse/native\" 2>/dev/null",
    },
    ProbeSpec {
        capability_id: "camera",
        sandbox_sh: "ls /dev/video* 2>/dev/null",
    },
    ProbeSpec {
        capability_id: "usb-serial",
        sandbox_sh: "ls /dev/bus/usb 2>/dev/null; ls /dev/ttyUSB* /dev/ttyACM* 2>/dev/null",
    },
    ProbeSpec {
        capability_id: "files-home",
        sandbox_sh: "ls \"$HOME\" 2>/dev/null | head -n 5",
    },
    ProbeSpec {
        capability_id: "files-host",
        sandbox_sh: "ls /run/host/etc 2>/dev/null | head -n 5",
    },
];

/// Return the read-only shell command used to probe a capability inside a sandbox.
pub fn sandbox_shell_for(capability_id: &str) -> Option<&'static str> {
    PROBE_SPECS
        .iter()
        .find(|s| s.capability_id == capability_id)
        .map(|s| s.sandbox_sh)
}

fn list_matching_entries(dir: &str, prefixes: &[&str]) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if prefixes.is_empty() || prefixes.iter().any(|p| name.starts_with(p)) {
            found.push(format!("{dir}/{name}"));
        }
    }
    found.sort();
    found
}

/// Probe the host first to verify whether the capability's underlying resource even exists.
pub fn probe_host(capability_id: &str) -> (bool, String) {
    match capability_id {
        "gamepads" => {
            let input = list_matching_entries("/dev/input", &["js", "event"]);
            let hidraw = list_matching_entries("/dev", &["hidraw"]);
            if input.is_empty() && hidraw.is_empty() {
                (
                    false,
                    "No /dev/input/js*, /dev/input/event*, or /dev/hidraw* found on host."
                        .to_string(),
                )
            } else {
                (
                    true,
                    format!(
                        "Host has {} input device(s) and {} hidraw node(s).",
                        input.len(),
                        hidraw.len()
                    ),
                )
            }
        }
        "microphone" => {
            let runtime_dir = env::var("XDG_RUNTIME_DIR").unwrap_or_default();
            let pulse = Path::new(&runtime_dir).join("pulse/native");
            let pipewire = Path::new(&runtime_dir).join("pipewire-0");
            if pulse.exists() || pipewire.exists() {
                (
                    true,
                    "Host audio socket present in XDG_RUNTIME_DIR.".to_string(),
                )
            } else {
                (
                    false,
                    "No PulseAudio or PipeWire socket found in XDG_RUNTIME_DIR on host."
                        .to_string(),
                )
            }
        }
        "camera" => {
            let videos = list_matching_entries("/dev", &["video"]);
            if videos.is_empty() {
                (false, "No /dev/video* devices found on host.".to_string())
            } else {
                (
                    true,
                    format!("Host has {} ({}).", videos.len(), videos.join(", ")),
                )
            }
        }
        "usb-serial" => {
            let has_usb = Path::new("/dev/bus/usb").exists();
            let serial = list_matching_entries("/dev", &["ttyUSB", "ttyACM"]);
            if !has_usb && serial.is_empty() {
                (
                    false,
                    "No /dev/bus/usb or /dev/ttyUSB*/ttyACM* found on host.".to_string(),
                )
            } else {
                (
                    true,
                    format!(
                        "Host /dev/bus/usb: {}, serial nodes: {}.",
                        if has_usb { "present" } else { "absent" },
                        serial.len()
                    ),
                )
            }
        }
        "files-home" => match env::var_os("HOME") {
            Some(home) if Path::new(&home).is_dir() => (
                true,
                format!("Host HOME directory exists ({}).", home.to_string_lossy()),
            ),
            _ => (false, "Host HOME directory is not available.".to_string()),
        },
        "files-host" => {
            if Path::new("/etc").is_dir() {
                (true, "Host /etc directory is present.".to_string())
            } else {
                (false, "Host /etc directory is not accessible.".to_string())
            }
        }
        _ => (false, format!("Unknown capability id: {capability_id}")),
    }
}

/// Evaluate the sandbox shell output into a `ProbeVerdict` (pure helper for unit tests).
pub fn classify_sandbox_output(
    capability_id: &str,
    host_present: bool,
    host_detail: String,
    exit_success: bool,
    stdout: &str,
    stderr: &str,
    command_run: String,
) -> ProbeReport {
    if !host_present {
        return ProbeReport {
            capability_id: CAPABILITIES
                .iter()
                .find(|c| c.id == capability_id)
                .map(|c| c.id)
                .unwrap_or("unknown"),
            host_detail: host_detail.clone(),
            sandbox_detail: "Skipped sandbox probe because resource is missing on host."
                .to_string(),
            command_run,
            verdict: ProbeVerdict::HostMissing(host_detail),
        };
    }

    let out_trimmed = stdout.trim();
    let err_trimmed = stderr.trim();
    let cap_id = CAPABILITIES
        .iter()
        .find(|c| c.id == capability_id)
        .map(|c| c.id)
        .unwrap_or("unknown");

    // `flatpak run` itself failing (e.g., missing SDK for `--devel`, or app refuses `sh`)
    if !exit_success && out_trimmed.is_empty() && !err_trimmed.is_empty() {
        return ProbeReport {
            capability_id: cap_id,
            host_detail,
            sandbox_detail: err_trimmed.to_string(),
            command_run,
            verdict: ProbeVerdict::SandboxShellUnavailable(format!(
                "Sandbox shell could not run: {err_trimmed}"
            )),
        };
    }

    if out_trimmed.is_empty() {
        let msg = match capability_id {
            "gamepads" => "`/dev/input` / `/dev/hidraw*` not present inside the sandbox.",
            "microphone" => "PulseAudio socket not present inside the sandbox.",
            "camera" => "`/dev/video*` not present inside the sandbox.",
            "usb-serial" => "`/dev/bus/usb` and serial nodes not present inside the sandbox.",
            "files-home" => "Home directory entries not visible inside the sandbox.",
            "files-host" => "Host filesystem (`/run/host/etc`) not visible inside the sandbox.",
            _ => "Resource not visible inside the sandbox.",
        };
        ProbeReport {
            capability_id: cap_id,
            host_detail,
            sandbox_detail: msg.to_string(),
            command_run,
            verdict: ProbeVerdict::BlockedInSandbox(msg.to_string()),
        }
    } else {
        ProbeReport {
            capability_id: cap_id,
            host_detail,
            sandbox_detail: out_trimmed.to_string(),
            command_run,
            verdict: ProbeVerdict::AccessibleInSandbox(
                "Resource is visible inside the sandbox.".to_string(),
            ),
        }
    }
}

/// Probe a single capability for `app_id`: host first, then inside the live sandbox.
pub fn probe_capability(app_id: &str, capability_id: &str) -> ProbeReport {
    let Some(spec) = PROBE_SPECS
        .iter()
        .find(|s| s.capability_id == capability_id)
    else {
        return ProbeReport {
            capability_id: "unknown",
            host_detail: format!("Unknown capability: {capability_id}"),
            sandbox_detail: String::new(),
            command_run: String::new(),
            verdict: ProbeVerdict::HostMissing(format!("Unknown capability: {capability_id}")),
        };
    };

    let (host_present, host_detail) = probe_host(capability_id);
    let command_run = format!(
        "flatpak run --command=sh --devel {} -c '{}'",
        app_id, spec.sandbox_sh
    );

    if !host_present {
        return classify_sandbox_output(
            capability_id,
            false,
            host_detail,
            false,
            "",
            "",
            command_run,
        );
    }

    match Command::new("flatpak")
        .args([
            "run",
            "--command=sh",
            "--devel",
            app_id,
            "-c",
            spec.sandbox_sh,
        ])
        .output()
    {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            classify_sandbox_output(
                capability_id,
                true,
                host_detail,
                output.status.success(),
                &stdout,
                &stderr,
                command_run,
            )
        }
        Err(err) => ProbeReport {
            capability_id: spec.capability_id,
            host_detail,
            sandbox_detail: err.to_string(),
            command_run,
            verdict: ProbeVerdict::SandboxShellUnavailable(format!(
                "Failed to spawn `flatpak run`: {err}"
            )),
        },
    }
}
