use std::collections::BTreeMap;
use std::env;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::capabilities::{CAPABILITIES, Precision};
use crate::diff::{AppAudit, CapabilityState, CapabilityStatus, RawOrigin, RawPermission};
use crate::flatpak::BackendError;
use crate::keyfile::Keyfile;
use crate::probe::{ProbeReport, ProbeVerdict, classify_sandbox_output, probe_host, sandbox_shell_for};

/// Metadata for an installed AUR / foreign Arch package (`pacman -Qm`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AurPackage {
    pub name: String,
    pub version: String,
    pub binary: Option<PathBuf>,
}

/// Persisted `bwrap` sandbox profile for an AUR package (`~/.config/permishield/aur/<pkg>.conf`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AurProfile {
    pub package: String,
    pub enabled: bool,
    pub binary: Option<String>,
    pub capabilities: BTreeMap<String, bool>,
}

impl AurProfile {
    pub fn unsandboxed(package: &str, binary: Option<String>) -> Self {
        Self {
            package: package.to_string(),
            enabled: false,
            binary,
            capabilities: BTreeMap::new(),
        }
    }

    pub fn parse(package: &str, input: &str) -> Self {
        let kf = Keyfile::parse(input);
        let enabled = kf
            .sections
            .get("Sandbox")
            .and_then(|s| s.get("enabled"))
            .is_some_and(|v| v == "true");
        let binary = kf
            .sections
            .get("Sandbox")
            .and_then(|s| s.get("binary"))
            .cloned();
        let mut capabilities = BTreeMap::new();
        if let Some(caps) = kf.sections.get("Capabilities") {
            for (k, v) in caps {
                capabilities.insert(k.clone(), v == "true");
            }
        }
        Self {
            package: package.to_string(),
            enabled,
            binary,
            capabilities,
        }
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from("[Sandbox]\n");
        out.push_str(&format!("enabled={}\n", self.enabled));
        if let Some(bin) = &self.binary {
            out.push_str(&format!("binary={bin}\n"));
        }
        out.push_str("\n[Capabilities]\n");
        for cap in CAPABILITIES {
            let val = self.capabilities.get(cap.id).copied().unwrap_or(false);
            out.push_str(&format!("{}={val}\n", cap.id));
        }
        out
    }

    pub fn is_granted(&self, cap_id: &str) -> bool {
        if !self.enabled {
            return true; // Unsandboxed native binaries have host access.
        }
        self.capabilities.get(cap_id).copied().unwrap_or(false)
    }
}

/// Parse `pacman -Qm` stdout into `(name, version)` pairs.
pub fn parse_pacman_qm(stdout: &str) -> Vec<(String, String)> {
    stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let name = parts.next()?.to_string();
            let version = parts.next().unwrap_or("").to_string();
            Some((name, version))
        })
        .collect()
}

/// Find the primary `/usr/bin/<name>` binary owned by `pkg` via `pacman -Qlq`.
pub fn find_primary_binary(pkg: &str) -> Option<PathBuf> {
    let output = Command::new("pacman").args(["-Qlq", pkg]).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .map(str::trim)
        .filter(|p| p.starts_with("/usr/bin/") && !p.ends_with('/'))
        .map(PathBuf::from)
        .find(|p| p.is_file())
}

/// List foreign/AUR packages via `pacman -Qm`.
pub fn list_aur_packages() -> Result<Vec<AurPackage>, BackendError> {
    let output = match Command::new("pacman").arg("-Qm").output() {
        Ok(out) => out,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(BackendError::Io(err)),
    };

    // `pacman -Qm` exits 1 when there are 0 foreign packages.
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.trim().is_empty() {
            return Ok(Vec::new());
        }
        return Err(BackendError::CommandFailed {
            command: "pacman -Qm".to_string(),
            message: stderr.trim().to_string(),
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_pacman_qm(&stdout)
        .into_iter()
        .map(|(name, version)| {
            let binary = find_primary_binary(&name);
            AurPackage {
                name,
                version,
                binary,
            }
        })
        .collect())
}

pub fn aur_config_dir() -> Option<PathBuf> {
    let cfg = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(cfg.join("permishield/aur"))
}

pub fn aur_wrapper_dir() -> Option<PathBuf> {
    let home = env::var_os("HOME")?;
    Some(PathBuf::from(home).join(".local/bin"))
}

pub fn read_aur_profile(pkg: &str) -> Result<AurProfile, BackendError> {
    let Some(dir) = aur_config_dir() else {
        return Ok(AurProfile::unsandboxed(pkg, None));
    };
    let path = dir.join(format!("{pkg}.conf"));
    match fs::read_to_string(&path) {
        Ok(content) => Ok(AurProfile::parse(pkg, &content)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let bin = find_primary_binary(pkg).map(|p| p.to_string_lossy().into_owned());
            Ok(AurProfile::unsandboxed(pkg, bin))
        }
        Err(err) => Err(BackendError::Io(err)),
    }
}

/// Build the `bwrap` argument list for an `AurProfile`.
pub fn build_bwrap_args(profile: &AurProfile, target_exec: &str) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "--ro-bind".into(),
        "/usr".into(),
        "/usr".into(),
        "--ro-bind-try".into(),
        "/lib".into(),
        "/lib".into(),
        "--ro-bind-try".into(),
        "/lib64".into(),
        "/lib64".into(),
        "--ro-bind".into(),
        "/etc".into(),
        "/etc".into(),
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
        "--tmpfs".into(),
        "/tmp".into(),
        "--dev-bind-try".into(),
        "/dev/dri".into(),
        "/dev/dri".into(),
        "--die-with-parent".into(),
        "--new-session".into(),
    ];

    let home = env::var("HOME").unwrap_or_else(|_| "/home/user".to_string());
    if profile.is_granted("files-home") {
        args.extend(["--bind".into(), home.clone(), home]);
    } else {
        args.extend(["--tmpfs".into(), home]);
    }

    if profile.is_granted("files-host") {
        for host_dir in ["/mnt", "/media", "/opt", "/srv"] {
            if Path::new(host_dir).exists() {
                args.extend(["--bind-try".into(), host_dir.into(), host_dir.into()]);
            }
        }
    }

    if profile.is_granted("gamepads") {
        args.extend([
            "--dev-bind-try".into(),
            "/dev/input".into(),
            "/dev/input".into(),
        ]);
    }

    if profile.is_granted("camera") {
        args.extend([
            "--dev-bind-try".into(),
            "/dev/video0".into(),
            "/dev/video0".into(),
        ]);
    }

    if profile.is_granted("usb-serial") {
        args.extend([
            "--dev-bind-try".into(),
            "/dev/bus/usb".into(),
            "/dev/bus/usb".into(),
        ]);
    }

    if profile.is_granted("microphone") {
        if let Ok(runtime_dir) = env::var("XDG_RUNTIME_DIR") {
            let pulse = format!("{runtime_dir}/pulse");
            args.extend(["--ro-bind-try".into(), pulse.clone(), pulse]);
            let pw = format!("{runtime_dir}/pipewire-0");
            args.extend(["--ro-bind-try".into(), pw.clone(), pw]);
        }
    }

    args.push("--".into());
    args.push(target_exec.to_string());
    args
}

pub fn render_wrapper_script(profile: &AurProfile, target_exec: &str) -> String {
    let args = build_bwrap_args(profile, target_exec);
    let quoted: Vec<String> = args
        .iter()
        .map(|a| {
            if a.contains(' ') || a.is_empty() {
                format!("'{}'", a.replace('\'', "'\\''"))
            } else {
                a.clone()
            }
        })
        .collect();
    format!(
        "#!/bin/sh\n# Managed by PermiShield for AUR package {}\nexec bwrap {} \"$@\"\n",
        profile.package,
        quoted.join(" ")
    )
}

/// Audit an AUR package into the same `AppAudit` structure used by Flatpak.
pub fn inspect_aur_package(pkg: &str) -> Result<AppAudit, BackendError> {
    let profile = read_aur_profile(pkg)?;
    let capabilities = CAPABILITIES
        .iter()
        .map(|def| {
            let granted = profile.is_granted(def.id);
            let state = if !profile.enabled {
                CapabilityState::GrantedByManifest
            } else if granted {
                CapabilityState::GrantedByOverride
            } else {
                CapabilityState::DeniedByOverride
            };
            CapabilityStatus {
                def,
                declared: !profile.enabled,
                effective: granted,
                state,
            }
        })
        .collect();

    let mut raw_permissions = vec![RawPermission {
        section: "AUR".to_string(),
        key: "sandbox".to_string(),
        value: if profile.enabled {
            "bwrap (~/.local/bin wrapper)".to_string()
        } else {
            "unsandboxed (native host binary)".to_string()
        },
        origin: if profile.enabled {
            RawOrigin::Override
        } else {
            RawOrigin::Declared
        },
    }];

    if let Some(bin) = &profile.binary {
        raw_permissions.push(RawPermission {
            section: "AUR".to_string(),
            key: "binary".to_string(),
            value: bin.clone(),
            origin: RawOrigin::Declared,
        });
    }

    Ok(AppAudit {
        capabilities,
        raw_permissions,
    })
}

/// Probe an AUR package's capability (host first, then `bwrap` sandbox if enabled).
pub fn probe_aur_capability(pkg: &str, cap_id: &str) -> ProbeReport {
    let (host_present, host_detail) = probe_host(cap_id);
    let profile = read_aur_profile(pkg).unwrap_or_else(|_| AurProfile::unsandboxed(pkg, None));

    if !profile.enabled {
        let verdict = if host_present {
            ProbeVerdict::AccessibleInSandbox(
                "AUR package is unsandboxed (runs directly on host).".to_string(),
            )
        } else {
            ProbeVerdict::HostMissing(host_detail.clone())
        };
        return ProbeReport {
            capability_id: CAPABILITIES
                .iter()
                .find(|c| c.id == cap_id)
                .map(|c| c.id)
                .unwrap_or("unknown"),
            host_detail,
            sandbox_detail: "No bwrap wrapper active; package runs directly on host.".to_string(),
            command_run: "(unsandboxed native binary)".to_string(),
            verdict,
        };
    }

    let Some(sh_cmd) = sandbox_shell_for(cap_id) else {
        return ProbeReport {
            capability_id: "unknown",
            host_detail,
            sandbox_detail: String::new(),
            command_run: String::new(),
            verdict: ProbeVerdict::HostMissing(format!("Unknown capability: {cap_id}")),
        };
    };

    let bwrap_args = build_bwrap_args(&profile, "/bin/sh");
    let command_run = format!("bwrap {} -c '{}'", bwrap_args.join(" "), sh_cmd);

    if !host_present {
        return classify_sandbox_output(cap_id, false, host_detail, false, "", "", command_run);
    }

    let mut full_args = bwrap_args;
    full_args.push("-c".to_string());
    full_args.push(sh_cmd.to_string());

    match Command::new("bwrap").args(&full_args).output() {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            classify_sandbox_output(
                cap_id,
                true,
                host_detail,
                output.status.success(),
                &stdout,
                &stderr,
                command_run,
            )
        }
        Err(err) => ProbeReport {
            capability_id: CAPABILITIES
                .iter()
                .find(|c| c.id == cap_id)
                .map(|c| c.id)
                .unwrap_or("unknown"),
            host_detail,
            sandbox_detail: err.to_string(),
            command_run,
            verdict: ProbeVerdict::SandboxShellUnavailable(format!(
                "Failed to spawn `bwrap`: {err}"
            )),
        },
    }
}

/// Preview plan for toggling a capability on an AUR package via `bwrap`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AurOverridePlan {
    pub package: String,
    pub capability_id: &'static str,
    pub capability_name: &'static str,
    pub enable: bool,
    pub precision: Precision,
    pub also_grants: &'static [&'static str],
    pub profile: AurProfile,
    pub target_exec: String,
    pub command_display: String,
    pub wrapper_path: Option<PathBuf>,
}

/// Snapshot of an AUR profile + wrapper script before modification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AurSnapshot {
    pub package: String,
    pub profile_path: PathBuf,
    pub previous_profile: Option<String>,
    pub wrapper_path: Option<PathBuf>,
    pub previous_wrapper: Option<String>,
}

pub fn plan_aur_toggle(
    pkg: &str,
    cap_id: &str,
    enable: bool,
) -> Result<AurOverridePlan, String> {
    let Some(cap) = CAPABILITIES.iter().find(|c| c.id == cap_id) else {
        return Err(format!("Unknown capability id: {cap_id}"));
    };
    let mut profile = read_aur_profile(pkg).map_err(|e| e.to_string())?;
    let target_exec = profile
        .binary
        .clone()
        .or_else(|| find_primary_binary(pkg).map(|p| p.to_string_lossy().into_owned()))
        .unwrap_or_else(|| format!("/usr/bin/{pkg}"));

    profile.enabled = true;
    profile.binary = Some(target_exec.clone());
    profile.capabilities.insert(cap_id.to_string(), enable);

    let bwrap_args = build_bwrap_args(&profile, &target_exec);
    let command_display = format!("bwrap {}", bwrap_args.join(" "));
    let bin_name = Path::new(&target_exec)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(pkg);
    let wrapper_path = aur_wrapper_dir().map(|d| d.join(bin_name));

    Ok(AurOverridePlan {
        package: pkg.to_string(),
        capability_id: cap.id,
        capability_name: cap.name,
        enable,
        precision: cap.precision,
        also_grants: cap.also_grants,
        profile,
        target_exec,
        command_display,
        wrapper_path,
    })
}

pub fn apply_aur_plan(plan: &AurOverridePlan) -> Result<AurSnapshot, BackendError> {
    let dir = aur_config_dir().ok_or_else(|| {
        BackendError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "Could not determine XDG_CONFIG_HOME/HOME",
        ))
    })?;
    let profile_path = dir.join(format!("{}.conf", plan.package));
    let previous_profile = match fs::read_to_string(&profile_path) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(BackendError::Io(e)),
    };
    let previous_wrapper = match &plan.wrapper_path {
        Some(wp) => match fs::read_to_string(wp) {
            Ok(s) => Some(s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(BackendError::Io(e)),
        },
        None => None,
    };

    fs::create_dir_all(&dir)?;
    fs::write(&profile_path, plan.profile.serialize())?;

    if let Some(wp) = &plan.wrapper_path {
        if let Some(parent) = wp.parent() {
            fs::create_dir_all(parent)?;
        }
        let script = render_wrapper_script(&plan.profile, &plan.target_exec);
        fs::write(wp, script)?;
        #[cfg(unix)]
        fs::set_permissions(wp, fs::Permissions::from_mode(0o755))?;
    }

    Ok(AurSnapshot {
        package: plan.package.clone(),
        profile_path,
        previous_profile,
        wrapper_path: plan.wrapper_path.clone(),
        previous_wrapper,
    })
}

pub fn restore_aur_snapshot(snapshot: &AurSnapshot) -> Result<(), BackendError> {
    match &snapshot.previous_profile {
        Some(content) => {
            if let Some(parent) = snapshot.profile_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&snapshot.profile_path, content)?;
        }
        None => match fs::remove_file(&snapshot.profile_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(BackendError::Io(e)),
        },
    }

    if let Some(wp) = &snapshot.wrapper_path {
        match &snapshot.previous_wrapper {
            Some(content) => {
                if let Some(parent) = wp.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(wp, content)?;
                #[cfg(unix)]
                fs::set_permissions(wp, fs::Permissions::from_mode(0o755))?;
            }
            None => match fs::remove_file(wp) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(BackendError::Io(e)),
            },
        }
    }

    Ok(())
}
