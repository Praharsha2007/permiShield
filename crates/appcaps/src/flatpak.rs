use std::env;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use crate::keyfile::Keyfile;

/// Metadata for an installed Flatpak application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatpakApp {
    pub app_id: String,
    pub name: String,
    pub version: String,
    pub installation: String,
    pub origin: String,
}

/// Errors returned by the Flatpak CLI / filesystem backend.
#[derive(Debug)]
pub enum BackendError {
    CommandFailed {
        command: String,
        message: String,
    },
    Io(std::io::Error),
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BackendError::CommandFailed { command, message } => {
                write!(f, "`{command}` failed: {message}")
            }
            BackendError::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for BackendError {}

impl From<std::io::Error> for BackendError {
    fn from(err: std::io::Error) -> Self {
        BackendError::Io(err)
    }
}

/// Parse `flatpak list --app --columns=application,name,version,installation,origin` output.
pub fn parse_app_list(stdout: &str) -> Vec<FlatpakApp> {
    stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| {
            let mut cols = line.split('\t');
            let app_id = cols.next()?.trim().to_string();
            if app_id.is_empty() {
                return None;
            }
            let name = cols.next().unwrap_or("").trim().to_string();
            let version = cols.next().unwrap_or("").trim().to_string();
            let installation = cols.next().unwrap_or("").trim().to_string();
            let origin = cols.next().unwrap_or("").trim().to_string();
            Some(FlatpakApp {
                app_id,
                name,
                version,
                installation,
                origin,
            })
        })
        .collect()
}

/// List installed Flatpak applications via `flatpak list --app`.
pub fn list_apps() -> Result<Vec<FlatpakApp>, BackendError> {
    let output = Command::new("flatpak")
        .args([
            "list",
            "--app",
            "--columns=application,name,version,installation,origin",
        ])
        .output()?;

    if !output.status.success() {
        return Err(BackendError::CommandFailed {
            command: "flatpak list --app".to_string(),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_app_list(&stdout))
}

/// Fetch declared permissions for `app_id` via `flatpak info --show-permissions`.
pub fn read_declared_permissions(app_id: &str) -> Result<Keyfile, BackendError> {
    let output = Command::new("flatpak")
        .args(["info", "--show-permissions", app_id])
        .output()?;

    if !output.status.success() {
        return Err(BackendError::CommandFailed {
            command: format!("flatpak info --show-permissions {app_id}"),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(Keyfile::parse(&stdout))
}

/// Return the directory where user Flatpak overrides live (`~/.local/share/flatpak/overrides`).
pub fn user_overrides_dir() -> Option<PathBuf> {
    let data_home = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))?;
    Some(data_home.join("flatpak/overrides"))
}

/// Read an override keyfile (`<app_id>` or `"global"`) if it exists.
pub fn read_override_keyfile(name: &str) -> Result<Option<Keyfile>, BackendError> {
    let Some(dir) = user_overrides_dir() else {
        return Ok(None);
    };
    let path = dir.join(name);
    match fs::read_to_string(&path) {
        Ok(content) => Ok(Some(Keyfile::parse(&content))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(BackendError::Io(err)),
    }
}

/// Parse `flatpak permission-show <app_id>` output for the `devices` / `camera` portal entry.
pub fn parse_portal_camera_permission(stdout: &str, app_id: &str) -> Option<String> {
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && cols[0] == "devices" && cols[1] == "camera" && cols[2] == app_id {
            return Some(cols[3].to_string());
        }
    }
    None
}

/// Query the xdg-desktop-portal camera permission (`devices` / `camera`) for `app_id`.
pub fn read_portal_camera_permission(app_id: &str) -> Option<String> {
    let output = Command::new("flatpak")
        .args(["permission-show", app_id])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_portal_camera_permission(&stdout, app_id)
}
