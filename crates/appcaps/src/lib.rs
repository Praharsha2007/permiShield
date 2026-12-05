pub mod aur;
pub mod capabilities;
pub mod cli;
pub mod diagnose;
pub mod diff;
pub mod flatpak;
pub mod grants;
pub mod keyfile;
pub mod override_write;
pub mod probe;

use aur::{AurPackage, inspect_aur_package, list_aur_packages};
use diff::{AppAudit, diff_permissions};
use flatpak::{BackendError, FlatpakApp, list_apps, read_declared_permissions, read_override_keyfile};

/// Backend source for an application/package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    Flatpak,
    Aur,
}

/// Unified entry for both Flatpak apps and AUR packages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppEntry {
    pub backend: BackendKind,
    pub id: String,
    pub name: String,
    pub version: String,
    pub scope: String,
    pub origin: String,
}

impl From<FlatpakApp> for AppEntry {
    fn from(app: FlatpakApp) -> Self {
        Self {
            backend: BackendKind::Flatpak,
            id: app.app_id,
            name: app.name,
            version: app.version,
            scope: app.installation,
            origin: app.origin,
        }
    }
}

impl From<AurPackage> for AppEntry {
    fn from(pkg: AurPackage) -> Self {
        Self {
            backend: BackendKind::Aur,
            id: pkg.name.clone(),
            name: pkg.name,
            version: pkg.version,
            scope: pkg
                .binary
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "no /usr/bin binary".to_string()),
            origin: "AUR (bwrap)".to_string(),
        }
    }
}

/// List both installed Flatpak apps and AUR (`pacman -Qm`) packages.
pub fn list_all_apps() -> Result<Vec<AppEntry>, BackendError> {
    let mut entries: Vec<AppEntry> = list_apps()?.into_iter().map(AppEntry::from).collect();
    if let Ok(aur_pkgs) = list_aur_packages() {
        entries.extend(aur_pkgs.into_iter().map(AppEntry::from));
    }
    Ok(entries)
}

/// Inspect a Flatpak application by ID: reads declared permissions, global override,
/// and per-app user override, returning the full `AppAudit`.
pub fn inspect_app(app_id: &str) -> Result<AppAudit, BackendError> {
    let declared = read_declared_permissions(app_id)?;
    let global_override = read_override_keyfile("global")?;
    let user_override = read_override_keyfile(app_id)?;
    let mut audit = diff_permissions(
        &declared,
        global_override.as_ref(),
        user_override.as_ref(),
    );
    if flatpak::read_portal_camera_permission(app_id).as_deref() == Some("yes") {
        if let Some(cam) = audit.capabilities.iter_mut().find(|c| c.def.id == "camera") {
            if !matches!(
                cam.state,
                diff::CapabilityState::GrantedByManifest | diff::CapabilityState::GrantedByOverride
            ) {
                cam.state = diff::CapabilityState::GrantedByOverride;
            }
        }
    }
    Ok(audit)
}

/// Inspect an app by backend kind (`Flatpak` or `Aur`).
pub fn inspect_entry(backend: BackendKind, id: &str) -> Result<AppAudit, BackendError> {
    match backend {
        BackendKind::Flatpak => inspect_app(id),
        BackendKind::Aur => inspect_aur_package(id),
    }
}
