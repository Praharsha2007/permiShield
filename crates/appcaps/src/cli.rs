use std::env;
use std::process;

use crate::aur::{
    apply_aur_plan, list_aur_packages, plan_aur_toggle, probe_aur_capability,
};
use crate::capabilities::CAPABILITIES;
use crate::diff::{CapabilityState, RawOrigin};
use crate::override_write::{apply_override_plan, plan_capability_toggle};
use crate::probe::{ProbeVerdict, probe_capability};
use crate::{BackendKind, inspect_entry, list_all_apps};

fn print_usage() {
    eprintln!(
        "Usage:
  appcaps list
  appcaps show <app-id>
  appcaps probe <app-id> [capability-id]
  appcaps grant <app-id> <capability-id> [--dry-run]
  appcaps revoke <app-id> <capability-id> [--dry-run]"
    );
}

fn cmd_list() -> Result<(), String> {
    let entries = list_all_apps().map_err(|e| e.to_string())?;
    if entries.is_empty() {
        println!("No Flatpak apps or AUR packages installed.");
        return Ok(());
    }
    for entry in entries {
        let kind = match entry.backend {
            BackendKind::Flatpak => "flatpak",
            BackendKind::Aur => "aur",
        };
        println!(
            "[{kind}]\t{}\t{}\t{}\t{}\t{}",
            entry.id, entry.name, entry.version, entry.scope, entry.origin
        );
    }
    Ok(())
}

fn resolve_backend(id: &str) -> BackendKind {
    if let Ok(aur_pkgs) = list_aur_packages() {
        if aur_pkgs.iter().any(|p| p.name == id) {
            return BackendKind::Aur;
        }
    }
    if id.contains('.') {
        BackendKind::Flatpak
    } else {
        BackendKind::Aur
    }
}

pub fn state_label(state: CapabilityState) -> &'static str {
    match state {
        CapabilityState::GrantedByManifest => "granted (manifest)",
        CapabilityState::GrantedByOverride => "granted (override)",
        CapabilityState::DeniedByOverride => "denied (override)",
        CapabilityState::NotGranted => "not granted",
    }
}

pub fn origin_label(origin: RawOrigin) -> &'static str {
    match origin {
        RawOrigin::Declared => "declared",
        RawOrigin::Override => "override",
        RawOrigin::NegatedByOverride => "negated by override",
    }
}

fn cmd_show(app_id: &str) -> Result<(), String> {
    let backend = resolve_backend(app_id);
    let audit = inspect_entry(backend, app_id).map_err(|e| e.to_string())?;

    println!("Capabilities for {app_id}:");
    for cap in &audit.capabilities {
        let also = cap.def.also_grants.join(", ");
        let cmd_preview = match backend {
            BackendKind::Flatpak => {
                format!("flatpak override --user {} {}", cap.def.override_flags.join(" "), app_id)
            }
            BackendKind::Aur => format!("appcaps grant {app_id} {}", cap.def.id),
        };
        println!(
            "  - {:<24} [{:<18}] precision: {} | also grants: {} | fix: {}",
            cap.def.name,
            state_label(cap.state),
            cap.def.precision,
            also,
            cmd_preview
        );
    }

    println!();
    println!("Unmapped permissions (raw, read-only):");
    if audit.raw_permissions.is_empty() {
        println!("  (none)");
    } else {
        for raw in &audit.raw_permissions {
            println!(
                "  - [{}] {}={} ({})",
                raw.section,
                raw.key,
                raw.value,
                origin_label(raw.origin)
            );
        }
    }

    Ok(())
}

fn verdict_label(verdict: &ProbeVerdict) -> (&'static str, &str) {
    match verdict {
        ProbeVerdict::HostMissing(msg) => ("host missing", msg.as_str()),
        ProbeVerdict::AccessibleInSandbox(msg) => ("accessible", msg.as_str()),
        ProbeVerdict::BlockedInSandbox(msg) => ("blocked in sandbox", msg.as_str()),
        ProbeVerdict::SandboxShellUnavailable(msg) => ("shell unavailable", msg.as_str()),
    }
}

fn cmd_probe(app_id: &str, cap_filter: Option<&str>) -> Result<(), String> {
    let targets: Vec<&str> = match cap_filter {
        Some(id) => {
            if !CAPABILITIES.iter().any(|c| c.id == id) {
                return Err(format!(
                    "Unknown capability `{id}`. Valid IDs: {}",
                    CAPABILITIES
                        .iter()
                        .map(|c| c.id)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            vec![id]
        }
        None => CAPABILITIES.iter().map(|c| c.id).collect(),
    };

    let backend = resolve_backend(app_id);
    for cap_id in targets {
        let report = match backend {
            BackendKind::Flatpak => probe_capability(app_id, cap_id),
            BackendKind::Aur => probe_aur_capability(app_id, cap_id),
        };
        let (label, msg) = verdict_label(&report.verdict);
        println!("[{cap_id}] {label}: {msg}");
        println!("  host:    {}", report.host_detail);
        println!("  command: {}", report.command_run);
        if !report.sandbox_detail.is_empty() {
            println!("  sandbox: {}", report.sandbox_detail);
        }
    }
    Ok(())
}

fn cmd_toggle(app_id: &str, cap_id: &str, enable: bool, dry_run: bool) -> Result<(), String> {
    match resolve_backend(app_id) {
        BackendKind::Flatpak => {
            let plan = plan_capability_toggle(app_id, cap_id, enable)?;
            println!("Command:     {}", plan.command_display);
            println!("Precision:   {}", plan.precision);
            println!("Also grants: {}", plan.also_grants.join(", "));
            if let Some(note) = &plan.shared_flag_note {
                println!("{note}");
            }
            if dry_run {
                println!("Dry run: no changes applied.");
                return Ok(());
            }
            apply_override_plan(&plan).map_err(|e| e.to_string())?;
            println!("Applied. Restart {app_id} for changes to take effect.");
            Ok(())
        }
        BackendKind::Aur => {
            let plan = plan_aur_toggle(app_id, cap_id, enable)?;
            println!("Command:     {}", plan.command_display);
            println!("Precision:   {}", plan.precision);
            println!("Also grants: {}", plan.also_grants.join(", "));
            if let Some(wp) = &plan.wrapper_path {
                println!("Wrapper:     {}", wp.display());
            }
            if dry_run {
                println!("Dry run: no changes applied.");
                return Ok(());
            }
            apply_aur_plan(&plan).map_err(|e| e.to_string())?;
            println!("Applied bwrap wrapper. Ensure ~/.local/bin is in PATH and restart {app_id}.");
            Ok(())
        }
    }
}

/// Entrypoint for the `appcaps` CLI binary.
pub fn run() {
    let args: Vec<String> = env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("list") if args.len() == 1 => cmd_list(),
        Some("show" | "diff") if args.len() == 2 => cmd_show(&args[1]),
        Some("probe") if args.len() == 2 => cmd_probe(&args[1], None),
        Some("probe") if args.len() == 3 => cmd_probe(&args[1], Some(&args[2])),
        Some("grant") if args.len() == 3 => cmd_toggle(&args[1], &args[2], true, false),
        Some("grant") if args.len() == 4 && args[3] == "--dry-run" => {
            cmd_toggle(&args[1], &args[2], true, true)
        }
        Some("revoke") if args.len() == 3 => cmd_toggle(&args[1], &args[2], false, false),
        Some("revoke") if args.len() == 4 && args[3] == "--dry-run" => {
            cmd_toggle(&args[1], &args[2], false, true)
        }
        Some("--help" | "-h") => {
            print_usage();
            Ok(())
        }
        _ => {
            print_usage();
            process::exit(2);
        }
    };

    if let Err(err) = res {
        eprintln!("error: {err}");
        process::exit(1);
    }
}
