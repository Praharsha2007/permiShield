use std::env;
use std::process;

use crate::aur::{apply_aur_plan, list_aur_packages, plan_aur_toggle, probe_aur_capability};
use crate::capabilities::{CAPABILITIES, CapabilityDef, capability};
use crate::diagnose::{Verdict, diagnose_capability};
use crate::diff::{CapabilityState, RawOrigin};
use crate::grants::{detect_flatpak_version, resolve_grant};
use crate::override_write::{
    apply_override_plan, plan_capability_grant_minimal, plan_capability_toggle,
};
use crate::probe::{ProbeVerdict, probe_capability};
use crate::{BackendKind, inspect_entry, list_all_apps};

/// Print a line to stdout, ignoring a closed pipe instead of panicking.
macro_rules! outln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stdout(), $($arg)*);
    }};
}

/// Print a line to stderr, ignoring a closed pipe instead of panicking.
macro_rules! errln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

fn print_usage() {
    errln!(
        "Usage:
  appcaps list
  appcaps show <app-id>
  appcaps probe <app-id> [capability-id]
  appcaps diagnose <app-id> [capability-id]   (layered: host / udev / access / sandbox / library)
  appcaps resolve <app-id> [capability-id]    (narrowest grant for your Flatpak version)
  appcaps grant <app-id> <capability-id> [--dry-run] [--coarse]
  appcaps revoke <app-id> <capability-id> [--dry-run]

Notes:
  `grant` uses the narrowest grant your Flatpak understands (e.g. --device=input
  instead of --device=all on Flatpak >= 1.15.6). Pass --coarse to force the old
  broad flag. `revoke` always negates the broad flag so it cannot silently fail."
    );
}

fn cmd_list() -> Result<(), String> {
    let entries = list_all_apps().map_err(|e| e.to_string())?;
    if entries.is_empty() {
        outln!("No Flatpak apps or AUR packages installed.");
        return Ok(());
    }
    for entry in entries {
        let kind = match entry.backend {
            BackendKind::Flatpak => "flatpak",
            BackendKind::Aur => "aur",
        };
        outln!(
            "[{kind}]\t{}\t{}\t{}\t{}\t{}",
            entry.id,
            entry.name,
            entry.version,
            entry.scope,
            entry.origin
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

fn selected_capabilities(filter: Option<&str>) -> Result<Vec<&'static CapabilityDef>, String> {
    match filter {
        Some(id) => match capability(id) {
            Some(cap) => Ok(vec![cap]),
            None => Err(format!(
                "Unknown capability `{id}`. Valid IDs: {}",
                CAPABILITIES
                    .iter()
                    .map(|c| c.id)
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        },
        None => Ok(CAPABILITIES.iter().collect()),
    }
}

fn cmd_show(app_id: &str) -> Result<(), String> {
    let backend = resolve_backend(app_id);
    let audit = inspect_entry(backend, app_id).map_err(|e| e.to_string())?;
    let version = if backend == BackendKind::Flatpak {
        detect_flatpak_version()
    } else {
        None
    };

    outln!("Capabilities for {app_id}:");
    for cap in &audit.capabilities {
        let also = cap.def.also_grants.join(", ");
        outln!(
            "  - {:<24} [{:<18}] precision: {} | also grants: {}",
            cap.def.name,
            state_label(cap.state),
            cap.def.precision,
            also
        );
        if backend == BackendKind::Flatpak {
            let res = resolve_grant(cap.def, version);
            outln!(
                "      smallest grant: flatpak override --user {} {}  ({}, {})",
                res.flags().join(" "),
                app_id,
                res.option.precision,
                res.option.label
            );
            if res.fallback {
                outln!("      note: {}", res.note);
            }
        }
    }

    outln!();
    outln!("Unmapped permissions (raw, read-only):");
    if audit.raw_permissions.is_empty() {
        outln!("  (none)");
    } else {
        for raw in &audit.raw_permissions {
            outln!(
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
    let targets = selected_capabilities(cap_filter)?;
    let backend = resolve_backend(app_id);
    for cap in targets {
        let report = match backend {
            BackendKind::Flatpak => probe_capability(app_id, cap.id),
            BackendKind::Aur => probe_aur_capability(app_id, cap.id),
        };
        let (label, msg) = verdict_label(&report.verdict);
        outln!("[{}] {label}: {msg}", cap.id);
        outln!("  host:    {}", report.host_detail);
        outln!("  command: {}", report.command_run);
        if !report.sandbox_detail.is_empty() {
            outln!("  sandbox: {}", report.sandbox_detail);
        }
    }
    Ok(())
}

fn cmd_resolve(app_id: &str, cap_filter: Option<&str>) -> Result<(), String> {
    let backend = resolve_backend(app_id);
    if backend != BackendKind::Flatpak {
        outln!(
            "{app_id} is an AUR package; bwrap binds are exact and have no Flatpak version gating."
        );
        outln!("Use `appcaps show {app_id}` to see its profile.");
        return Ok(());
    }

    let version = detect_flatpak_version();
    match version {
        Some(v) => outln!("Detected Flatpak {v}.\n"),
        None => {
            outln!("Could not detect the Flatpak version; grants will use a safe fallback.\n")
        }
    }

    for cap in selected_capabilities(cap_filter)? {
        let res = resolve_grant(cap, version);
        outln!("{} ({})", cap.name, cap.id);
        outln!(
            "  chosen:      {}  ->  {}",
            res.option.label,
            res.flags().join(" ")
        );
        outln!("  precision:   {}", res.option.precision);
        outln!("  also grants: {}", res.option.also_grants.join(", "));
        if !res.option.companions.is_empty() {
            outln!(
                "  companions:  {}  (needed by some apps, not applied by default)",
                res.option.companions.join(" ")
            );
        }
        outln!("  note:        {}", res.note);
        outln!("  all options:");
        for opt in cap.minimal_grants {
            let available = match opt.min_flatpak {
                None => true,
                Some(min) => version.map(|v| v >= min).unwrap_or(false),
            };
            let marker = if opt.label == res.option.label {
                "*"
            } else {
                " "
            };
            let requirement = opt
                .min_flatpak
                .map(|m| format!("needs Flatpak >= {m}"))
                .unwrap_or_else(|| "always available".to_string());
            outln!(
                "    {marker} {:<38} {:<26} {}",
                opt.flags.join(" "),
                requirement,
                if available {
                    "available"
                } else {
                    "unavailable"
                }
            );
        }
        outln!(
            "  command:     flatpak override --user {} {}",
            res.flags().join(" "),
            app_id
        );
        outln!();
    }
    Ok(())
}

fn cmd_diagnose(app_id: &str, cap_filter: Option<&str>) -> Result<(), String> {
    let backend = resolve_backend(app_id);
    for cap in selected_capabilities(cap_filter)? {
        let Some(diag) = diagnose_capability(backend, app_id, cap.id) else {
            continue;
        };
        outln!("── {} ({}) ──", diag.capability_name, diag.capability_id);
        for finding in &diag.findings {
            outln!(
                "  [{:<11}] {:<9} {}",
                finding.layer,
                finding.status.label(),
                finding.detail
            );
        }
        match &diag.verdict {
            Verdict::Fixable { resolution } => {
                outln!("Verdict: {}", diag.verdict.label());
                outln!(
                    "  smallest grant: flatpak override --user {} {}",
                    resolution.flags().join(" "),
                    app_id
                );
                outln!(
                    "  precision: {}, also grants: {}",
                    resolution.option.precision,
                    resolution.option.also_grants.join(", ")
                );
                if !resolution.option.companions.is_empty() {
                    outln!(
                        "  if still not detected, also add: {}",
                        resolution.option.companions.join(" ")
                    );
                }
                outln!("  note:    {}", resolution.note);
                outln!(
                    "  predict: this should make the resource visible. Restart {app_id} afterwards."
                );
            }
            Verdict::AlreadyAccessible => {
                outln!("Verdict: {}", diag.verdict.label());
                outln!(
                    "  The sandbox already exposes this resource. If the app still fails, the cause is the app/library or the host, not a missing grant."
                );
            }
            Verdict::NotFixable(msg) => {
                outln!("Verdict: {}", diag.verdict.label());
                outln!("  {msg}");
            }
            Verdict::Inconclusive(msg) => {
                outln!("Verdict: {}", diag.verdict.label());
                outln!("  {msg}");
            }
        }
        outln!();
    }
    Ok(())
}

fn cmd_toggle(
    app_id: &str,
    cap_id: &str,
    enable: bool,
    dry_run: bool,
    coarse: bool,
) -> Result<(), String> {
    match resolve_backend(app_id) {
        BackendKind::Flatpak if enable && !coarse => {
            let (plan, res) = plan_capability_grant_minimal(app_id, cap_id)?;
            outln!("Command:     {}", plan.command_display);
            outln!("Grant:       {} ({})", res.option.label, plan.precision);
            outln!("Also grants: {}", plan.also_grants.join(", "));
            if !res.option.companions.is_empty() {
                outln!(
                    "Companions:  {} (some apps also need these)",
                    res.option.companions.join(" ")
                );
            }
            outln!("Note:        {}", res.note);
            if dry_run {
                outln!("Dry run: no changes applied.");
                return Ok(());
            }
            apply_override_plan(&plan).map_err(|e| e.to_string())?;
            outln!("Applied. Restart {app_id} for changes to take effect.");
            Ok(())
        }
        BackendKind::Flatpak => {
            let plan = plan_capability_toggle(app_id, cap_id, enable)?;
            outln!("Command:     {}", plan.command_display);
            outln!("Precision:   {}", plan.precision);
            outln!("Also grants: {}", plan.also_grants.join(", "));
            if let Some(note) = &plan.shared_flag_note {
                outln!("{note}");
            }
            if !enable {
                outln!(
                    "Note: revoking uses the broad flag so the grant cannot silently remain; other device capabilities may be affected."
                );
            }
            if dry_run {
                outln!("Dry run: no changes applied.");
                return Ok(());
            }
            apply_override_plan(&plan).map_err(|e| e.to_string())?;
            outln!("Applied. Restart {app_id} for changes to take effect.");
            Ok(())
        }
        BackendKind::Aur => {
            let plan = plan_aur_toggle(app_id, cap_id, enable)?;
            outln!("Command:     {}", plan.command_display);
            outln!("Precision:   {}", plan.precision);
            outln!("Also grants: {}", plan.also_grants.join(", "));
            if let Some(wp) = &plan.wrapper_path {
                outln!("Wrapper:     {}", wp.display());
            }
            if dry_run {
                outln!("Dry run: no changes applied.");
                return Ok(());
            }
            apply_aur_plan(&plan).map_err(|e| e.to_string())?;
            outln!("Applied bwrap wrapper. Ensure ~/.local/bin is in PATH and restart {app_id}.");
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
        Some("resolve") if args.len() == 2 => cmd_resolve(&args[1], None),
        Some("resolve") if args.len() == 3 => cmd_resolve(&args[1], Some(&args[2])),
        Some("diagnose") if args.len() == 2 => cmd_diagnose(&args[1], None),
        Some("diagnose") if args.len() == 3 => cmd_diagnose(&args[1], Some(&args[2])),
        Some(cmd @ ("grant" | "revoke")) if args.len() >= 3 => {
            let enable = cmd == "grant";
            let mut dry_run = false;
            let mut coarse = false;
            let mut unknown: Option<String> = None;
            for flag in &args[3..] {
                match flag.as_str() {
                    "--dry-run" => dry_run = true,
                    "--coarse" => coarse = true,
                    other => unknown = Some(other.to_string()),
                }
            }
            if let Some(other) = unknown {
                errln!("Unknown flag for {cmd}: {other}");
                print_usage();
                process::exit(2);
            }
            cmd_toggle(&args[1], &args[2], enable, dry_run, coarse)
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
        errln!("error: {err}");
        process::exit(1);
    }
}
