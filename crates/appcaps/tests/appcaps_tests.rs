use std::fs;
use std::process::Command;

use appcaps::aur::{
    AurProfile, AurSnapshot, build_bwrap_args, list_aur_packages, parse_pacman_qm,
    render_wrapper_script, restore_aur_snapshot,
};
use appcaps::capabilities::FlatpakVersion;
use appcaps::capabilities::{CAPABILITIES, Precision};
use appcaps::diff::{CapabilityState, RawOrigin, diff_permissions};
use appcaps::flatpak::{list_apps, parse_app_list};
use appcaps::grants::detect_flatpak_version;
use appcaps::keyfile::Keyfile;
use appcaps::override_write::{
    OverrideSnapshot, plan_capability_grant_minimal, plan_capability_toggle,
    restore_override_snapshot,
};
use appcaps::probe::{ProbeVerdict, classify_sandbox_output, probe_host};

#[test]
fn all_minimal_grant_flags_exist_in_flatpak_override_help() {
    let output = Command::new("flatpak")
        .args(["override", "--help"])
        .output()
        .expect("failed to execute `flatpak override --help`");
    assert!(output.status.success());
    let help_text = String::from_utf8_lossy(&output.stdout);

    for cap in CAPABILITIES {
        for option in cap.minimal_grants {
            for flag in option.flags {
                let option_prefix = flag
                    .split_once('=')
                    .map(|(k, _)| format!("{k}="))
                    .unwrap_or_else(|| (*flag).to_string());
                assert!(
                    help_text.contains(&option_prefix),
                    "minimal flag `{flag}` (prefix `{option_prefix}`) for `{}` not found in `flatpak override --help`",
                    cap.id
                );
            }
        }
    }
}

#[test]
fn minimal_grant_plan_matches_version_resolution() {
    let version = detect_flatpak_version();
    for cap in CAPABILITIES {
        let (plan, resolution) = plan_capability_grant_minimal("org.example.App", cap.id).unwrap();
        assert_eq!(resolution.capability_id, cap.id);
        assert!(
            plan.command_display.contains(&resolution.flags().join(" ")),
            "plan `{}` should contain resolved flags `{}`",
            plan.command_display,
            resolution.flags().join(" ")
        );
        assert!(plan.version_note.is_some());
    }

    // On a Flatpak new enough for the narrow input grant, we must not fall back
    // to the broad `--device=all` for controllers.
    let modern = version
        .map(|v| v >= FlatpakVersion::new(1, 15, 6))
        .unwrap_or(false);
    if modern {
        let (plan, resolution) =
            plan_capability_grant_minimal("org.example.App", "gamepads").unwrap();
        assert!(!resolution.fallback);
        assert!(plan.command_display.contains("--device=input"));
        assert!(!plan.command_display.contains("--device=all"));
    }
}

#[test]
fn all_emitted_override_flags_exist_in_flatpak_override_help() {
    let output = Command::new("flatpak")
        .args(["override", "--help"])
        .output()
        .expect("failed to execute `flatpak override --help`");
    assert!(
        output.status.success(),
        "`flatpak override --help` exited with non-zero status"
    );

    let help_text = String::from_utf8_lossy(&output.stdout);
    for cap in CAPABILITIES {
        for flag in cap.override_flags {
            let option_prefix = flag
                .split_once('=')
                .map(|(k, _)| format!("{k}="))
                .unwrap_or_else(|| (*flag).to_string());
            assert!(
                help_text.contains(&option_prefix),
                "flag `{flag}` (prefix `{option_prefix}`) for capability `{}` not found in `flatpak override --help`",
                cap.id
            );
        }
    }
}

#[test]
fn real_flatpak_list_executes_cleanly() {
    let apps = list_apps().expect("`flatpak list --app` should succeed");
    // May be empty on a clean machine, or populated if apps are installed.
    for app in apps {
        assert!(!app.app_id.is_empty());
    }
}

#[test]
fn parse_app_list_parses_tab_separated_columns() {
    let sample = "org.godotengine.Godot\tGodot\t4.3\tuser\tflathub\norg.gimp.GIMP\tGNU Image Manipulation Program\t2.10.38\tsystem\tflathub\n";
    let apps = parse_app_list(sample);
    assert_eq!(apps.len(), 2);
    assert_eq!(apps[0].app_id, "org.godotengine.Godot");
    assert_eq!(apps[0].name, "Godot");
    assert_eq!(apps[0].installation, "user");
    assert_eq!(apps[1].app_id, "org.gimp.GIMP");
}

#[test]
fn golden_diff_declared_override_and_raw_permissions() {
    let declared = Keyfile::parse(
        r#"
[Context]
shared=network;ipc;
sockets=wayland;fallback-x11;pulseaudio;
devices=dri;
filesystems=xdg-documents:ro;

[Session Bus Policy]
org.freedesktop.Notifications=talk

[Environment]
FOO=bar
"#,
    );

    let user_override = Keyfile::parse(
        r#"
[Context]
sockets=!pulseaudio;
devices=all;
filesystems=home:ro;

[Environment]
FOO=baz
"#,
    );

    let audit = diff_permissions(&declared, None, Some(&user_override));

    let find_cap = |id: &str| {
        audit
            .capabilities
            .iter()
            .find(|c| c.def.id == id)
            .expect("capability missing")
    };

    let gamepads = find_cap("gamepads");
    assert_eq!(gamepads.state, CapabilityState::GrantedByOverride);
    assert_eq!(gamepads.def.precision, Precision::Coarse);
    assert!(!gamepads.declared && gamepads.effective);

    let mic = find_cap("microphone");
    assert_eq!(mic.state, CapabilityState::DeniedByOverride);
    assert!(mic.declared && !mic.effective);

    let camera = find_cap("camera");
    assert_eq!(camera.state, CapabilityState::GrantedByOverride);

    let usb = find_cap("usb-serial");
    assert_eq!(usb.state, CapabilityState::NotGranted);

    let home = find_cap("files-home");
    assert_eq!(home.state, CapabilityState::GrantedByOverride);
    assert_eq!(home.def.precision, Precision::Fine);

    let host = find_cap("files-host");
    assert_eq!(host.state, CapabilityState::NotGranted);

    // Unmapped permissions are preserved verbatim with provenance
    assert!(audit.raw_permissions.iter().any(|r| {
        r.section == "Context"
            && r.key == "filesystems"
            && r.value == "xdg-documents:ro"
            && r.origin == RawOrigin::Declared
    }));
    assert!(audit.raw_permissions.iter().any(|r| {
        r.section == "Environment"
            && r.key == "FOO"
            && r.value == "baz"
            && r.origin == RawOrigin::Override
    }));
    assert!(audit.raw_permissions.iter().any(|r| {
        r.section == "Session Bus Policy"
            && r.key == "org.freedesktop.Notifications"
            && r.value == "talk"
            && r.origin == RawOrigin::Declared
    }));
}

#[test]
fn probe_host_reports_files_host_and_unknown_cleanly() {
    let (present, detail) = probe_host("files-host");
    assert!(present, "host /etc should exist: {detail}");
    let (unknown_present, _) = probe_host("nonexistent-cap");
    assert!(!unknown_present);
}

#[test]
fn probe_classification_distinguishes_host_missing_blocked_accessible_and_unavailable() {
    let host_missing = classify_sandbox_output(
        "gamepads",
        false,
        "No /dev/input found".to_string(),
        false,
        "",
        "",
        "flatpak run ...".to_string(),
    );
    assert!(matches!(host_missing.verdict, ProbeVerdict::HostMissing(_)));

    let blocked = classify_sandbox_output(
        "gamepads",
        true,
        "Host has 1 input device".to_string(),
        true,
        "",
        "",
        "flatpak run ...".to_string(),
    );
    assert!(matches!(blocked.verdict, ProbeVerdict::BlockedInSandbox(_)));

    let accessible = classify_sandbox_output(
        "gamepads",
        true,
        "Host has 1 input device".to_string(),
        true,
        "event0\njs0\n",
        "",
        "flatpak run ...".to_string(),
    );
    assert!(matches!(
        accessible.verdict,
        ProbeVerdict::AccessibleInSandbox(_)
    ));

    let unavailable = classify_sandbox_output(
        "gamepads",
        true,
        "Host has 1 input device".to_string(),
        false,
        "",
        "error: runtime/org.freedesktop.Sdk not installed",
        "flatpak run ...".to_string(),
    );
    assert!(matches!(
        unavailable.verdict,
        ProbeVerdict::SandboxShellUnavailable(_)
    ));
}

#[test]
fn plan_capability_toggle_renders_exact_commands_and_shared_note() {
    let grant_gamepads = plan_capability_toggle("org.godotengine.Godot", "gamepads", true).unwrap();
    assert_eq!(
        grant_gamepads.command_display,
        "flatpak override --user --device=all org.godotengine.Godot"
    );
    assert!(grant_gamepads.shared_flag_note.is_none());

    let revoke_gamepads =
        plan_capability_toggle("org.godotengine.Godot", "gamepads", false).unwrap();
    assert_eq!(
        revoke_gamepads.command_display,
        "flatpak override --user --nodevice=all org.godotengine.Godot"
    );
    assert!(revoke_gamepads.shared_flag_note.is_some());

    let grant_usb = plan_capability_toggle("org.example.App", "usb-serial", true).unwrap();
    assert_eq!(
        grant_usb.command_display,
        "flatpak override --user --device=all --filesystem=/dev/bus/usb org.example.App"
    );

    assert!(plan_capability_toggle("org.example.App", "invalid", true).is_err());
}

#[test]
fn restore_override_snapshot_reverts_existing_and_absent_files() {
    let temp_dir =
        std::env::temp_dir().join(format!("appcaps_snapshot_test_{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();

    // Case 1: file previously existed
    let existing_path = temp_dir.join("org.example.Existing");
    fs::write(&existing_path, "[Context]\nsockets=pulseaudio;\n").unwrap();
    let snap_existing = OverrideSnapshot {
        app_id: "org.example.Existing".to_string(),
        path: existing_path.clone(),
        previous_content: Some("[Context]\nsockets=pulseaudio;\n".to_string()),
        previous_portal_camera: None,
        restore_portal_camera: false,
    };
    fs::write(&existing_path, "[Context]\ndevices=all;\n").unwrap();
    restore_override_snapshot(&snap_existing).unwrap();
    assert_eq!(
        fs::read_to_string(&existing_path).unwrap(),
        "[Context]\nsockets=pulseaudio;\n"
    );

    // Case 2: file did not exist previously
    let absent_path = temp_dir.join("org.example.Absent");
    let snap_absent = OverrideSnapshot {
        app_id: "org.example.Absent".to_string(),
        path: absent_path.clone(),
        previous_content: None,
        previous_portal_camera: None,
        restore_portal_camera: false,
    };
    fs::write(&absent_path, "[Context]\ndevices=all;\n").unwrap();
    restore_override_snapshot(&snap_absent).unwrap();
    assert!(!absent_path.exists());

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn aur_profile_bwrap_args_and_snapshot_restore() {
    let parsed_qm = parse_pacman_qm("yay 12.4.2-1\nparu 2.0.4-1\n");
    assert_eq!(parsed_qm.len(), 2);
    assert_eq!(parsed_qm[0], ("yay".to_string(), "12.4.2-1".to_string()));

    // Unsandboxed profile grants all capabilities on host
    let unsandboxed = AurProfile::unsandboxed("yay", Some("/usr/bin/yay".to_string()));
    assert!(unsandboxed.is_granted("gamepads"));
    assert!(unsandboxed.is_granted("files-host"));

    // Sandboxed profile denies by default unless explicitly enabled
    let profile = AurProfile::parse(
        "godot-bin",
        "[Sandbox]\nenabled=true\nbinary=/usr/bin/godot\n\n[Capabilities]\ngamepads=true\ncamera=false\n",
    );
    assert!(profile.enabled);
    assert!(profile.is_granted("gamepads"));
    assert!(!profile.is_granted("camera"));

    let args = build_bwrap_args(&profile, "/usr/bin/godot");
    assert!(
        args.windows(3)
            .any(|w| w == ["--dev-bind-try", "/dev/input", "/dev/input"])
    );
    assert!(
        !args
            .windows(3)
            .any(|w| w == ["--dev-bind-try", "/dev/video0", "/dev/video0"])
    );

    let script = render_wrapper_script(&profile, "/usr/bin/godot");
    assert!(script.starts_with("#!/bin/sh\n"));
    assert!(script.contains("exec bwrap "));
    assert!(script.contains("/usr/bin/godot"));

    // Snapshot restore removes newly created profile & wrapper
    let temp_dir = std::env::temp_dir().join(format!("appcaps_aur_test_{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();
    let prof_path = temp_dir.join("godot-bin.conf");
    let wrap_path = temp_dir.join("godot");
    fs::write(&prof_path, "test").unwrap();
    fs::write(&wrap_path, "#!/bin/sh\n").unwrap();

    let snap = AurSnapshot {
        package: "godot-bin".to_string(),
        profile_path: prof_path.clone(),
        previous_profile: None,
        wrapper_path: Some(wrap_path.clone()),
        previous_wrapper: None,
    };
    restore_aur_snapshot(&snap).unwrap();
    assert!(!prof_path.exists());
    assert!(!wrap_path.exists());

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn real_pacman_qm_executes_cleanly() {
    let pkgs = list_aur_packages().expect("`list_aur_packages` should not fail");
    for pkg in pkgs {
        assert!(!pkg.name.is_empty());
    }
}
