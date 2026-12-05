use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

use appcaps::aur::{apply_aur_plan, plan_aur_toggle, restore_aur_snapshot};
use appcaps::cli::{origin_label, state_label};
use appcaps::diagnose::{Verdict, diagnose_capability};
use appcaps::diff::{AppAudit, CapabilityState, RawOrigin};
use appcaps::override_write::{
    apply_override_plan, plan_capability_grant_minimal, plan_capability_toggle,
    restore_override_snapshot,
};
use appcaps::{AppEntry, BackendKind, inspect_entry, list_all_apps};
use gtk4::glib;
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;

const APP_ID: &str = "io.github.permishield.PermiShield";

const CSS: &str = "
.flatpak-badge {
    font-size: 11px;
    font-weight: 700;
    padding: 2px 8px;
    border-radius: 999px;
    background-color: alpha(@accent_bg_color, 0.16);
    color: @accent_color;
}
.aur-badge {
    font-size: 11px;
    font-weight: 700;
    padding: 2px 8px;
    border-radius: 999px;
    background-color: alpha(#1793d1, 0.18);
    color: #1793d1;
}
.state-pill {
    font-size: 12px;
    font-weight: 600;
    padding: 3px 10px;
    border-radius: 999px;
}
.state-granted {
    background-color: alpha(@success_color, 0.16);
    color: @success_color;
}
.state-override {
    background-color: alpha(@warning_color, 0.18);
    color: @warning_color;
}
.state-denied {
    background-color: alpha(@error_color, 0.16);
    color: @error_color;
}
.state-none {
    background-color: alpha(@window_fg_color, 0.08);
    color: alpha(@window_fg_color, 0.7);
}
.cmd-preview {
    font-family: monospace;
    font-size: 12px;
    padding: 10px 12px;
    border-radius: 8px;
    background-color: alpha(@window_fg_color, 0.06);
}
";

fn install_css() {
    let provider = gtk4::CssProvider::new();
    provider.load_from_data(CSS);
    if let Some(display) = gtk4::gdk::Display::default() {
        gtk4::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
}

fn make_badge(text: &str, css_classes: &[&str]) -> gtk4::Label {
    let label = gtk4::Label::new(Some(text));
    label.set_valign(gtk4::Align::Center);
    for class in css_classes {
        label.add_css_class(class);
    }
    label
}

fn backend_badge(backend: BackendKind) -> gtk4::Label {
    match backend {
        BackendKind::Flatpak => make_badge("Flatpak", &["flatpak-badge"]),
        BackendKind::Aur => make_badge("AUR", &["aur-badge"]),
    }
}

fn build_app_row(app: &AppEntry) -> gtk4::ListBoxRow {
    let hbox = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    hbox.set_margin_top(8);
    hbox.set_margin_bottom(8);
    hbox.set_margin_start(8);
    hbox.set_margin_end(8);

    let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
    vbox.set_hexpand(true);

    let display_name = if app.name.is_empty() {
        &app.id
    } else {
        &app.name
    };
    let title = gtk4::Label::new(Some(display_name));
    title.set_xalign(0.0);
    title.set_ellipsize(gtk4::pango::EllipsizeMode::End);
    title.add_css_class("heading");

    let subtitle = gtk4::Label::new(Some(&app.id));
    subtitle.set_xalign(0.0);
    subtitle.set_ellipsize(gtk4::pango::EllipsizeMode::End);
    subtitle.add_css_class("caption");
    subtitle.add_css_class("dim-label");

    vbox.append(&title);
    vbox.append(&subtitle);

    hbox.append(&vbox);
    hbox.append(&backend_badge(app.backend));

    let row = gtk4::ListBoxRow::new();
    row.set_child(Some(&hbox));
    row
}

fn state_css_class(state: CapabilityState) -> &'static str {
    match state {
        CapabilityState::GrantedByManifest => "state-granted",
        CapabilityState::GrantedByOverride => "state-override",
        CapabilityState::DeniedByOverride => "state-denied",
        CapabilityState::NotGranted => "state-none",
    }
}

fn origin_css_class(origin: RawOrigin) -> &'static str {
    match origin {
        RawOrigin::Declared => "state-none",
        RawOrigin::Override => "state-override",
        RawOrigin::NegatedByOverride => "state-denied",
    }
}

enum PreparedPlan {
    Flatpak(appcaps::override_write::OverridePlan),
    Aur(appcaps::aur::AurOverridePlan),
}

impl PreparedPlan {
    fn capability_name(&self) -> &'static str {
        match self {
            PreparedPlan::Flatpak(p) => p.capability_name,
            PreparedPlan::Aur(p) => p.capability_name,
        }
    }

    fn command_display(&self) -> &str {
        match self {
            PreparedPlan::Flatpak(p) => &p.command_display,
            PreparedPlan::Aur(p) => &p.command_display,
        }
    }

    fn details_body(&self) -> String {
        match self {
            PreparedPlan::Flatpak(p) => {
                let mut body = format!(
                    "Precision: {}\nAlso grants: {}",
                    p.precision,
                    p.also_grants.join(", ")
                );
                if let Some(note) = &p.version_note {
                    body.push_str("\n\n");
                    body.push_str(note);
                }
                if let Some(note) = &p.shared_flag_note {
                    body.push_str("\n\n");
                    body.push_str(note);
                }
                body.push_str(
                    "\n\nOverrides never apply to a running instance — restart the app afterward.",
                );
                body
            }
            PreparedPlan::Aur(p) => {
                let wrapper_info = p
                    .wrapper_path
                    .as_ref()
                    .map(|w| w.display().to_string())
                    .unwrap_or_else(|| "~/.local/bin/<binary>".to_string());
                format!(
                    "Precision: {}\nAlso grants: {}\n\nWrites a bwrap wrapper at {} and profile at ~/.config/permishield/aur/{}.conf.\nEnsure ~/.local/bin is in PATH and restart the app.",
                    p.precision,
                    p.also_grants.join(", "),
                    wrapper_info,
                    p.package
                )
            }
        }
    }
}

fn show_confirm_dialog(
    window: &adw::ApplicationWindow,
    toast_overlay: &adw::ToastOverlay,
    detail_box: &gtk4::Box,
    app: &AppEntry,
    cap_id: &'static str,
    desired_enable: bool,
) {
    let plan = match app.backend {
        BackendKind::Flatpak if desired_enable => {
            let Ok((p, _resolution)) = plan_capability_grant_minimal(&app.id, cap_id) else {
                return;
            };
            PreparedPlan::Flatpak(p)
        }
        BackendKind::Flatpak => {
            let Ok(p) = plan_capability_toggle(&app.id, cap_id, desired_enable) else {
                return;
            };
            PreparedPlan::Flatpak(p)
        }
        BackendKind::Aur => {
            let Ok(p) = plan_aur_toggle(&app.id, cap_id, desired_enable) else {
                return;
            };
            PreparedPlan::Aur(p)
        }
    };

    let heading = if desired_enable {
        format!("Grant \"{}\"?", plan.capability_name())
    } else {
        format!("Revoke \"{}\"?", plan.capability_name())
    };

    let cmd_text = plan.command_display().to_string();
    let cmd_label = gtk4::Label::new(Some(&cmd_text));
    cmd_label.set_selectable(true);
    cmd_label.set_wrap(true);
    cmd_label.set_xalign(0.0);
    cmd_label.add_css_class("cmd-preview");

    let dialog = adw::AlertDialog::builder()
        .heading(&heading)
        .body(&plan.details_body())
        .extra_child(&cmd_label)
        .build();

    dialog.add_response("cancel", "Cancel");
    dialog.add_response("copy", "Copy Command");
    dialog.add_response("apply", "Apply");
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    dialog.set_response_appearance(
        "apply",
        if desired_enable {
            adw::ResponseAppearance::Suggested
        } else {
            adw::ResponseAppearance::Destructive
        },
    );

    let toast_overlay = toast_overlay.clone();
    let detail_box = detail_box.clone();
    let app_clone = app.clone();
    let window_clone = window.clone();

    dialog.choose(
        window,
        None::<&gtk4::gio::Cancellable>,
        move |response| match response.as_str() {
            "copy" => {
                if let Some(display) = gtk4::gdk::Display::default() {
                    display.clipboard().set_text(&cmd_text);
                    toast_overlay.add_toast(adw::Toast::new("Command copied to clipboard."));
                }
            }
            "apply" => match &plan {
                PreparedPlan::Flatpak(p) => match apply_override_plan(p) {
                    Ok(snapshot) => {
                        if let Ok(updated) = inspect_entry(app_clone.backend, &app_clone.id) {
                            populate_detail_box(
                                &window_clone,
                                &toast_overlay,
                                &detail_box,
                                &app_clone,
                                &updated,
                            );
                        }
                        let toast = adw::Toast::builder()
                            .title("Override applied. Restart the app for changes to take effect.")
                            .button_label("Undo")
                            .timeout(8)
                            .build();

                        let toast_undo = toast_overlay.clone();
                        let detail_undo = detail_box.clone();
                        let app_undo = app_clone.clone();
                        let window_undo = window_clone.clone();
                        toast.connect_button_clicked(move |_| {
                            match restore_override_snapshot(&snapshot) {
                                Ok(()) => {
                                    if let Ok(reverted) =
                                        inspect_entry(app_undo.backend, &app_undo.id)
                                    {
                                        populate_detail_box(
                                            &window_undo,
                                            &toast_undo,
                                            &detail_undo,
                                            &app_undo,
                                            &reverted,
                                        );
                                    }
                                    toast_undo.add_toast(adw::Toast::new(
                                        "Reverted override. Restart the app to apply.",
                                    ));
                                }
                                Err(err) => {
                                    toast_undo
                                        .add_toast(adw::Toast::new(&format!("Undo failed: {err}")));
                                }
                            }
                        });
                        toast_overlay.add_toast(toast);
                    }
                    Err(err) => {
                        toast_overlay.add_toast(adw::Toast::new(&format!("Apply failed: {err}")));
                    }
                },
                PreparedPlan::Aur(p) => match apply_aur_plan(p) {
                    Ok(snapshot) => {
                        if let Ok(updated) = inspect_entry(app_clone.backend, &app_clone.id) {
                            populate_detail_box(
                                &window_clone,
                                &toast_overlay,
                                &detail_box,
                                &app_clone,
                                &updated,
                            );
                        }
                        let toast = adw::Toast::builder()
                            .title("bwrap wrapper updated. Restart the app to apply.")
                            .button_label("Undo")
                            .timeout(8)
                            .build();

                        let toast_undo = toast_overlay.clone();
                        let detail_undo = detail_box.clone();
                        let app_undo = app_clone.clone();
                        let window_undo = window_clone.clone();
                        toast.connect_button_clicked(move |_| {
                            match restore_aur_snapshot(&snapshot) {
                                Ok(()) => {
                                    if let Ok(reverted) =
                                        inspect_entry(app_undo.backend, &app_undo.id)
                                    {
                                        populate_detail_box(
                                            &window_undo,
                                            &toast_undo,
                                            &detail_undo,
                                            &app_undo,
                                            &reverted,
                                        );
                                    }
                                    toast_undo.add_toast(adw::Toast::new(
                                        "Reverted bwrap wrapper and profile.",
                                    ));
                                }
                                Err(err) => {
                                    toast_undo
                                        .add_toast(adw::Toast::new(&format!("Undo failed: {err}")));
                                }
                            }
                        });
                        toast_overlay.add_toast(toast);
                    }
                    Err(err) => {
                        toast_overlay.add_toast(adw::Toast::new(&format!("Apply failed: {err}")));
                    }
                },
            },
            _ => {}
        },
    );
}

fn populate_detail_box(
    window: &adw::ApplicationWindow,
    toast_overlay: &adw::ToastOverlay,
    detail_box: &gtk4::Box,
    app: &AppEntry,
    audit: &AppAudit,
) {
    while let Some(child) = detail_box.first_child() {
        detail_box.remove(&child);
    }

    // Header summary
    let header_box = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
    let title_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);

    let display_name = if app.name.is_empty() {
        &app.id
    } else {
        &app.name
    };
    let app_title = gtk4::Label::new(Some(display_name));
    app_title.set_xalign(0.0);
    app_title.add_css_class("title-1");
    title_row.append(&app_title);
    title_row.append(&backend_badge(app.backend));

    let meta = format!(
        "{} · {} · {} · {}",
        app.id,
        if app.version.is_empty() {
            "unknown version"
        } else {
            &app.version
        },
        if app.scope.is_empty() {
            "unknown scope"
        } else {
            &app.scope
        },
        if app.origin.is_empty() {
            "unknown origin"
        } else {
            &app.origin
        }
    );
    let meta_label = gtk4::Label::new(Some(&meta));
    meta_label.set_xalign(0.0);
    meta_label.set_wrap(true);
    meta_label.add_css_class("dim-label");

    header_box.append(&title_row);
    header_box.append(&meta_label);
    detail_box.append(&header_box);

    // Capabilities group
    let desc = match app.backend {
        BackendKind::Flatpak => {
            "Toggling a capability previews the exact Flatpak CLI command before applying."
        }
        BackendKind::Aur => {
            "AUR packages are unsandboxed by default. Toggling creates a reversible bwrap wrapper in ~/.local/bin."
        }
    };
    let cap_group = adw::PreferencesGroup::builder()
        .title("Capabilities")
        .description(desc)
        .build();

    let probe_output_label = gtk4::Label::new(Some(
        "Click \"Diagnose\" on any capability to walk host → udev → user access → sandbox → app/library.",
    ));
    probe_output_label.set_xalign(0.0);
    probe_output_label.set_wrap(true);
    probe_output_label.add_css_class("caption");
    probe_output_label.add_css_class("dim-label");

    for cap in &audit.capabilities {
        let subtitle_raw = format!(
            "Precision: {} · Also grants: {}",
            cap.def.precision,
            cap.def.also_grants.join(", ")
        );
        let row = adw::ActionRow::builder()
            .title(glib::markup_escape_text(cap.def.name))
            .subtitle(glib::markup_escape_text(&subtitle_raw))
            .build();
        let pill = make_badge(
            state_label(cap.state),
            &["state-pill", state_css_class(cap.state)],
        );
        let test_btn = gtk4::Button::with_label("Diagnose");
        test_btn.set_valign(gtk4::Align::Center);
        test_btn.add_css_class("flat");

        let toggle = gtk4::Switch::new();
        toggle.set_valign(gtk4::Align::Center);
        toggle.set_active(cap.effective);

        let app_id = app.id.clone();
        let backend = app.backend;
        let cap_id = cap.def.id;
        let cap_name = cap.def.name;
        let probe_label = probe_output_label.clone();
        let row_ref = row.clone();
        let base_subtitle = subtitle_raw.clone();

        test_btn.connect_clicked(move |btn| {
            btn.set_sensitive(false);
            btn.set_label("Diagnosing…");
            let app_id_bg = app_id.clone();
            let app_id_label = app_id.clone();
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let diagnosis = diagnose_capability(backend, &app_id_bg, cap_id);
                let _ = tx.send(diagnosis);
            });

            let btn_weak = btn.downgrade();
            let probe_label = probe_label.clone();
            let row_ref = row_ref.clone();
            let base_subtitle = base_subtitle.clone();
            glib::timeout_add_local(Duration::from_millis(50), move || {
                let Ok(diagnosis) = rx.try_recv() else {
                    return glib::ControlFlow::Continue;
                };
                if let Some(btn) = btn_weak.upgrade() {
                    btn.set_sensitive(true);
                    btn.set_label("Diagnose");
                }
                let Some(diag) = diagnosis else {
                    probe_label.set_text(&format!("[{cap_name}] Unknown capability."));
                    return glib::ControlFlow::Break;
                };

                let mut lines = String::new();
                for finding in &diag.findings {
                    lines.push_str(&format!(
                        "[{:<11}] {:<9} {}\n",
                        finding.layer,
                        finding.status.label(),
                        finding.detail
                    ));
                }

                let verdict_text = match &diag.verdict {
                    Verdict::Fixable { resolution } => format!(
                        "FIXABLE — smallest grant: flatpak override --user {} {}  ({}; {})",
                        resolution.flags().join(" "),
                        app_id_label,
                        resolution.option.precision,
                        resolution.option.label
                    ),
                    Verdict::AlreadyAccessible => {
                        "ALREADY ACCESSIBLE — the sandbox already exposes this.".to_string()
                    }
                    Verdict::NotFixable(msg) => format!("NOT FIXABLE BY A GRANT — {msg}"),
                    Verdict::Inconclusive(msg) => format!("INCONCLUSIVE — {msg}"),
                };
                let updated_sub = format!("{base_subtitle}\nDiagnosis: {verdict_text}");
                row_ref.set_subtitle(&glib::markup_escape_text(&updated_sub));
                probe_label.set_text(&format!("[{cap_name}] {verdict_text}\n{lines}"));
                glib::ControlFlow::Break
            });
        });

        let window_toggle = window.clone();
        let toast_toggle = toast_overlay.clone();
        let detail_toggle = detail_box.clone();
        let app_toggle = app.clone();
        let suppress = Rc::new(Cell::new(false));
        toggle.connect_state_set(move |_, desired_state| {
            if suppress.get() {
                return glib::Propagation::Proceed;
            }
            show_confirm_dialog(
                &window_toggle,
                &toast_toggle,
                &detail_toggle,
                &app_toggle,
                cap_id,
                desired_state,
            );
            glib::Propagation::Stop
        });

        row.add_suffix(&pill);
        row.add_suffix(&test_btn);
        row.add_suffix(&toggle);
        cap_group.add(&row);
    }
    detail_box.append(&cap_group);
    detail_box.append(&probe_output_label);

    // Unmapped permissions (raw, read-only)
    let raw_group = adw::PreferencesGroup::builder()
        .title("Unmapped Permissions (Raw, Read-Only)")
        .description(
            "Displayed verbatim from manifest and override/profile files. No invented labels.",
        )
        .build();

    if audit.raw_permissions.is_empty() {
        let empty_row = adw::ActionRow::builder().title("None").build();
        raw_group.add(&empty_row);
    } else {
        let mut grouped: std::collections::BTreeMap<
            appcaps::diff::RawCategory,
            Vec<&appcaps::diff::RawPermission>,
        > = std::collections::BTreeMap::new();
        for raw in &audit.raw_permissions {
            grouped.entry(raw.category()).or_default().push(raw);
        }

        for (category, items) in grouped {
            let expander = adw::ExpanderRow::builder()
                .title(category.label())
                .subtitle(format!(
                    "{} {}",
                    items.len(),
                    if items.len() == 1 { "entry" } else { "entries" }
                ))
                .expanded(true)
                .build();

            for raw in items {
                let line = format!("[{}] {}={}", raw.section, raw.key, raw.value);
                let row = adw::ActionRow::builder()
                    .title(glib::markup_escape_text(&line))
                    .build();
                let pill = make_badge(
                    origin_label(raw.origin),
                    &["state-pill", origin_css_class(raw.origin)],
                );
                row.add_suffix(&pill);
                expander.add_row(&row);
            }
            raw_group.add(&expander);
        }
    }
    detail_box.append(&raw_group);
}

fn build_ui(app: &adw::Application) {
    install_css();

    let apps_state: Rc<RefCell<Vec<AppEntry>>> = Rc::new(RefCell::new(Vec::new()));

    // Sidebar
    let sidebar_header = adw::HeaderBar::new();
    let refresh_btn = gtk4::Button::from_icon_name("view-refresh-symbolic");
    refresh_btn.set_tooltip_text(Some("Refresh Flatpak and AUR apps"));
    sidebar_header.pack_end(&refresh_btn);

    let list_box = gtk4::ListBox::new();
    list_box.add_css_class("navigation-sidebar");
    list_box.set_selection_mode(gtk4::SelectionMode::Single);

    let sidebar_scroll = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .child(&list_box)
        .build();

    let sidebar_toolbar = adw::ToolbarView::new();
    sidebar_toolbar.add_top_bar(&sidebar_header);
    sidebar_toolbar.set_content(Some(&sidebar_scroll));

    let sidebar_page = adw::NavigationPage::builder()
        .title("PermiShield")
        .child(&sidebar_toolbar)
        .build();

    // Content area
    let content_header = adw::HeaderBar::new();
    let content_title = adw::WindowTitle::new("Permissions Audit", "");
    content_header.set_title_widget(Some(&content_title));

    let stack = gtk4::Stack::new();

    let empty_page = adw::StatusPage::builder()
        .icon_name("application-x-executable-symbolic")
        .title("No Flatpak or AUR Apps Found")
        .description("PermiShield audits installed Flatpak apps and AUR packages (pacman -Qm).")
        .build();
    stack.add_named(&empty_page, Some("empty"));

    let select_page = adw::StatusPage::builder()
        .icon_name("security-medium-symbolic")
        .title("Select an App")
        .description(
            "Choose a Flatpak or AUR app from the sidebar to audit or sandbox its permissions.",
        )
        .build();
    stack.add_named(&select_page, Some("select"));

    let error_page = adw::StatusPage::builder()
        .icon_name("dialog-error-symbolic")
        .title("Unable to Read Permissions")
        .build();
    stack.add_named(&error_page, Some("error"));

    let detail_box = gtk4::Box::new(gtk4::Orientation::Vertical, 24);
    detail_box.set_margin_top(24);
    detail_box.set_margin_bottom(24);
    detail_box.set_margin_start(16);
    detail_box.set_margin_end(16);

    let clamp = adw::Clamp::builder()
        .maximum_size(760)
        .child(&detail_box)
        .build();
    let detail_scroll = gtk4::ScrolledWindow::builder()
        .vexpand(true)
        .child(&clamp)
        .build();
    stack.add_named(&detail_scroll, Some("detail"));

    let content_toolbar = adw::ToolbarView::new();
    content_toolbar.add_top_bar(&content_header);
    content_toolbar.set_content(Some(&stack));

    let content_page = adw::NavigationPage::builder()
        .title("Permissions Audit")
        .child(&content_toolbar)
        .build();

    let split_view = adw::NavigationSplitView::builder()
        .sidebar(&sidebar_page)
        .content(&content_page)
        .build();

    let toast_overlay = adw::ToastOverlay::new();
    toast_overlay.set_child(Some(&split_view));

    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("PermiShield")
        .default_width(980)
        .default_height(660)
        .content(&toast_overlay)
        .build();

    let reload_apps = {
        let apps_state = Rc::clone(&apps_state);
        let list_box = list_box.clone();
        let stack = stack.clone();
        let error_page = error_page.clone();
        let content_title = content_title.clone();

        move || {
            while let Some(child) = list_box.first_child() {
                list_box.remove(&child);
            }
            content_title.set_title("Permissions Audit");
            content_title.set_subtitle("");

            match list_all_apps() {
                Ok(apps) => {
                    let is_empty = apps.is_empty();
                    for app_item in &apps {
                        list_box.append(&build_app_row(app_item));
                    }
                    *apps_state.borrow_mut() = apps;
                    if is_empty {
                        stack.set_visible_child_name("empty");
                    } else {
                        stack.set_visible_child_name("select");
                    }
                }
                Err(err) => {
                    apps_state.borrow_mut().clear();
                    error_page.set_description(Some(&err.to_string()));
                    stack.set_visible_child_name("error");
                }
            }
        }
    };

    {
        let apps_state = Rc::clone(&apps_state);
        let stack = stack.clone();
        let detail_box = detail_box.clone();
        let error_page = error_page.clone();
        let content_title = content_title.clone();
        let split_view = split_view.clone();
        let window_ref = window.clone();
        let toast_ref = toast_overlay.clone();

        list_box.connect_row_selected(move |_, row| {
            let Some(row) = row else {
                return;
            };
            let idx = row.index();
            if idx < 0 {
                return;
            }
            let apps = apps_state.borrow();
            let Some(selected) = apps.get(idx as usize) else {
                return;
            };

            let display_name = if selected.name.is_empty() {
                &selected.id
            } else {
                &selected.name
            };
            content_title.set_title(display_name);
            content_title.set_subtitle(&selected.id);

            match inspect_entry(selected.backend, &selected.id) {
                Ok(audit) => {
                    populate_detail_box(&window_ref, &toast_ref, &detail_box, selected, &audit);
                    stack.set_visible_child_name("detail");
                }
                Err(err) => {
                    error_page.set_description(Some(&err.to_string()));
                    stack.set_visible_child_name("error");
                }
            }
            split_view.set_show_content(true);
        });
    }

    {
        let reload = reload_apps.clone();
        refresh_btn.connect_clicked(move |_| reload());
    }

    reload_apps();
    window.present();
}

fn main() -> glib::ExitCode {
    let app = adw::Application::builder().application_id(APP_ID).build();
    app.connect_activate(build_ui);
    app.run()
}
