use std::collections::{BTreeMap, BTreeSet};

use crate::capabilities::{CAPABILITIES, CapabilityDef, ContextRequirement};
use crate::keyfile::{Keyfile, parse_context_token};

/// How a capability's effective state relates to the app's manifest and overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityState {
    /// Granted by the app's declared manifest permissions (not overridden off).
    GrantedByManifest,
    /// Not declared by the app, but enabled via user/global override.
    GrantedByOverride,
    /// Declared by the app, but explicitly negated via user/global override.
    DeniedByOverride,
    /// Neither declared nor granted by override.
    NotGranted,
}

/// Evaluated status of one of the six known capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityStatus {
    pub def: &'static CapabilityDef,
    pub declared: bool,
    pub effective: bool,
    pub state: CapabilityState,
}

/// Provenance of a raw/unmapped permission entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawOrigin {
    Declared,
    Override,
    NegatedByOverride,
}

/// Category for grouping raw, unmapped permissions in the UI and CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RawCategory {
    DisplayAndWindowing,
    NetworkAndSharing,
    DBusAndIpc,
    Filesystem,
    DevicesAndHardware,
    Environment,
    Other,
}

impl RawCategory {
    pub const fn label(self) -> &'static str {
        match self {
            RawCategory::DisplayAndWindowing => "Display & Windowing",
            RawCategory::NetworkAndSharing => "Network & Sharing",
            RawCategory::DBusAndIpc => "D-Bus & IPC",
            RawCategory::Filesystem => "Filesystem",
            RawCategory::DevicesAndHardware => "Devices & Hardware",
            RawCategory::Environment => "Environment",
            RawCategory::Other => "Other",
        }
    }
}

/// A raw, unmapped permission entry shown verbatim and read-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPermission {
    pub section: String,
    pub key: String,
    pub value: String,
    pub origin: RawOrigin,
}

impl RawPermission {
    /// Categorize this raw permission for grouped display without altering its raw value.
    pub fn category(&self) -> RawCategory {
        match self.section.as_str() {
            "Session Bus Policy" | "System Bus Policy" => RawCategory::DBusAndIpc,
            "Environment" => RawCategory::Environment,
            "Context" => match self.key.as_str() {
                "shared" => RawCategory::NetworkAndSharing,
                "filesystems" => RawCategory::Filesystem,
                "devices" => RawCategory::DevicesAndHardware,
                "sockets" => {
                    let base = self.value.strip_prefix('!').unwrap_or(&self.value);
                    match base {
                        "wayland" | "x11" | "fallback-x11" => RawCategory::DisplayAndWindowing,
                        _ => RawCategory::Other,
                    }
                }
                _ => RawCategory::Other,
            },
            _ => RawCategory::Other,
        }
    }
}

/// Full declared-vs-override audit for a single Flatpak application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppAudit {
    pub capabilities: Vec<CapabilityStatus>,
    pub raw_permissions: Vec<RawPermission>,
}

/// Apply `[Context]` list tokens into a set of active raw tokens (keyed by base value).
fn apply_context_tokens(active: &mut BTreeMap<String, String>, tokens: &[&str]) {
    for &token in tokens {
        let (negated, base) = parse_context_token(token);
        if negated {
            active.remove(base);
        } else {
            active.insert(base.to_string(), token.to_string());
        }
    }
}

fn requirements_met(
    context: &BTreeMap<String, BTreeMap<String, String>>,
    reqs: &[ContextRequirement],
) -> bool {
    reqs.iter().all(|req| {
        context
            .get(req.key)
            .is_some_and(|entries| entries.contains_key(req.value))
    })
}

fn is_mapped_context_entry(key: &str, base_value: &str) -> bool {
    CAPABILITIES.iter().any(|cap| {
        cap.requirements
            .iter()
            .any(|req| req.key == key && req.value == base_value)
    })
}

/// Compute the declared-vs-override diff and capability statuses.
pub fn diff_permissions(
    declared: &Keyfile,
    global_override: Option<&Keyfile>,
    user_override: Option<&Keyfile>,
) -> AppAudit {
    let mut context_keys: BTreeSet<String> = BTreeSet::new();
    for kf in [Some(declared), global_override, user_override]
        .into_iter()
        .flatten()
    {
        if let Some(ctx) = kf.sections.get("Context") {
            context_keys.extend(ctx.keys().cloned());
        }
    }

    let mut declared_ctx: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut effective_ctx: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut override_added_ctx: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut override_negated_ctx: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for key in &context_keys {
        let mut decl_map = BTreeMap::new();
        apply_context_tokens(&mut decl_map, &declared.context_list(key));

        let mut eff_map = decl_map.clone();
        for ov in [global_override, user_override].into_iter().flatten() {
            apply_context_tokens(&mut eff_map, &ov.context_list(key));
        }

        let added: BTreeSet<String> = eff_map
            .keys()
            .filter(|b| !decl_map.contains_key(*b))
            .cloned()
            .collect();
        let negated: BTreeSet<String> = decl_map
            .keys()
            .filter(|b| !eff_map.contains_key(*b))
            .cloned()
            .collect();

        declared_ctx.insert(key.clone(), decl_map);
        effective_ctx.insert(key.clone(), eff_map);
        override_added_ctx.insert(key.clone(), added);
        override_negated_ctx.insert(key.clone(), negated);
    }

    let capabilities = CAPABILITIES
        .iter()
        .map(|def| {
            let decl = requirements_met(&declared_ctx, def.requirements);
            let eff = requirements_met(&effective_ctx, def.requirements);
            let state = match (decl, eff) {
                (true, true) => CapabilityState::GrantedByManifest,
                (false, true) => CapabilityState::GrantedByOverride,
                (true, false) => CapabilityState::DeniedByOverride,
                (false, false) => CapabilityState::NotGranted,
            };
            CapabilityStatus {
                def,
                declared: decl,
                effective: eff,
                state,
            }
        })
        .collect();

    let mut raw_permissions = Vec::new();

    // Unmapped [Context] entries
    for key in &context_keys {
        if let Some(eff_map) = effective_ctx.get(key) {
            for (base, raw_val) in eff_map {
                if is_mapped_context_entry(key, base) {
                    continue;
                }
                let origin = if override_added_ctx
                    .get(key)
                    .is_some_and(|s| s.contains(base))
                {
                    RawOrigin::Override
                } else {
                    RawOrigin::Declared
                };
                raw_permissions.push(RawPermission {
                    section: "Context".to_string(),
                    key: key.clone(),
                    value: raw_val.clone(),
                    origin,
                });
            }
        }
        if let Some(neg_set) = override_negated_ctx.get(key) {
            for base in neg_set {
                if is_mapped_context_entry(key, base) {
                    continue;
                }
                let raw_val = declared_ctx
                    .get(key)
                    .and_then(|m| m.get(base))
                    .cloned()
                    .unwrap_or_else(|| base.clone());
                raw_permissions.push(RawPermission {
                    section: "Context".to_string(),
                    key: key.clone(),
                    value: raw_val,
                    origin: RawOrigin::NegatedByOverride,
                });
            }
        }
    }

    // All non-[Context] sections verbatim (e.g. Environment, Session Bus Policy, etc.)
    let mut non_ctx_sections: BTreeSet<String> = BTreeSet::new();
    for kf in [Some(declared), global_override, user_override]
        .into_iter()
        .flatten()
    {
        for sec in kf.sections.keys() {
            if sec != "Context" {
                non_ctx_sections.insert(sec.clone());
            }
        }
    }

    for sec in non_ctx_sections {
        let mut merged: BTreeMap<String, (String, RawOrigin)> = BTreeMap::new();
        if let Some(entries) = declared.sections.get(&sec) {
            for (k, v) in entries {
                merged.insert(k.clone(), (v.clone(), RawOrigin::Declared));
            }
        }
        for ov in [global_override, user_override].into_iter().flatten() {
            if let Some(entries) = ov.sections.get(&sec) {
                for (k, v) in entries {
                    merged.insert(k.clone(), (v.clone(), RawOrigin::Override));
                }
            }
        }
        for (k, (v, origin)) in merged {
            raw_permissions.push(RawPermission {
                section: sec.clone(),
                key: k,
                value: v,
                origin,
            });
        }
    }

    AppAudit {
        capabilities,
        raw_permissions,
    }
}
