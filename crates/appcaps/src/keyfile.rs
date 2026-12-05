use std::collections::BTreeMap;

/// Parsed representation of a Flatpak metadata/permissions/override keyfile.
///
/// Preserves sections and key-value pairs verbatim so unmapped permissions
/// can be displayed raw and read-only without inventing labels.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Keyfile {
    pub sections: BTreeMap<String, BTreeMap<String, String>>,
}

impl Keyfile {
    /// Parse an INI-like Flatpak keyfile string (e.g. `flatpak info --show-permissions`
    /// or `~/.local/share/flatpak/overrides/<appid>`).
    pub fn parse(input: &str) -> Self {
        let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut current_section = String::new();

        for raw_line in input.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') && line.len() >= 2 {
                current_section = line[1..line.len() - 1].trim().to_string();
                sections.entry(current_section.clone()).or_default();
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim().to_string();
                let val = v.trim().to_string();
                sections
                    .entry(current_section.clone())
                    .or_default()
                    .insert(key, val);
            }
        }

        Self { sections }
    }

    /// Split a `;`-delimited list value from `[Context]` into trimmed non-empty tokens.
    pub fn context_list(&self, key: &str) -> Vec<&str> {
        let Some(ctx) = self.sections.get("Context") else {
            return Vec::new();
        };
        let Some(val) = ctx.get(key) else {
            return Vec::new();
        };
        split_semicolon_list(val)
    }
}

/// Split a `;`-delimited Flatpak keyfile list into non-empty trimmed items.
pub fn split_semicolon_list(raw: &str) -> Vec<&str> {
    raw.split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Normalize a Flatpak `[Context]` token by stripping leading `!` (if negated)
/// and trailing `:ro` / `:rw` / `:create` access qualifier on filesystems.
///
/// Returns `(is_negated, base_value)`.
pub fn parse_context_token(token: &str) -> (bool, &str) {
    let (negated, rest) = match token.strip_prefix('!') {
        Some(r) => (true, r),
        None => (false, token),
    };
    let base = match rest.rsplit_once(':') {
        Some((prefix, mode)) if matches!(mode, "ro" | "rw" | "create") => prefix,
        _ => rest,
    };
    (negated, base)
}
