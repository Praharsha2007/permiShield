# PermiShield Progress

## Milestone 1: `appcaps` CLI (headless core) — DONE
- [x] Initialize Cargo workspace (`Cargo.toml`, `crates/appcaps/Cargo.toml`)
- [x] Capability table (`crates/appcaps/src/capabilities.rs`: 6 capabilities as data with `precision`, `override_flags`, `requirements`, `also_grants`)
- [x] Keyfile parser (`crates/appcaps/src/keyfile.rs`: Flatpak INI/semicolon-list parser with negation & `:ro`/`:rw`/`:create` handling)
- [x] Flatpak backend (`crates/appcaps/src/flatpak.rs`: `flatpak list --app`, `flatpak info --show-permissions`, `~/.local/share/flatpak/overrides/{global,<appid>}`)
- [x] Declared-vs-override diff (`crates/appcaps/src/diff.rs`: effective capabilities + raw read-only unmapped permissions with provenance)
- [x] CLI (`crates/appcaps/src/cli.rs`: `appcaps list`, `appcaps show <appid>`)
- [x] Tests (`crates/appcaps/tests/appcaps_tests.rs`: passing against real `flatpak` CLI + golden diff fixture)

## Milestone 2: GTK4 + libadwaita Audit UI — DONE
- [x] Root package `permishield` (`Cargo.toml`, `src/main.rs`) with `gtk4` + `libadwaita` (`v1_5`)
- [x] Sidebar app list with `Flatpak` / `AUR` badges, empty-state `adw::StatusPage`, and refresh button
- [x] Per-app detail view showing the 6 capabilities (with `precision` and `also grants`) and raw read-only unmapped permissions verbatim, grouped by category (`Display & Windowing`, `Network & Sharing`, `D-Bus & IPC`, `Filesystem`, `Devices & Hardware`, `Environment`, `Other`)

## Milestone 3: Sandbox Probe — DONE
- [x] Host-first + sandbox probe (`crates/appcaps/src/probe.rs`: checks host resources first, then `flatpak run --command=sh --devel <appid> -c '...'`)
- [x] Honest verdicts: `HostMissing`, `AccessibleInSandbox`, `BlockedInSandbox`, `SandboxShellUnavailable`
- [x] CLI command `appcaps probe <app-id> [capability-id]`
- [x] "Test Access" button per capability row in GTK4 UI running probe off the main thread
- [x] Unit tests for host probe and sandbox output classification

## Milestone 4: Writes & Undo — DONE
- [x] Override write planner & snapshot/restore (`crates/appcaps/src/override_write.rs`)
- [x] Portal camera permission (`flatpak permission-show` / `flatpak permission-set devices camera`) integrated into `appcaps` inspection, revoke/grant, and Undo snapshot/restore
- [x] CLI commands `appcaps grant <app-id> <capability-id> [--dry-run]` and `appcaps revoke <app-id> <capability-id> [--dry-run]`
- [x] GTK4 UI capability switches with `adw::AlertDialog` preview (exact CLI command, `precision`, `also grants`, copy button, restart warning)
- [x] `adw::ToastOverlay` with **Undo** button restoring the exact pre-write override file snapshot + restart reminder
- [x] Tests for exact command rendering, shared `--device=all` revocation note, and snapshot restore

## AUR (`bwrap`) Backend — DONE
- [x] Updated [AGENTS.md](AGENTS.md) and [README.md](README.md) scope to Flatpak + AUR (`bwrap` wrappers)
- [x] AUR backend ([crates/appcaps/src/aur.rs](crates/appcaps/src/aur.rs)): `pacman -Qm` discovery, `pacman -Qlq` binary lookup, `~/.config/permishield/aur/<pkg>.conf` profiles, `~/.local/bin/<bin>` `bwrap` wrapper scripts, `bwrap` sandbox probe, and snapshot/undo
- [x] Unified `list_all_apps()` / `inspect_entry()` in `appcaps` core, CLI (`list`, `show`, `probe`, `grant`, `revoke`), and GTK4 UI (`AUR` badges + `bwrap` command preview + Undo)
- [x] Tests for `pacman -Qm` parsing, `bwrap` arg/script generation, snapshot restore, and real `list_aur_packages()` execution (10/10 tests passing)

## Differentiator: Version-aware grants & layered diagnosis — DONE
- [x] Capability table stores ordered `GrantOption`s with `min_flatpak` gates: narrow `--device=input` (≥1.15.6) and `--device=usb` (≥1.15.11), with `--device=all` only as an explicit version fallback
- [x] `grants` module ([crates/appcaps/src/grants.rs](crates/appcaps/src/grants.rs)): parse/detect the installed Flatpak version, resolve the narrowest working grant, and explain fallbacks
- [x] `diagnose` module ([crates/appcaps/src/diagnose.rs](crates/appcaps/src/diagnose.rs)): layered host → udev → host-access → sandbox → app/library diagnosis with `Fixable`, `AlreadyAccessible`, `NotFixable`, `Inconclusive` verdicts
- [x] CLI: `appcaps resolve` and `appcaps diagnose`; `grant` defaults to the minimal grant and `--coarse` forces the legacy flag; `revoke` keeps the broad flag so it cannot silently fail
- [x] GTK4 UI: "Diagnose" button renders the layered report; grant confirmation previews the narrowest resolved command plus the version note
- [x] Tests: version parsing, modern/old fallback resolution, minimal-flag presence in `flatpak override --help`, and plan-matches-resolution (20 tests passing)
- [x] README updated: corrected the "all-or-nothing" claim, added "How it differs", version-aware capability table, and the new CLI verbs

## Milestone 5: Polish & Packaging — PARTIAL (files & validation ready)
- [x] Desktop entry ([data/io.github.permishield.PermiShield.desktop](data/io.github.permishield.PermiShield.desktop)) validated with `desktop-file-validate`
- [x] AppStream metainfo ([data/io.github.permishield.PermiShield.metainfo.xml](data/io.github.permishield.PermiShield.metainfo.xml)) validated with `appstreamcli validate --no-net`
- [x] Scalable SVG icon ([data/icons/hicolor/scalable/apps/io.github.permishield.PermiShield.svg](data/icons/hicolor/scalable/apps/io.github.permishield.PermiShield.svg))
- [x] Flatpak manifest ([packaging/io.github.permishield.PermiShield.yml](packaging/io.github.permishield.PermiShield.yml))
- [x] AUR packaging ([packaging/aur/PKGBUILD](packaging/aur/PKGBUILD) and [packaging/aur/.SRCINFO](packaging/aur/.SRCINFO) generated via `makepkg --printsrcinfo`)
- [x] Updated [README.md](README.md) to reflect implemented CLI, GTK4 UI, AUR (`bwrap`) backend, packaging, and current milestone status
- [ ] Build/verify Flatpak bundle (`flatpak-builder` not installed on this machine)
- [ ] Capture screenshots (requires GUI session)

## Documentation & CLI polish — DONE
- [x] Rewrote [README.md](README.md) as a finished-project page: install, GUI/CLI usage, capability reference, diagnosis layers, design principles, scope, packaging, development, testing, and license
- [x] Verified every README example against the real CLI (`show`, `resolve`, `grant --dry-run`, `diagnose`)
- [x] Fixed the broken-pipe panic in `appcaps` output (`list | head`, `show | head`, and `--help | head` now exit cleanly)
- [x] Formatted the workspace with `rustfmt`; `cargo fmt --check` passes
