# AGENTS.md

## Status: greenfield
Before starting work on this project, go through the progress.md. whenever u finish a small part of the work, update it in the prrogress.md
This repo contains **only `README.md`**. There is no `Cargo.toml`, no source, no CI, and no git repository. Everything else is intent described in `README.md`. Verify before referencing files that do not exist yet, and keep `README.md` in sync when scope changes.

## Ignore the inherited project guidance

`/home/harsha/AGENTS.md` has a "Project-Specific Guidance" section covering `nitrostack-cli`, an MCP server, `src/widgets`, and `CalculatorTools.convertTemperature`. **That belongs to a different project** — none of it applies here.

The same file also instructs prefixing every command with `rtk`. **`rtk` is not installed on this machine** — every `rtk <cmd>` exits 127. Run commands bare.

## Toolchain (verified on this machine)

| | |
| --- | --- |
| rustc / cargo | 1.99.x |
| gtk4 | 4.24.1 (dev pkg via `pkg-config`) |
| libadwaita-1 | 1.10.0 (dev pkg via `pkg-config`) |
| flatpak | 1.18.4, `flathub` remote configured |
| bwrap | `/usr/bin/bwrap` (used for AUR package sandboxing) |
| snap | **not installed** — reinforces no-Snap scope |

## Environment gotchas

- **Zero Flatpak apps are installed** (`flatpak list --app` is empty), so the audit UI has nothing to render. Install a small fixture app before testing; avoid Godot (multi-GB) unless a demo needs it.
- Overrides live at `~/.local/share/flatpak/overrides/<appid>` (keyfile). Snapshot that file in tests, or test against a throwaway app ID — a bad test can silently change real permissions.
- **Overrides never apply to a running instance.** Any UI that grants a permission must tell the user to restart the app; forgetting this is the most common way these tools feel broken.
- The probe needs a shell inside the real sandbox:
  `flatpak run --command=sh --devel <appid> -c 'ls /dev/input'`
  `--devel` is often required for tools that live in the SDK rather than the runtime. Expect some apps to refuse; report that rather than failing silently.

## Non-negotiable design constraints

These come from `README.md` and are the product. Do not "simplify" them away:

1. **Flatpak + AUR (`bwrap` wrappers) only.** Do not add Snap or portal support. AUR packages (`pacman -Qm`) are unsandboxed by default; PermiShield manages them by generating reversible `bwrap` wrapper scripts in `~/.local/bin/` backed by `~/.config/permishield/aur/<pkg>.conf`.
2. **Six capabilities, each with a `precision` label and an "also grants" caveat.** `--device=all` is coarse and also opens the webcam, `/dev/kvm`, USB and raw HID — never present it as "gamepads only".
3. **Every write renders the exact CLI command before applying**, and is reversible.
4. **Unmapped permissions are shown raw and read-only.** Never invent a friendly label for a flag you cannot back.
5. **No security scores, no launcher badges.**

## Intended layout

- `appcaps` core: capability table (as data, not `if` branches), Flatpak backend, declared-vs-override diff, sandbox probe. Headless and CLI-first.
- The GTK4/libadwaita app is a thin renderer over the core. Keep logic out of the GTK layer.

Intended commands once the crate exists: `cargo build --release`, `cargo run --bin appcaps -- list`. No test suite exists yet; when adding one, assert against real `flatpak` output and fixtures, not mocks.
