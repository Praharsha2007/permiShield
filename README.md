<div align="center">
  <img src="data/icons/hicolor/scalable/apps/io.github.permishield.PermiShield.svg" width="96" alt="PermiShield icon" />
  <h1>PermiShield</h1>
  <p><strong>Find out why a Flatpak app can't see your controller, mic, camera, or files — and fix it honestly.</strong></p>
  <p>
    <img alt="Version 0.1.0" src="https://img.shields.io/badge/version-0.1.0-success" />
    <img alt="Rust 2024" src="https://img.shields.io/badge/rust-2024-orange?logo=rust" />
    <img alt="GTK 4" src="https://img.shields.io/badge/GTK-4-blue?logo=gtk" />
    <img alt="Flatpak and AUR" src="https://img.shields.io/badge/backends-Flatpak%20%2B%20AUR-4a90d9" />
    <img alt="LGPL-2.1-or-later" src="https://img.shields.io/badge/license-LGPL--2.1--or--later-blue" />
  </p>
</div>

PermiShield is a permission auditor and fixer for sandboxed Linux apps. It shows what a Flatpak can actually reach, diagnoses **which layer** is blocking a device or file, and applies the narrowest reversible grant the installed Flatpak understands. Arch AUR packages are handled by generated `bwrap` wrappers from the same headless core.

**Status:** `0.1.0` — feature-complete for the six capabilities below, with a headless CLI and a GTK4/libadwaita desktop app.

## Contents

- [Why PermiShield](#why-permishield)
- [Features](#features)
- [Supported capabilities](#supported-capabilities)
- [Install](#install)
- [Usage](#usage)
- [How it works](#how-it-works)
- [Design principles](#design-principles)
- [Scope and non-goals](#scope-and-non-goals)
- [Project layout](#project-layout)
- [Development](#development)
- [Testing with real apps](#testing-with-real-apps)
- [Packaging](#packaging)
- [Contributing](#contributing)
- [License](#license)
- [Related projects](#related-projects)

## Why PermiShield

Your controller works in the browser, in system settings, and in every native game. Inside a Flatpak it is invisible. The advice you find online is usually:

```bash
flatpak override --user --device=all org.godotengine.Godot
```

That works — but on Flatpak 1.15.6 and newer there is a narrower `--device=input` grant. On older systems `--device=all` really is the only choice. Nothing tells you which one applies to **your** machine, or what the broad flag gives away.

The same pattern repeats for microphones, cameras, USB devices, and files. A toggle labelled *Allow Gamepads* is a lie unless it also says *and the webcam, `/dev/kvm`, USB, and raw HID*. PermiShield makes that tradeoff visible, chooses the smallest grant your Flatpak can honour, and shows the exact command before anything is written.

## Features

- **Audit** — declared permissions versus effective permissions, in plain language.
- **Diagnose** — walk the stack from the host to the live sandbox and report which layer is blocking, including when no grant can fix the problem.
- **Resolve** — pick the narrowest grant the installed Flatpak understands, with an explicit fallback note when a narrow flag is unavailable.
- **Fix** — preview the exact `flatpak override` command, apply it, and undo it from a snapshot.
- **AUR support** — discover foreign packages with `pacman -Qm` and generate reversible `bwrap` wrappers for them.
- **Honest by default** — unmapped permissions are shown raw and read-only; there are no security scores or launcher badges.
- **Headless core** — `appcaps` is a first-class CLI; the GTK4 app is a renderer over the same logic.

## Supported capabilities

Each capability has a precision label. Coarse grants spell out what else they open. The **narrowest grant** column shows what PermiShield prefers; the fallback is used only when the installed Flatpak is too old for the narrow flag.

| Capability | ID | Narrowest grant | Precision | Also grants |
| --- | --- | --- | --- | --- |
| Gamepads / controllers | `gamepads` | `--device=input` (Flatpak ≥ 1.15.6), else `--device=all` | fine / coarse fallback | keyboard/mouse event nodes your user can read; the fallback also opens webcam, `/dev/kvm`, USB, raw HID |
| Microphone | `microphone` | `--socket=pulseaudio` | coarse | speaker output, monitor sources |
| Camera | `camera` | `--device=all` plus the portal `devices/camera` permission | coarse | controllers, `/dev/kvm`, USB |
| USB / serial devices | `usb-serial` | `--device=usb` (Flatpak ≥ 1.15.11), else `--device=all` + `--filesystem=/dev/bus/usb` | fine / coarse fallback | raw USB access your user can read; the fallback also opens controllers, webcam, `/dev/kvm`; serial ports may still need a filesystem grant |
| Files in home | `files-home` | `--filesystem=home` | fine | entire home directory |
| Files on the host | `files-host` | `--filesystem=host` | coarse | everything except system paths |

Some udev/Chromium-based apps also need `--filesystem=/run/udev:ro`. PermiShield surfaces that as a companion flag but does not apply it by default, so the smallest grant stays the default.

Anything outside this table — `--env`, `--allow=`, exotic sockets — is displayed verbatim from the manifest or override file and is read-only. No invented labels, ever.

## Install

Build from source:

```bash
git clone https://github.com/Praharsha2007/permiShield.git
cd permiShield
cargo build --release

sudo install -Dm755 target/release/permishield /usr/local/bin/permishield
sudo install -Dm755 target/release/appcaps /usr/local/bin/appcaps
```

To add PermiShield to your application menu, install the desktop entry, metainfo, and icon as well:

```bash
sudo install -Dm644 data/io.github.permishield.PermiShield.desktop \
  /usr/share/applications/io.github.permishield.PermiShield.desktop
sudo install -Dm644 data/io.github.permishield.PermiShield.metainfo.xml \
  /usr/share/metainfo/io.github.permishield.PermiShield.metainfo.xml
sudo install -Dm644 data/icons/hicolor/scalable/apps/io.github.permishield.PermiShield.svg \
  /usr/share/icons/hicolor/scalable/apps/io.github.permishield.PermiShield.svg
```

Or run everything in place without installing:

```bash
cargo run                              # GTK4 desktop app
cargo run --bin appcaps -- list        # headless CLI
```

### Requirements

- Rust 1.85+ (the workspace uses edition 2024)
- GTK4 and libadwaita development packages
- `flatpak` for the Flatpak backend
- `bwrap` (bubblewrap) for the AUR backend
- `pacman` for AUR discovery on Arch Linux

On Arch Linux:

```bash
sudo pacman -S --needed base-devel gtk4 libadwaita flatpak bubblewrap
```

## Usage

### Desktop app

```bash
permishield
```

1. Pick a Flatpak or AUR package from the sidebar.
2. Review the six capabilities, their precision, and the raw unmapped permissions.
3. Use **Diagnose** / **Test access** to probe the host and the live sandbox.
4. Toggle a capability, review the exact command and its caveats, then apply.
5. Restart the app. If the fix is wrong, press **Undo** in the toast.

Overrides never apply to an already-running instance. PermiShield always reminds you to restart the app.

### CLI

| Command | What it does |
| --- | --- |
| `appcaps list` | List installed Flatpak apps and AUR packages. |
| `appcaps show <app-id>` | Show declared vs effective capabilities and raw unmapped permissions. |
| `appcaps probe <app-id> [capability-id]` | Probe the host, then the live sandbox. |
| `appcaps diagnose <app-id> [capability-id]` | Layered diagnosis: host → udev → host access → sandbox → app/library. |
| `appcaps resolve <app-id> [capability-id]` | Show the narrowest grant for the installed Flatpak version. |
| `appcaps grant <app-id> <capability-id> [--dry-run] [--coarse]` | Apply the narrowest grant; `--coarse` forces the legacy broad flag. |
| `appcaps revoke <app-id> <capability-id> [--dry-run]` | Revoke a capability; the broad flag is negated so the grant cannot silently remain. |

#### Example: audit an app

```console
$ appcaps show org.gnome.Snapshot
Capabilities for org.gnome.Snapshot:
  - Gamepads / controllers   [not granted       ] precision: coarse | also grants: webcam, /dev/kvm, USB, raw HID
      smallest grant: flatpak override --user --device=input org.gnome.Snapshot  (fine, input devices only)
  - Microphone               [granted (manifest)] precision: coarse | also grants: speaker output, monitor sources
      smallest grant: flatpak override --user --socket=pulseaudio org.gnome.Snapshot  (coarse, PulseAudio/PipeWire socket)
  - Camera                   [not granted       ] precision: coarse | also grants: controllers, /dev/kvm, USB
      smallest grant: flatpak override --user --device=all org.gnome.Snapshot  (coarse, all devices (no narrow static camera grant))
  - USB / serial devices     [not granted       ] precision: coarse | also grants: controllers, webcam, /dev/kvm
      smallest grant: flatpak override --user --device=usb org.gnome.Snapshot  (fine, USB devices only)
  ...

Unmapped permissions (raw, read-only):
  - [Context] devices=dri (declared)
  - [Context] filesystems=xdg-pictures/Camera:create (declared)
  - [Context] filesystems=xdg-videos/Camera:create (declared)
  - [Context] shared=ipc (declared)
  - [Context] sockets=fallback-x11 (declared)
  - [Context] sockets=wayland (declared)
```

#### Example: see why a grant was chosen

```console
$ appcaps resolve org.gnome.Snapshot gamepads
Detected Flatpak 1.18.4.

Gamepads / controllers (gamepads)
  chosen:      input devices only  ->  --device=input
  precision:   fine
  also grants: keyboard/mouse event nodes your user can read
  companions:  --filesystem=/run/udev:ro  (needed by some apps, not applied by default)
  note:        Smallest grant that works on Flatpak 1.18.4: input devices only.
  all options:
    * --device=input                         needs Flatpak >= 1.15.6    available
      --device=all                           always available           available
  command:     flatpak override --user --device=input org.gnome.Snapshot
```

#### Example: preview a camera fix

```console
$ appcaps grant org.gnome.Snapshot camera --dry-run
Command:     flatpak override --user --device=all org.gnome.Snapshot && flatpak permission-set devices camera org.gnome.Snapshot yes
Grant:       all devices (no narrow static camera grant) (coarse)
Also grants: controllers, /dev/kvm, USB
Note:        Smallest grant that works on Flatpak 1.18.4: all devices (no narrow static camera grant).
Dry run: no changes applied.
```

## How it works

```text
                 ┌────────────────────────────┐
                 │   GTK4 + libadwaita UI     │
                 │ audit·diagnose·resolve·fix │
                 └─────────────┬──────────────┘
                               │
                 ┌─────────────▼──────────────┐
                 │      appcaps core          │
                 │  capability table (data)   │
                 │  version-aware resolver    │
                 │  flatpak + aur/bwrap       │
                 │  effective-state diff      │
                 │  layered diagnosis + probe │
                 └─────────────┬──────────────┘
                               │
           flatpak CLI · bwrap · overrides · /dev
```

The core is usable headless. `appcaps` is a CLI first and the GUI is a renderer over it — which keeps the logic testable and means the interesting part isn't trapped in a window.

### Sources of truth

- **Flatpak**
  - `flatpak list --app --columns=application,name,version,installation,origin`
  - `flatpak info --show-permissions <app-id>` — declared permissions
  - `~/.local/share/flatpak/overrides/<app-id>` — user overrides (keyfile)
  - `flatpak permission-show <app-id>` — portal camera permission
  - The live sandbox, for the probe
- **AUR (`bwrap` wrappers)**
  - `pacman -Qm` — foreign/AUR package discovery
  - `~/.config/permishield/aur/<pkg>.conf` — per-package capability profile
  - `~/.local/bin/<bin>` — generated reversible `bwrap` wrapper scripts

### Diagnosis layers

A plain probe answers *is the resource visible inside the sandbox?* PermiShield answers the more useful question: *which layer is actually blocking, and will a grant fix it?*

- **Host** — does the device or path exist at all?
- **udev** — is `/run/udev` visible to the app?
- **Host access** — can your user open the node?
- **Sandbox** — is it visible inside the app's actual sandbox?
- **App/library** — can the app even notice a device plugged in after launch?

The result is one of four verdicts: `FIXABLE`, `ALREADY ACCESSIBLE`, `NOT FIXABLE BY A GRANT`, or `INCONCLUSIVE`. The tool says "no grant will help" rather than pretending.

The sandbox probe is read-only and short-lived:

```bash
flatpak run --command=sh --devel <app-id> -c 'ls /dev/input; ls /dev/hidraw*'
```

`--devel` is often required for tools that live in the SDK rather than the runtime. If the app cannot spawn a shell, the probe reports that honestly.

## Design principles

1. **Narrowest grant first.** Read the installed Flatpak version and choose the smallest flag it understands. Fall back to `--device=all` only when necessary, and say so.
2. **Show the command before writing.** Every write renders the exact CLI command, precision, and caveats.
3. **Every write is reversible.** Undo restores the exact pre-write override file and the previous portal camera state.
4. **Never invent labels.** Unmapped permissions are shown raw and read-only.
5. **No security scores, no launcher badges.** Show facts and consequences instead.
6. **Restart is part of the fix.** Overrides do not apply to a running instance, so the UI always says so.

## Scope and non-goals

**In:** Flatpak and Arch Linux AUR packages (`bwrap` wrappers). Six capabilities. Read-only audit, version-aware minimal grants, layered diagnosis, static overrides / `bwrap` profiles, and the sandbox probe.

| Not doing | Why |
| --- | --- |
| Snap support | Structurally different model (plugs/slots, polkit, store-gated auto-connect). Unifying it honestly is a second product, not a feature. |
| General portal management | A third, runtime consent model. The only portal integration is the camera permission needed by the camera capability. |
| System-wide overrides | Requires polkit escalation for a case almost no user hits. User scope covers the actual problem. |
| Launcher badges | Needs GNOME Shell or compositor patching. The badge lives in this app. |
| Security scores | Scores get gamed and ignored. Show facts and consequences instead. |
| A 150-row permission matrix | Six capabilities, done exactly, with everything else shown raw and read-only. |

Cutting Snap and general portal support is part of the design argument: a tool that claims unified coverage and gets one backend subtly wrong is worse than a tool with a stated boundary.

### How it differs

Flatseal and the KDE permission KCM edit Flatpak permissions; they do not diagnose a running sandbox and do not choose a grant based on your Flatpak version. Bubblejail, SAM, and bubbler sandbox native and AppImage apps with `bwrap`; they do not unify Flatpak and AUR packages behind one headless core. PermiShield is the diagnostic layer plus the AUR path: it names the blocking layer, resolves the narrowest grant your system can honour, and says plainly when no grant can fix the problem.

## Project layout

```text
.
├── crates/appcaps/              # headless core + CLI
│   ├── src/
│   │   ├── capabilities.rs      # six capabilities + version-gated grants
│   │   ├── grants.rs            # narrowest-grant resolver
│   │   ├── diagnose.rs          # layered host → sandbox diagnosis
│   │   ├── diff.rs              # declared vs effective permissions
│   │   ├── flatpak.rs           # Flatpak backend
│   │   ├── aur.rs               # AUR / bwrap backend
│   │   ├── probe.rs             # host + sandbox probe
│   │   ├── override_write.rs    # write plans, snapshots, undo
│   │   ├── keyfile.rs           # Flatpak keyfile parser
│   │   └── cli.rs               # appcaps CLI
│   └── tests/                   # integration tests against real CLIs
├── src/main.rs                  # GTK4 + libadwaita UI
├── data/                        # desktop entry, AppStream metainfo, icon
├── packaging/                   # Flatpak manifest, AUR PKGBUILD
└── Cargo.toml
```

## Development

```bash
cargo build --release          # core + CLI + GTK4 UI
cargo test --workspace         # unit + integration tests
cargo fmt --check              # formatting
cargo run                      # GTK4 UI
cargo run --bin appcaps -- list
```

The tests deliberately use the real `flatpak` and `pacman` CLIs where it matters, plus golden fixtures for the permission diff. They require those tools on `PATH`.

### Testing with real apps

Small Flatpak fixtures that exercise each capability:

| Area | App | Size | Why it is useful |
| --- | --- | --- | --- |
| Camera | `org.gnome.Snapshot` | 6.3 MB | Camera portal permission; declares `pulseaudio` and `dri` |
| Microphone | `org.gnome.SoundRecorder` | 442 KB | Declares `sockets=pulseaudio` |
| Files on host | `org.gnome.TextEditor` | 2.5 MB | Declares `filesystems=host` |
| Gamepads | `org.DolphinEmu.dolphin-emu` | 55 MB | Declares `devices=all`; real controller demo |
| USB / serial | `io.github.KangLin.SerialPortAssistant` | 4.9 MB | Declares `devices=all` but not `/dev/bus/usb`, so USB/serial starts ungranted |
| AUR | `cbonsai-git` | tiny | Real `/usr/bin` binary; safe wrapper test |

```bash
flatpak install flathub \
  org.gnome.SoundRecorder \
  org.gnome.TextEditor \
  io.github.KangLin.SerialPortAssistant \
  org.DolphinEmu.dolphin-emu
```

The in-sandbox probe needs the app's SDK because it uses `flatpak run --devel`. For the GNOME apps above:

```bash
flatpak install flathub org.gnome.Sdk//51
```

Without the SDK, `appcaps diagnose` reports `INCONCLUSIVE` and the host-layer findings still work.

## Packaging

The repository ships distribution metadata:

- Desktop entry: [`data/io.github.permishield.PermiShield.desktop`](data/io.github.permishield.PermiShield.desktop)
- AppStream metainfo: [`data/io.github.permishield.PermiShield.metainfo.xml`](data/io.github.permishield.PermiShield.metainfo.xml)
- Scalable icon: [`data/icons/hicolor/scalable/apps/io.github.permishield.PermiShield.svg`](data/icons/hicolor/scalable/apps/io.github.permishield.PermiShield.svg)
- Flatpak manifest: [`packaging/io.github.permishield.PermiShield.yml`](packaging/io.github.permishield.PermiShield.yml)
- AUR `PKGBUILD`: [`packaging/aur/PKGBUILD`](packaging/aur/PKGBUILD)

Validate the desktop metadata with:

```bash
desktop-file-validate data/io.github.permishield.PermiShield.desktop
appstreamcli validate --no-net data/io.github.permishield.PermiShield.metainfo.xml
```

The included packaging files are ready for packagers; no binary packages are published yet.

## Contributing

Issues and pull requests are welcome.

- Run `cargo test --workspace` before sending a change.
- Keep logic in the `appcaps` core, not in the GTK layer.
- Never invent a friendly label for a permission the tool cannot back.
- Add tests against real CLI output or fixtures, not mocks.

## License

PermiShield is licensed under the **GNU Lesser General Public License v2.1 or later** (LGPL-2.1-or-later). See the [GNU LGPL 2.1 text](https://www.gnu.org/licenses/old-licenses/lgpl-2.1.html) and the license metadata in [`Cargo.toml`](Cargo.toml).

## Related projects

- [Flatseal](https://github.com/tchx84/Flatseal) — Flatpak permission editor.
- [flatpak-kcm](https://invent.kde.org/plasma/flatpak-kcm) — KDE's Flatpak permission settings module.
- [Bubblejail](https://github.com/igo95862/bubblejail) — bwrap-based sandboxing for native apps.
