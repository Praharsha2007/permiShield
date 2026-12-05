# PermiShield

**Find out why a Flatpak app can't see your controller, mic, camera, or files — and fix it in one click, without lying to you.**

> Status: alpha — `appcaps` CLI, GTK4/libadwaita UI, Flatpak & AUR (`bwrap`) backends, sandbox probe, and undoable writes are implemented.

---

## The problem

You install Godot from the software centre. It launches from the app menu like any other app. You plug in an Xbox controller, hit Play in your project, and nothing happens.

The controller works in the browser hardware tester. It works in system settings. It doesn't work in Godot.

After an hour of searching you find the answer: Godot was installed as a Flatpak, and sandboxes can't see `/dev/input`. The fix is

```
flatpak override --user --device=all org.godotengine.Godot
```

You didn't know it was a Flatpak. You didn't know the app ID. And nothing told you what that command actually opened.

## The trap

The obvious solution is a permissions dashboard with a switch labelled *Allow Gamepads*. That switch is a lie, and the lie is structural:

| | Flatpak | Snap | Portals |
| --- | --- | --- | --- |
| Model | deny-by-default flags, freely overridable | capability graph: plugs ↔ slots | runtime, per-action consent |
| State lives in | `~/.local/share/flatpak/overrides/<appid>` | snapd connection state (root/polkit) | permission store |
| "Gamepads" means | `--device=all` → **also webcam, `/dev/kvm`, USB, hidraw** | `joystick` plug (exact) | doesn't exist |
| Revocable? | yes, arbitrarily | only disconnect; `snap refresh` may re-connect | yes, at runtime |
| Blast radius of one toggle | large | small | n/a |

Flatpak's device control is effectively all-or-nothing (`dri`, `kvm`, `shm`, `all` — there is no clean "input only"). The technically correct fix for a controller is the same flag that opens your webcam.

So a toggle isn't the product. **Making the tradeoff visible is the product.**

## What it does

Three verbs, in order of importance:

1. **Audit.** One honest, read-only view of what a Flatpak app can actually reach — declared permissions versus your overrides, in plain language.
2. **Diagnose.** Probe the *host* first (is the device even present? is `/dev/hidraw*` readable?), then probe *inside the running sandbox*. Report a verdict instead of a guess. This is the part nothing else does, and it still tells the truth when the capability table is stale.
3. **Fix.** One toggle. The exact command is rendered before it is applied, it can be copied out, and it is reversible.

The escape hatch is the point. When this tool falls behind, you are never stuck — the raw command is on screen. That is what separates it from a GUI that quietly rots.

## The demo

The whole project exists to make this 60 seconds possible:

1. `flatpak install` Godot.
2. Launch it, plug in a controller, press Play — nothing happens.
3. Open PermiShield: **"`/dev/input` is not present inside the sandbox."**
4. Flip *Gamepads / Controllers*. The confirmation shows:

   ```
   flatpak override --user --device=all org.godotengine.Godot
   ```

   with the caveat: *also grants webcam, `/dev/kvm`, USB and raw HID.*

5. Restart Godot. The controller works.

Step 4 is the part no existing tool does. It tells you what it is about to give away.

## Scope

**In:** Flatpak and Arch Linux AUR packages (`bwrap` wrappers). Six capabilities. Read-only audit, static overrides / `bwrap` profiles, and the sandbox probe.

**Out, deliberately:**

| Not doing | Why |
| --- | --- |
| Snap support | Structurally different model (plugs/slots, polkit, store-gated auto-connect). Unifying it honestly is a second product, not a feature. |
| Portal permissions | A third, runtime consent model. Mixing it into a static-override UI is exactly the "unified but wrong" failure this project exists to avoid. |
| System-wide overrides | Requires polkit escalation for a case almost no user hits. User scope covers the actual problem. |
| Launcher badges | Needs GNOME Shell or compositor patching. The badge lives in this app, and the README says so. |
| Security scores | Scores get gamed and ignored. Show facts and consequences instead. |
| A 150-row permission matrix | Six capabilities, done exactly, with everything else shown raw and read-only. |

Cutting Snap and portals *is* the design argument. A tool that claims unified coverage and gets one of three backends subtly wrong is worse than a tool with a stated boundary.

## Capabilities

Each row carries a **precision** label. Coarse grants spell out what else they open.

| Capability | Flatpak override | Precision | Also grants |
| --- | --- | --- | --- |
| Gamepads / controllers | `--device=all` | coarse | webcam, `/dev/kvm`, USB, raw HID |
| Microphone | `--socket=pulseaudio` | coarse | speaker output, monitor sources |
| Camera | `--device=all` | coarse | controllers, `/dev/kvm`, USB |
| USB / serial devices | `--device=all` + `--filesystem=/dev/bus/usb` | coarse | controllers, webcam, `/dev/kvm` |
| Files in home | `--filesystem=home` | fine | entire home directory |
| Files on the host | `--filesystem=host` | coarse | everything except system paths |

Anything outside this table — `--env`, `--allow=`, exotic sockets — is displayed verbatim from the manifest or override file and is read-only. No invented labels, ever.

## Architecture

```
                 ┌────────────────────────────┐
                 │   GTK4 + libadwaita UI     │
                 │  audit · diagnose · fix    │
                 └─────────────┬──────────────┘
                               │
                 ┌─────────────▼──────────────┐
                 │      appcaps core          │
                 │  capability table (data)   │
                 │  flatpak + aur/bwrap       │
                 │  effective-state diff      │
                 │  sandbox probe             │
                 └─────────────┬──────────────┘
                               │
           flatpak CLI · bwrap · overrides · /dev
```

The core is usable headless. `appcaps` is a CLI first and the GUI is a renderer over it — which keeps the logic testable and means the interesting part isn't trapped in a window.

**Sources of truth**

- Flatpak:
  - `flatpak list --app --columns=application,name,version,installation,origin`
  - `flatpak info --show-permissions <appid>` — declared permissions
  - `~/.local/share/flatpak/overrides/<appid>` — user overrides (keyfile)
  - The live sandbox, for the probe
- AUR (`bwrap` wrappers):
  - `pacman -Qm` — foreign/AUR package discovery
  - `~/.config/permishield/aur/<pkg>.conf` — per-package capability profile
  - `~/.local/bin/<bin>` — generated reversible `bwrap` wrapper scripts

**The probe** is read-only and short-lived. It spawns a shell in the app's actual sandbox and looks:

```
flatpak run --command=sh --devel <appid> -c 'ls /dev/input; ls /dev/hidraw*'
```

`--devel` is often required for tools that live in the SDK rather than the runtime. If the app itself can't spawn a shell, the probe reports that honestly rather than pretending.

## Stack

**GTK4 + libadwaita, Rust (`gtk4-rs`).**

- No WebKitGTK dependency, no JS stack, small footprint.
- Distro and Flatpak packaging are routine; a system tool should install like one.
- `gio` covers process spawning and file watching cleanly.

**Not Tauri.** It buys a WebView runtime and a front-end toolchain for zero benefit — there is no web content here.

## Build

```bash
cargo build --release          # appcaps core + CLI + GTK4 UI
cargo test                     # unit + integration tests

# CLI (appcaps)
cargo run --bin appcaps -- list
cargo run --bin appcaps -- show <app-id>
cargo run --bin appcaps -- probe <app-id> [capability-id]
cargo run --bin appcaps -- grant <app-id> <capability-id> [--dry-run]
cargo run --bin appcaps -- revoke <app-id> <capability-id> [--dry-run]

# GTK4 + libadwaita UI
cargo run
```

Packaging files are in [packaging/](packaging/): an AUR `PKGBUILD` (`packaging/aur/PKGBUILD`) and a Flatpak manifest (`packaging/io.github.permishield.PermiShield.yml`).

## Testing

The capability table is the thing most likely to rot, so it gets tested against reality rather than against mocks:

- Install a fixture app per capability, apply the mapping, and assert the effective permissions by running the probe.
- Assert every emitted flag exists in `flatpak override --help` for the pinned version.
- Golden tests for the declared-versus-override diff.

Scoped to what one person can maintain: a fixture suite, not a container matrix.

## Roadmap

| Milestone | Status | Scope |
| --- | --- | --- |
| **1** | Done | `appcaps` CLI: list apps, effective capabilities, declared-vs-override diff. No GUI. |
| **2** | Done | GTK4 audit UI: app list with Flatpak/AUR badges, per-app detail, raw flags shown verbatim. |
| **3** | Done | The probe. "Test access" runs inside the sandbox and reports a verdict. |
| **4** | Done | Writes: six capabilities, command preview, undo. |
| **AUR** | Done | Arch Linux AUR (`pacman -Qm`) discovery, `bwrap` wrapper generation, probe, and undo. |
| **5** | In progress | Desktop entry, metainfo, icon, AUR `PKGBUILD`, and Flatpak manifest ready; bundle verification & screenshots remaining. |

## Why not just use Flatseal?

Flatseal is healthy and widely installed, and `flatpak-kcm` now covers Plasma natively. Neither does diagnosis, and both organise by Flatpak's technical axes (Shared, Sockets, Filesystem, Devices) rather than by what you were trying to do.

This project doesn't try to replace them. It answers a different question: **not "what are this app's permissions?" but "why is this app broken, and what is the smallest change that fixes it?"**

## Licence

TBD — LGPL-2.1-or-later recommended, for compatibility with the KDE and GNOME components this would sit beside.
