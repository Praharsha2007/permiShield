# PermiShield

**Find out why a Flatpak app can't see your controller, mic, camera, or files — and fix it in one click, without lying to you.**

> Status: alpha — `appcaps` CLI, GTK4/libadwaita UI, Flatpak & AUR (`bwrap`) backends, version-aware minimal grants, layered sandbox diagnosis, and undoable writes are implemented.

---

## The problem

You install Godot from the software centre. It launches from the app menu like any other app. You plug in an Xbox controller, hit Play in your project, and nothing happens.

The controller works in the browser hardware tester. It works in system settings. It doesn't work in Godot.

After an hour of searching you find the answer: Godot was installed as a Flatpak, and sandboxes can't see `/dev/input`. The advice you find is usually:

```
flatpak override --user --device=all org.godotengine.Godot
```

That works — but on newer Flatpak a narrower `--device=input` exists, and the forum answer never mentions it. You didn't know it was a Flatpak. You didn't know the app ID. And nothing told you what that command actually opened.

## The trap

The obvious solution is a permissions dashboard with a switch labelled *Allow Gamepads*. That switch is a lie, and the lie is structural:

| | Flatpak | Snap | Portals |
| --- | --- | --- | --- |
| Model | deny-by-default flags, freely overridable | capability graph: plugs ↔ slots | runtime, per-action consent |
| State lives in | `~/.local/share/flatpak/overrides/<appid>` | snapd connection state (root/polkit) | permission store |
| "Gamepads" means | `--device=input` on Flatpak ≥1.15.6; `--device=all` (→ also webcam, `/dev/kvm`, USB, hidraw) only as a fallback | `joystick` plug (exact) | doesn't exist |
| Revocable? | yes, arbitrarily | only disconnect; `snap refresh` may re-connect | yes, at runtime |
| Blast radius of one toggle | large | small | n/a |

Flatpak's device control used to be effectively all-or-nothing (`dri`, `kvm`, `shm`, `all`). Newer Flatpak added `--device=input` (1.15.6+) and `--device=usb` (1.15.11+), but most guides and tools still reach for `--device=all` — and on older systems that is genuinely the only choice. The correct fix depends on the Flatpak version in front of you, and almost nothing tells you which flags that version understands.

So a toggle isn't the product. **Choosing the narrowest grant your system can actually honour — and making the tradeoff visible — is the product.**

## What it does

Four verbs, in order of importance:

1. **Audit.** One honest, read-only view of what a Flatpak app can actually reach — declared permissions versus your overrides, in plain language.
2. **Diagnose.** Walk the stack: host presence, `/run/udev`, whether *your user* can read the node, the live sandbox, and the app/library behaviour. Report which layer blocks and whether a grant can even help — including "no grant will fix this."
3. **Resolve.** Pick the narrowest grant the installed Flatpak actually understands (`--device=input` / `--device=usb` where available, `--device=all` only as a version fallback) and explain the choice.
4. **Fix.** One toggle. The exact command is rendered before it is applied, it can be copied out, and it is reversible.

The escape hatch is the point. When this tool falls behind, you are never stuck — the raw command is on screen. That is what separates it from a GUI that quietly rots.

## How it differs

Flatseal and the KDE permission KCM edit Flatpak permissions; they do not diagnose a running sandbox and do not choose a grant based on your Flatpak version. Bubblejail, SAM and bubbler sandbox native and AppImage apps with `bwrap`; they do not unify Flatpak and AUR packages behind one headless core. PermiShield is the diagnostic layer plus the AUR path: it names the blocking layer, resolves the narrowest grant your system can honour, and says plainly when no grant can fix the problem.

## The demo

The whole project exists to make this 60 seconds possible:

1. `flatpak install` Godot.
2. Launch it, plug in a controller, press Play — nothing happens.
3. Open PermiShield: **"`/dev/input` is not present inside the sandbox."**
4. Flip *Gamepads / Controllers*. The confirmation shows:

   ```
   flatpak override --user --device=input org.godotengine.Godot
   ```

   with the note: *smallest grant for Flatpak 1.18.4 — also exposes keyboard/mouse event nodes your user can read. If the app still can't see the pad, add `--filesystem=/run/udev:ro`.*

5. Restart Godot. The controller works.

Step 4 is the part most permission tools skip: it picks the narrowest flag *your* Flatpak actually understands, and tells you what it gives away. On an older Flatpak it falls back to `--device=all` and says so.

## Scope

**In:** Flatpak and Arch Linux AUR packages (`bwrap` wrappers). Six capabilities. Read-only audit, version-aware minimal grants, layered diagnosis, static overrides / `bwrap` profiles, and the sandbox probe.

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

Each row carries a **precision** label. Coarse grants spell out what else they open. The **grant** column shows the narrowest option, with the version at which it becomes available; older Flatpak falls back to the broad flag.

| Capability | Smallest Flatpak grant | Precision | Also grants |
| --- | --- | --- | --- |
| Gamepads / controllers | `--device=input` (≥1.15.6), else `--device=all` | fine / coarse fallback | keyboard/mouse event nodes your user can read; the fallback also opens webcam, `/dev/kvm`, USB, raw HID |
| Microphone | `--socket=pulseaudio` | coarse | speaker output, monitor sources |
| Camera | `--device=all` (no narrow static device grant; the Camera portal is the precise path and is out of scope) | coarse | controllers, `/dev/kvm`, USB |
| USB / serial devices | `--device=usb` (≥1.15.11), else `--device=all` + `--filesystem=/dev/bus/usb` | fine / coarse fallback | `/dev/bus/usb` raw access your user can read; the fallback also opens controllers, webcam, `/dev/kvm` |
| Files in home | `--filesystem=home` | fine | entire home directory |
| Files on the host | `--filesystem=host` | coarse | everything except system paths |

Some udev/Chromium-based apps also need `--filesystem=/run/udev:ro`; the resolver surfaces that as a *companion* but does not apply it by default, so the smallest grant stays the default.

Anything outside this table — `--env`, `--allow=`, exotic sockets — is displayed verbatim from the manifest or override file and is read-only. No invented labels, ever.

## Architecture

```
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

`appcaps diagnose` wraps the probe in a layered model — host presence, `/run/udev`, whether your user can open the node, the sandbox, and the app/library hotplug caveat — so it can distinguish "the sandbox is blocking this" from "no grant will help" and from "the grant is already there; the app is the problem."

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
cargo run --bin appcaps -- diagnose <app-id> [capability-id]
cargo run --bin appcaps -- resolve <app-id> [capability-id]
cargo run --bin appcaps -- grant <app-id> <capability-id> [--dry-run] [--coarse]
cargo run --bin appcaps -- revoke <app-id> <capability-id> [--dry-run]

# GTK4 + libadwaita UI
cargo run
```

Packaging files are in [packaging/](packaging/): an AUR `PKGBUILD` (`packaging/aur/PKGBUILD`) and a Flatpak manifest (`packaging/io.github.permishield.PermiShield.yml`).

## Testing

The capability table is the thing most likely to rot, so it gets tested against reality rather than against mocks:

- Install a fixture app per capability, apply the mapping, and assert the effective permissions by running the probe.
- Assert every emitted flag exists in `flatpak override --help` for the pinned version — including the narrow `--device=input` / `--device=usb` flags.
- Unit-test the version-gated resolver: modern Flatpak gets the narrow grant, older Flatpak falls back with an explicit note.
- Golden tests for the declared-versus-override diff.

Scoped to what one person can maintain: a fixture suite, not a container matrix.
