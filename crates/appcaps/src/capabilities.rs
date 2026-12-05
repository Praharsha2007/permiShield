use std::fmt;

/// Precision of a Flatpak capability grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precision {
    Fine,
    Coarse,
}

impl fmt::Display for Precision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Precision::Fine => write!(f, "fine"),
            Precision::Coarse => write!(f, "coarse"),
        }
    }
}

/// A specific Flatpak version, used to gate grants that only exist in newer releases.
///
/// `Ord` is derived in field order (major, minor, patch), which is exactly the
/// comparison we need when deciding whether a narrow grant is available.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FlatpakVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl FlatpakVersion {
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl fmt::Display for FlatpakVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// One way to grant a capability, ordered from narrowest to broadest.
///
/// PermiShield does not assume `--device=all` is the only option: modern
/// Flatpak exposes `--device=input` (>= 1.15.6) and `--device=usb` (>= 1.15.11).
/// The resolver in `grants.rs` picks the narrowest option that works on the
/// installed Flatpak version and reports when it had to fall back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantOption {
    /// Short human label, e.g. "input devices only".
    pub label: &'static str,
    /// Exact `flatpak override` flags for this option.
    pub flags: &'static [&'static str],
    /// Minimum Flatpak version that understands these flags (`None` = always).
    pub min_flatpak: Option<FlatpakVersion>,
    /// How wide the grant is.
    pub precision: Precision,
    /// What else this option opens beyond the capability itself.
    pub also_grants: &'static [&'static str],
    /// Extra flags that some apps need in addition (not applied by default).
    pub companions: &'static [&'static str],
    /// Honest one-line caveat about this option.
    pub note: &'static str,
}

/// A single Flatpak `[Context]` key-value requirement for a capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextRequirement {
    /// Key under `[Context]`, e.g. `"devices"`, `"sockets"`, `"filesystems"`.
    pub key: &'static str,
    /// Value required (without negation `!` or `:ro`/`:rw` suffix), e.g. `"all"`, `"pulseaudio"`.
    pub value: &'static str,
}

/// Static definition of one of the six supported capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityDef {
    pub id: &'static str,
    pub name: &'static str,
    /// Broadest / legacy override flags (kept for the coarse, always-supported path).
    pub override_flags: &'static [&'static str],
    pub requirements: &'static [ContextRequirement],
    pub precision: Precision,
    pub also_grants: &'static [&'static str],
    /// Version-gated grants, narrowest first. Never empty.
    pub minimal_grants: &'static [GrantOption],
}

/// The six capabilities supported by PermiShield / `appcaps`, defined strictly as data.
pub const CAPABILITIES: &[CapabilityDef] = &[
    CapabilityDef {
        id: "gamepads",
        name: "Gamepads / controllers",
        override_flags: &["--device=all"],
        requirements: &[ContextRequirement {
            key: "devices",
            value: "all",
        }],
        precision: Precision::Coarse,
        also_grants: &["webcam", "/dev/kvm", "USB", "raw HID"],
        minimal_grants: &[
            GrantOption {
                label: "input devices only",
                flags: &["--device=input"],
                min_flatpak: Some(FlatpakVersion::new(1, 15, 6)),
                precision: Precision::Fine,
                also_grants: &["keyboard/mouse event nodes your user can read"],
                companions: &["--filesystem=/run/udev:ro"],
                note: "Narrowest grant. Some Chromium/udev-based apps also need /run/udev visible.",
            },
            GrantOption {
                label: "all devices (legacy fallback)",
                flags: &["--device=all"],
                min_flatpak: None,
                precision: Precision::Coarse,
                also_grants: &["webcam", "/dev/kvm", "USB", "raw HID"],
                companions: &[],
                note: "Only choice on Flatpak older than 1.15.6.",
            },
        ],
    },
    CapabilityDef {
        id: "microphone",
        name: "Microphone",
        override_flags: &["--socket=pulseaudio"],
        requirements: &[ContextRequirement {
            key: "sockets",
            value: "pulseaudio",
        }],
        precision: Precision::Coarse,
        also_grants: &["speaker output", "monitor sources"],
        minimal_grants: &[GrantOption {
            label: "PulseAudio/PipeWire socket",
            flags: &["--socket=pulseaudio"],
            min_flatpak: None,
            precision: Precision::Coarse,
            also_grants: &["speaker output", "monitor sources"],
            companions: &[],
            note: "Flatpak has one audio socket; recording and playback share it.",
        }],
    },
    CapabilityDef {
        id: "camera",
        name: "Camera",
        override_flags: &["--device=all"],
        requirements: &[ContextRequirement {
            key: "devices",
            value: "all",
        }],
        precision: Precision::Coarse,
        also_grants: &["controllers", "/dev/kvm", "USB"],
        minimal_grants: &[GrantOption {
            label: "all devices (no narrow static camera grant)",
            flags: &["--device=all"],
            min_flatpak: None,
            precision: Precision::Coarse,
            also_grants: &["controllers", "/dev/kvm", "USB"],
            companions: &[],
            note: "Flatpak has no device=camera; the precise path is the Camera portal, which this tool leaves out of scope.",
        }],
    },
    CapabilityDef {
        id: "usb-serial",
        name: "USB / serial devices",
        override_flags: &["--device=all", "--filesystem=/dev/bus/usb"],
        requirements: &[
            ContextRequirement {
                key: "devices",
                value: "all",
            },
            ContextRequirement {
                key: "filesystems",
                value: "/dev/bus/usb",
            },
        ],
        precision: Precision::Coarse,
        also_grants: &["controllers", "webcam", "/dev/kvm"],
        minimal_grants: &[
            GrantOption {
                label: "USB devices only",
                flags: &["--device=usb"],
                min_flatpak: Some(FlatpakVersion::new(1, 15, 11)),
                precision: Precision::Fine,
                also_grants: &["/dev/bus/usb raw access your user can read"],
                companions: &[],
                note: "Narrowest for raw USB. Serial (/dev/ttyUSB*) may still need a filesystem grant.",
            },
            GrantOption {
                label: "all devices + /dev/bus/usb (legacy fallback)",
                flags: &["--device=all", "--filesystem=/dev/bus/usb"],
                min_flatpak: None,
                precision: Precision::Coarse,
                also_grants: &["controllers", "webcam", "/dev/kvm"],
                companions: &[],
                note: "Fallback for Flatpak older than 1.15.11 and for serial ports.",
            },
        ],
    },
    CapabilityDef {
        id: "files-home",
        name: "Files in home",
        override_flags: &["--filesystem=home"],
        requirements: &[ContextRequirement {
            key: "filesystems",
            value: "home",
        }],
        precision: Precision::Fine,
        also_grants: &["entire home directory"],
        minimal_grants: &[GrantOption {
            label: "home directory",
            flags: &["--filesystem=home"],
            min_flatpak: None,
            precision: Precision::Fine,
            also_grants: &["entire home directory"],
            companions: &[],
            note: "Prefer a narrower --filesystem=<path> for one folder when possible.",
        }],
    },
    CapabilityDef {
        id: "files-host",
        name: "Files on the host",
        override_flags: &["--filesystem=host"],
        requirements: &[ContextRequirement {
            key: "filesystems",
            value: "host",
        }],
        precision: Precision::Coarse,
        also_grants: &["everything except system paths"],
        minimal_grants: &[GrantOption {
            label: "host filesystem",
            flags: &["--filesystem=host"],
            min_flatpak: None,
            precision: Precision::Coarse,
            also_grants: &["everything except system paths"],
            companions: &[],
            note: "Prefer --filesystem=/specific/path whenever the app allows it.",
        }],
    },
];

/// Look up a capability definition by id.
pub fn capability(id: &str) -> Option<&'static CapabilityDef> {
    CAPABILITIES.iter().find(|c| c.id == id)
}
