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
    pub override_flags: &'static [&'static str],
    pub requirements: &'static [ContextRequirement],
    pub precision: Precision,
    pub also_grants: &'static [&'static str],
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
    },
];
