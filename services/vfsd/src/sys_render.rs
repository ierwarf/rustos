//! Read-only `/sys` identity files for the DVM's virtio-gpu render node.
//!
//! libdrm (and so Mesa's loader, GBM and Chrome's render-node finder) never
//! asks the node itself who it is: it reads `/sys/dev/char/<maj>:<min>/device`
//! for the bus type, the PCI slot name and the PCI ids. This module serves the
//! smallest tree that answers those reads, with values taken from the real
//! virtio-gpu device the DVM render worker opened (`DvmGpuRpcIdentity`, carried
//! to vfsd by `PROC_FACTS_OP_RENDER_IDENTITY`). Nothing is invented: when the
//! worker is not ready there is no identity and no render node tree at all.
//!
//! The tree is deliberately flatter than Linux's: `device` is a directory
//! holding both the bus tag (`subsystem` -> `virtio`) and the PCI attributes,
//! because sysfs symlink traversal is not implemented. libdrm treats a failed
//! `device/..` subsystem read as "virtio-pci", which is the truth here.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Character device of the render node (`/dev/dri/renderD128`).
pub const RENDER_MAJOR: u32 = 226;
pub const RENDER_MINOR: u32 = 128;
const NODE_DIR: &str = "/sys/dev/char/226:128";

/// Wire form of `driver_domain_protocol::DvmGpuRpcIdentity::encode`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RenderIdentity {
    pub vendor_id: u16,
    pub device_id: u16,
    pub subvendor_id: u16,
    pub subdevice_id: u16,
    pub domain: u16,
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub revision: u8,
}

impl RenderIdentity {
    pub const ENCODED_BYTES: usize = 16;

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::ENCODED_BYTES || bytes[14] != 0 || bytes[15] != 0 {
            return None;
        }
        let word = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        let identity = Self {
            vendor_id: word(0),
            device_id: word(2),
            subvendor_id: word(4),
            subdevice_id: word(6),
            domain: word(8),
            bus: bytes[10],
            dev: bytes[11],
            func: bytes[12],
            revision: bytes[13],
        };
        (identity.vendor_id != 0 && identity.vendor_id != 0xffff && identity.dev < 32 && identity.func < 8)
            .then_some(identity)
    }

    fn slot_name(&self) -> String {
        format!("{:04x}:{:02x}:{:02x}.{}", self.domain, self.bus, self.dev, self.func)
    }

    /// Bus subsystem under `/sys/bus` matching the DVM's real render device:
    /// virtio-gpu (`0x1af4`) reports `virtio`; physical PCI GPUs (e.g. AMD
    /// `0x1002`) report `pci` so libdrm/Mesa select native `radeonsi`.
    fn bus_name(&self) -> &'static str {
        if self.vendor_id == 0x1af4 { "virtio" } else { "pci" }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SysKind {
    Dir,
    File,
    Symlink,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SysNode {
    Dir(Vec<(String, SysKind)>),
    File(Vec<u8>),
    Symlink(String),
}

fn dir(entries: &[(&str, SysKind)]) -> Option<SysNode> {
    Some(SysNode::Dir(entries.iter().map(|(name, kind)| (String::from(*name), *kind)).collect()))
}

fn file(text: String) -> Option<SysNode> {
    Some(SysNode::File(text.into_bytes()))
}

/// Whether `slot` has the canonical lowercase PCI slot form `dddd:bb:dd.f`.
fn is_pci_slot_component(slot: &str) -> bool {
    let b = slot.as_bytes();
    if b.len() != 12 || b[4] != b':' || b[7] != b':' || b[10] != b'.' {
        return false;
    }
    let is_lower_hex = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
    b[0..4].iter().all(|&c| is_lower_hex(c))
        && b[5..7].iter().all(|&c| is_lower_hex(c))
        && b[8..10].iter().all(|&c| is_lower_hex(c))
        && (b'0'..=b'7').contains(&b[11])
}

/// Whether `path` names a regular file of the render-node tree, independent of
/// whether the worker is ready (existence then comes from [`lookup`]).
pub fn is_file_path(path: &str) -> bool {
    if let Some(rest) = path.strip_prefix(NODE_DIR) {
        return matches!(
            rest,
            "/uevent"
                | "/device/uevent"
                | "/device/vendor"
                | "/device/device"
                | "/device/subsystem_vendor"
                | "/device/subsystem_device"
                | "/device/revision"
        );
    }
    if let Some(rest) = path.strip_prefix("/sys/bus/pci/devices/") {
        if let Some((slot, attr)) = rest.split_once('/') {
            return is_pci_slot_component(slot)
                && matches!(
                    attr,
                    "uevent"
                        | "vendor"
                        | "device"
                        | "subsystem_vendor"
                        | "subsystem_device"
                        | "revision"
                        | "class"
                );
        }
    }
    false
}

/// Looks `path` up in the render-node tree. With no identity only the empty
/// `/sys/dev`, `/sys/dev/char` and `/sys/bus` containers exist.
pub fn lookup(path: &str, identity: Option<&RenderIdentity>) -> Option<SysNode> {
    use SysKind::{Dir, File, Symlink};
    match path {
        "/sys/dev" => return dir(&[("char", Dir)]),
        "/sys/bus" => {
            return match identity {
                Some(id) => dir(&[(id.bus_name(), Dir)]),
                None => dir(&[]),
            };
        }
        "/sys/bus/virtio" if identity.is_some_and(|id| id.bus_name() == "virtio") => {
            return dir(&[]);
        }
        "/sys/bus/pci" if identity.is_some_and(|id| id.bus_name() == "pci") => {
            return dir(&[("devices", Dir)]);
        }
        "/sys/bus/pci/devices" if identity.is_some_and(|id| id.bus_name() == "pci") => {
            let slot = identity?.slot_name();
            return Some(SysNode::Dir(alloc::vec![(slot, Dir)]));
        }
        "/sys/dev/char" => {
            return if identity.is_some() { dir(&[("226:128", Dir)]) } else { dir(&[]) };
        }
        _ => {}
    }
    let identity = identity?;
    if identity.bus_name() == "pci" {
        if let Some(rest) = path.strip_prefix("/sys/bus/pci/devices/") {
            let slot = identity.slot_name();
            let after_slot = rest.strip_prefix(slot.as_str())?;
            return match after_slot {
                "" => dir(&[
                    ("drm", Dir),
                    ("uevent", File),
                    ("vendor", File),
                    ("device", File),
                    ("subsystem_vendor", File),
                    ("subsystem_device", File),
                    ("revision", File),
                    ("class", File),
                ]),
                "/drm" => dir(&[("renderD128", Dir)]),
                "/drm/renderD128" => dir(&[]),
                "/uevent" => file(format!(
                    "PCI_ID={:04X}:{:04X}\nPCI_SUBSYS_ID={:04X}:{:04X}\nPCI_SLOT_NAME={}\n",
                    identity.vendor_id,
                    identity.device_id,
                    identity.subvendor_id,
                    identity.subdevice_id,
                    slot
                )),
                "/vendor" => file(format!("{:#06x}\n", identity.vendor_id)),
                "/device" => file(format!("{:#06x}\n", identity.device_id)),
                "/subsystem_vendor" => file(format!("{:#06x}\n", identity.subvendor_id)),
                "/subsystem_device" => file(format!("{:#06x}\n", identity.subdevice_id)),
                "/revision" => file(format!("{:#04x}\n", identity.revision)),
                "/class" => file(String::from("0x030000\n")),
                _ => None,
            };
        }
    }
    let rest = path.strip_prefix(NODE_DIR)?;
    match rest {
        "" => dir(&[("uevent", File), ("device", Dir)]),
        "/uevent" => file(format!("MAJOR={RENDER_MAJOR}\nMINOR={RENDER_MINOR}\nDEVNAME=dri/renderD128\n")),
        "/device" => dir(&[
            ("drm", Dir),
            ("subsystem", Symlink),
            ("uevent", File),
            ("vendor", File),
            ("device", File),
            ("subsystem_vendor", File),
            ("subsystem_device", File),
            ("revision", File),
        ]),
        "/device/drm" => dir(&[("renderD128", Dir)]),
        "/device/drm/renderD128" => dir(&[]),
        "/device/subsystem" => Some(SysNode::Symlink(format!("/sys/bus/{}", identity.bus_name()))),
        "/device/uevent" => file(format!(
            "PCI_ID={:04X}:{:04X}\nPCI_SUBSYS_ID={:04X}:{:04X}\nPCI_SLOT_NAME={}\n",
            identity.vendor_id,
            identity.device_id,
            identity.subvendor_id,
            identity.subdevice_id,
            identity.slot_name()
        )),
        "/device/vendor" => file(format!("{:#06x}\n", identity.vendor_id)),
        "/device/device" => file(format!("{:#06x}\n", identity.device_id)),
        "/device/subsystem_vendor" => file(format!("{:#06x}\n", identity.subvendor_id)),
        "/device/subsystem_device" => file(format!("{:#06x}\n", identity.subdevice_id)),
        "/device/revision" => file(format!("{:#04x}\n", identity.revision)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> RenderIdentity {
        RenderIdentity {
            vendor_id: 0x1af4,
            device_id: 0x1050,
            subvendor_id: 0x1af4,
            subdevice_id: 0x1100,
            domain: 0,
            bus: 0,
            dev: 3,
            func: 0,
            revision: 1,
        }
    }

    fn text(path: &str) -> String {
        match lookup(path, Some(&identity())) {
            Some(SysNode::File(bytes)) => String::from_utf8(bytes).unwrap(),
            other => panic!("{path}: {other:?}"),
        }
    }

    #[test]
    fn decode_matches_the_protocol_encoding() {
        let mut bytes = [0u8; 16];
        bytes[0..2].copy_from_slice(&0x1af4u16.to_le_bytes());
        bytes[2..4].copy_from_slice(&0x1050u16.to_le_bytes());
        bytes[4..6].copy_from_slice(&0x1af4u16.to_le_bytes());
        bytes[6..8].copy_from_slice(&0x1100u16.to_le_bytes());
        bytes[11] = 3;
        bytes[13] = 1;
        assert_eq!(RenderIdentity::decode(&bytes), Some(identity()));
        bytes[15] = 1;
        assert_eq!(RenderIdentity::decode(&bytes), None);
        assert_eq!(RenderIdentity::decode(&[0; 16]), None);
        assert_eq!(RenderIdentity::decode(&[0; 4]), None);
    }

    #[test]
    fn libdrm_reads_are_answered_from_the_identity() {
        assert_eq!(text("/sys/dev/char/226:128/uevent"), "MAJOR=226\nMINOR=128\nDEVNAME=dri/renderD128\n");
        assert_eq!(
            text("/sys/dev/char/226:128/device/uevent"),
            "PCI_ID=1AF4:1050\nPCI_SUBSYS_ID=1AF4:1100\nPCI_SLOT_NAME=0000:00:03.0\n"
        );
        assert_eq!(text("/sys/dev/char/226:128/device/vendor"), "0x1af4\n");
        assert_eq!(text("/sys/dev/char/226:128/device/device"), "0x1050\n");
        assert_eq!(text("/sys/dev/char/226:128/device/subsystem_vendor"), "0x1af4\n");
        assert_eq!(text("/sys/dev/char/226:128/device/subsystem_device"), "0x1100\n");
        assert_eq!(text("/sys/dev/char/226:128/device/revision"), "0x01\n");
        assert_eq!(
            lookup("/sys/dev/char/226:128/device/subsystem", Some(&identity())),
            Some(SysNode::Symlink(String::from("/sys/bus/virtio")))
        );
        assert!(matches!(lookup("/sys/dev/char/226:128/device/drm", Some(&identity())), Some(SysNode::Dir(_))));
        // The node's own directory has no `subsystem`, so `device/..` reads as
        // the PCI parent to libdrm.
        assert_eq!(lookup("/sys/dev/char/226:128/subsystem", Some(&identity())), None);
    }

    #[test]
    fn file_classifier_agrees_with_lookup() {
        let id = identity();
        let mut stack = alloc::vec![String::from("/sys/dev/char/226:128")];
        while let Some(path) = stack.pop() {
            match lookup(&path, Some(&id)).unwrap() {
                SysNode::Dir(entries) => {
                    for (name, _) in entries {
                        stack.push(format!("{path}/{name}"));
                    }
                }
                SysNode::File(_) => assert!(is_file_path(&path), "{path}"),
                SysNode::Symlink(_) => assert!(!is_file_path(&path), "{path}"),
            }
        }
        assert!(!is_file_path("/sys/dev/char/226:128/device"));
        assert!(!is_file_path("/sys/dev/char/226:129/uevent"));
    }

    #[test]
    fn without_an_identity_only_empty_containers_exist() {
        assert_eq!(lookup("/sys/dev/char", None), Some(SysNode::Dir(Vec::new())));
        assert_eq!(lookup("/sys/bus", None), Some(SysNode::Dir(Vec::new())));
        assert_eq!(lookup("/sys/dev/char/226:128", None), None);
        assert_eq!(lookup("/sys/dev/char/226:128/device/vendor", None), None);
        assert_eq!(lookup("/sys/bus/virtio", None), None);
        assert_eq!(lookup("/sys/bus/pci", None), None);
        assert_eq!(lookup("/sys/dev/char/226:129", Some(&identity())), None);
    }

    #[test]
    fn physical_amd_gpu_identity_reports_pci_bus() {
        let amd = RenderIdentity {
            vendor_id: 0x1002,
            device_id: 0x1900,
            subvendor_id: 0x1043,
            subdevice_id: 0x1d4d,
            domain: 0,
            bus: 0,
            dev: 8,
            func: 0,
            revision: 0x05,
        };
        assert_eq!(
            lookup("/sys/bus", Some(&amd)),
            Some(SysNode::Dir(alloc::vec![(String::from("pci"), SysKind::Dir)]))
        );
        assert_eq!(
            lookup("/sys/bus/pci", Some(&amd)),
            Some(SysNode::Dir(alloc::vec![(String::from("devices"), SysKind::Dir)]))
        );
        assert_eq!(
            lookup("/sys/bus/pci/devices", Some(&amd)),
            Some(SysNode::Dir(alloc::vec![(String::from("0000:00:08.0"), SysKind::Dir)]))
        );
        assert_eq!(
            lookup("/sys/bus/pci/devices/0000:00:08.0/vendor", Some(&amd)),
            Some(SysNode::File(b"0x1002\n".to_vec()))
        );
        assert_eq!(
            lookup("/sys/bus/pci/devices/0000:00:08.0/device", Some(&amd)),
            Some(SysNode::File(b"0x1900\n".to_vec()))
        );
        assert_eq!(
            lookup("/sys/bus/pci/devices/0000:00:08.0/class", Some(&amd)),
            Some(SysNode::File(b"0x030000\n".to_vec()))
        );
        assert!(is_file_path("/sys/bus/pci/devices/0000:00:08.0/vendor"));
        assert!(is_file_path("/sys/bus/pci/devices/0000:00:08.0/class"));
        assert!(!is_file_path("/sys/bus/pci/devices/0000:00:08.0/drm"));
        assert_eq!(lookup("/sys/bus/virtio", Some(&amd)), None);
        assert_eq!(
            lookup("/sys/dev/char/226:128/device/subsystem", Some(&amd)),
            Some(SysNode::Symlink(String::from("/sys/bus/pci")))
        );
        assert_eq!(
            lookup("/sys/dev/char/226:128/device/uevent", Some(&amd)),
            Some(SysNode::File(
                b"PCI_ID=1002:1900\nPCI_SUBSYS_ID=1043:1D4D\nPCI_SLOT_NAME=0000:00:08.0\n".to_vec()
            ))
        );
    }
}
