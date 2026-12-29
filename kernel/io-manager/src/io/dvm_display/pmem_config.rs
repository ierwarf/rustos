//! Verify the fixed virtio-pmem range before allowing a capability to name
//! it. A second pmem device (the display atlas) does not attest this range.
use crate::arch::pci::PciDevice;
use crate::driver::mmio;

const VIRTIO_VENDOR: u16 = 0x1af4;
const PMEM_DEVICE: u16 = 0x105b;
const PCI_STATUS_CAPABILITIES: u16 = 1 << 4;
const PCI_CAP_VENDOR: u8 = 0x09;
const VIRTIO_DEVICE_CFG: u8 = 4;
const PMEM_CONFIG_BYTES: u64 = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ConfigWindow {
    bar: usize,
    offset: u64,
    length: u64,
}

/// Resolve the conventional virtio device-specific capability. Follow at
/// most 48 aligned entries; malformed or ambiguous lists fail closed.
fn device_config(read_byte: impl Fn(u8) -> u8, read_word: impl Fn(u8) -> u32) -> Option<ConfigWindow> {
    let mut cap = read_byte(0x34);
    let mut visited = 0u64;
    let mut config = None;
    while cap != 0 {
        if cap < 0x40 || cap & 3 != 0 {
            return None;
        }
        let bit = 1u64 << (cap / 4);
        if visited & bit != 0 {
            return None;
        }
        visited |= bit;
        if read_byte(cap) == PCI_CAP_VENDOR {
            let size = read_byte(cap + 2);
            if size < 4 || usize::from(cap) + usize::from(size) > 256 {
                return None;
            }
            if read_byte(cap + 3) == VIRTIO_DEVICE_CFG {
                if size < 16 || config.is_some() {
                    return None;
                }
                let bar = usize::from(read_byte(cap + 4));
                let offset = u64::from(read_word(cap + 8));
                let length = u64::from(read_word(cap + 12));
                if bar >= 6 || offset & 3 != 0 || length < PMEM_CONFIG_BYTES {
                    return None;
                }
                config = Some(ConfigWindow { bar, offset, length });
            }
        }
        cap = read_byte(cap + 1);
    }
    config
}

fn read_range(device: PciDevice) -> Option<(u64, u64)> {
    if device.vendor_id() != VIRTIO_VENDOR || device.device_id() != PMEM_DEVICE
        || device.header_type() != 0 || device.read_u16(0x06) & PCI_STATUS_CAPABILITIES == 0
    {
        return None;
    }
    let cfg = device_config(|offset| device.read_u8(offset), |offset| device.read_u32(offset))?;
    let bar = device.resource(cfg.bar)?;
    if bar.is_io || bar.start == 0 || cfg.offset.checked_add(cfg.length)? > bar.size
        || kernel_mm::api::phys::range_overlaps_boot_usable(bar.start, bar.size)
    {
        return None;
    }
    let phys = bar.start.checked_add(cfg.offset)?;
    let ptr = mmio::map_uncached(phys, PMEM_CONFIG_BYTES as usize).cast::<u32>();
    if ptr.is_null() {
        return None;
    }
    let read = |index| {
        // SAFETY: the matched PCI resource contains these four aligned words,
        // mapped uncached for the life of these reads. The VMM's pmem start
        // and length are immutable for this installed device, not a mailbox.
        unsafe { u32::from_le(ptr.add(index).read_volatile()) }
    };
    let start = u64::from(read(0)) | (u64::from(read(1)) << 32);
    let bytes = u64::from(read(2)) | (u64::from(read(3)) << 32);
    mmio::unmap(ptr.cast());
    Some((start, bytes))
}

const MAX_CACHED_PMEM_RANGES: usize = 4;

struct CachedPmemRanges {
    ranges: [(u64, u64); MAX_CACHED_PMEM_RANGES],
    len: usize,
    overflowed: bool,
}

static CACHED_PMEM_RANGES: spin::Once<CachedPmemRanges> = spin::Once::new();

fn scan_pmem_ranges() -> CachedPmemRanges {
    let mut cached = CachedPmemRanges {
        ranges: [(0, 0); MAX_CACHED_PMEM_RANGES],
        len: 0,
        overflowed: false,
    };
    crate::arch::pci::visit_devices(|device| {
        if let Some(range) = read_range(device) {
            if cached.len < MAX_CACHED_PMEM_RANGES {
                cached.ranges[cached.len] = range;
                cached.len += 1;
            } else {
                cached.overflowed = true;
            }
        }
        false
    });
    cached
}

fn has_exact_range_in(cached: &[(u64, u64)], start: u64, bytes: u64) -> bool {
    cached.contains(&(start, bytes))
}

pub(super) fn has_exact_range(start: u64, bytes: u64) -> bool {
    // virtio-pmem ranges are immutable for the lifetime of the installed device;
    // cache them once so frequent callers (e.g. render-node open) never remap
    // BARs and trigger global TLB shootdowns.
    let cached = CACHED_PMEM_RANGES.call_once(scan_pmem_ranges);
    if has_exact_range_in(&cached.ranges[..cached.len], start, bytes) {
        return true;
    }
    if !cached.overflowed {
        return false;
    }
    let mut found = false;
    crate::arch::pci::visit_devices(|device| {
        found = read_range(device) == Some((start, bytes));
        found
    });
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_space() -> [u8; 256] {
        let mut bytes = [0; 256];
        bytes[0x34] = 0x60;
        bytes[0x60..0x70].copy_from_slice(&[PCI_CAP_VENDOR, 0, 16, VIRTIO_DEVICE_CFG, 4, 0, 0, 0,
            0, 0x20, 0, 0, 0x10, 0, 0, 0]);
        bytes
    }

    fn parse(bytes: &[u8; 256]) -> Option<ConfigWindow> {
        device_config(|n| bytes[usize::from(n)], |n| {
            let n = usize::from(n);
            u32::from_le_bytes(bytes[n..n + 4].try_into().unwrap())
        })
    }

    #[test]
    fn parses_bounded_aligned_device_config() {
        assert_eq!(parse(&config_space()), Some(ConfigWindow { bar: 4, offset: 0x2000, length: 16 }));
        assert!(has_exact_range_in(&[(0x2_0000_0000, 0x4000_0000)], 0x2_0000_0000, 0x4000_0000));
        assert!(!has_exact_range_in(&[(0x2_0000_0000, 0x4000_0000)], 0x2_0000_0000, 0x2000_0000));
    }

    #[test]
    fn refuses_truncated_misaligned_and_cyclic_caps() {
        for (offset, value) in [(0x34, 0xfc), (0x61, 0x60), (0x62, 15), (0x64, 6), (0x68, 1), (0x6c, 15)] {
            let mut bytes = config_space();
            bytes[offset] = value;
            assert!(parse(&bytes).is_none(), "accepted {offset:#x}={value:#x}");
        }
        let mut bytes = config_space();
        bytes[0x61] = 0xfc;
        bytes[0xfc..0x100].copy_from_slice(&[PCI_CAP_VENDOR, 0, 16, VIRTIO_DEVICE_CFG]);
        assert!(parse(&bytes).is_none());
    }
}
