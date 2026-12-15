#[path = "address_mapping.rs"]
mod mapping;

pub use mapping::{
    KERNEL_IMAGE_PHYS_BASE, KERNEL_IMAGE_WINDOW, KERNEL_IMAGE_WINDOW_SIZE, KERNEL_VIRT_OFFSET,
    higher_half_addr,
};

use mapping::KernelImageMapping;

static KERNEL_IMAGE_MAPPING: KernelImageMapping = KernelImageMapping::new();

/// BSP-only publication before switching CR3 or starting APs. The direct-map
/// offset remains fixed; only image pointers use this independently chosen base.
pub fn publish_kernel_image_mapping(base: u64, size: u64) {
    assert!(
        KERNEL_IMAGE_MAPPING.try_publish(base, size).is_ok(),
        "invalid or duplicate kernel image mapping publication"
    );
}

pub fn kernel_image_addr(physical: u64) -> u64 {
    KERNEL_IMAGE_MAPPING.kernel_image_addr(physical)
}

pub fn lower_half_addr(addr: u64) -> u64 {
    KERNEL_IMAGE_MAPPING.lower_half_addr(addr)
}

#[cfg(test)]
mod tests {
    use super::mapping::{
        KERNEL_IMAGE_PHYS_BASE, KERNEL_IMAGE_WINDOW, KERNEL_VIRT_OFFSET, KernelImageMapping,
        PublishError, higher_half_addr, image_physical_addr,
    };
    use super::lower_half_addr;

    #[test]
    fn direct_map_translation_round_trips_its_supported_window() {
        for physical in [0, 4096, (1_u64 << 39) - 1] {
            assert_eq!(lower_half_addr(higher_half_addr(physical)), physical);
        }
    }

    #[test]
    fn image_translation_does_not_confuse_direct_map_or_window_gaps() {
        let base = KERNEL_IMAGE_WINDOW + 0x4000_0000;
        let size = 0x800000;
        assert_eq!(
            image_physical_addr(base + 123, base, size),
            Some(0x200000 + 123)
        );
        for addr in [base - 1, base + size, KERNEL_VIRT_OFFSET + 0x200000] {
            assert_eq!(image_physical_addr(addr, base, size), None);
        }
        assert_eq!(image_physical_addr(0, 0, size), None);
    }

    #[test]
    #[should_panic(expected = "exceeds higher-half window")]
    fn direct_map_translation_rejects_wrapping_input() {
        let _ = higher_half_addr(KERNEL_VIRT_OFFSET - 1);
    }

    #[test]
    fn duplicate_publication_cannot_corrupt_published_size() {
        let mapping = KernelImageMapping::new();
        let base1 = KERNEL_IMAGE_WINDOW + 0x2000_0000;
        let size1 = 0x40_0000;
        let base2 = KERNEL_IMAGE_WINDOW + 0x6000_0000;
        let size2 = 0x80_0000;
        assert_eq!(mapping.try_publish(base1, size1), Ok(()));
        assert_eq!(
            mapping.try_publish(base2, size2),
            Err(PublishError::AlreadyPublished)
        );
        assert_eq!(mapping.snapshot(), Some((base1, size1)));
        assert_eq!(
            mapping.kernel_image_addr(KERNEL_IMAGE_PHYS_BASE + 0x1000),
            base1 + 0x1000
        );
    }
}
