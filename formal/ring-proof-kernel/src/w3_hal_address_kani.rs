//! Kani harnesses over verbatim kernel address-translation arithmetic
//! (`kernel/lowlevel/src/address_mapping.rs`).

use crate::kani_src::w3_hal_address::{
    KERNEL_IMAGE_PHYS_BASE, KERNEL_IMAGE_WINDOW, KERNEL_IMAGE_WINDOW_SIZE, KERNEL_VIRT_OFFSET,
    image_physical_addr, lower_half_addr_with, try_higher_half_addr, try_kernel_image_addr_with,
    validate_kernel_image_mapping,
};

/// For ANY direct-map physical address below the image window offset (`< 1 TiB`)
/// and ANY valid published `(base, size)`, `try_higher_half_addr` never wraps,
/// lands strictly below `KERNEL_IMAGE_WINDOW` (disjoint from `[base, base+size)`),
/// is idempotent, and `lower_half_addr_with` recovers the exact physical address.
#[kani::proof]
fn w3_hal_address_direct_map_disjoint_and_roundtrips() {
    let base: u64 = kani::any();
    let size: u64 = kani::any();
    let phys: u64 = kani::any();

    // Wrapping inputs must be rejected by `try_higher_half_addr`.
    if phys < KERNEL_VIRT_OFFSET && phys > u64::MAX - KERNEL_VIRT_OFFSET {
        assert!(try_higher_half_addr(phys).is_none());
        kani::cover!(true);
        return;
    }

    // Direct-map window: `[0, KERNEL_IMAGE_WINDOW - KERNEL_VIRT_OFFSET)` = `[0, 1 TiB)`.
    kani::assume(phys < KERNEL_IMAGE_WINDOW - KERNEL_VIRT_OFFSET);
    kani::assume(validate_kernel_image_mapping(base, size));

    let virt = try_higher_half_addr(phys).unwrap();
    assert!(virt >= KERNEL_VIRT_OFFSET);
    assert!(virt < KERNEL_IMAGE_WINDOW);
    // Strictly disjoint from the published image range `[base, base + size)`.
    assert!(virt < base);
    assert!(image_physical_addr(virt, base, size).is_none());
    // Idempotent and exact round-trip.
    assert!(try_higher_half_addr(virt) == Some(virt));
    assert!(lower_half_addr_with(virt, base, size) == phys);
    assert!(lower_half_addr_with(phys, base, size) == phys);
    kani::cover!(phys > 0);
}

/// For ANY valid `(base, size)` inside the image window and ANY `offset < size`,
/// `try_kernel_image_addr_with` maps `KERNEL_IMAGE_PHYS_BASE + offset` inside
/// `[base, base + size)`, never wraps, is disjoint from the direct-map window,
/// is idempotent, and `lower_half_addr_with` recovers the exact physical address.
#[kani::proof]
fn w3_hal_address_image_window_disjoint_idempotent_and_roundtrips() {
    let base: u64 = kani::any();
    let size: u64 = kani::any();
    if !validate_kernel_image_mapping(base, size) {
        kani::cover!(size == 0);
        kani::cover!(base < KERNEL_IMAGE_WINDOW);
        kani::cover!(base >= KERNEL_IMAGE_WINDOW && size > 0);
        return;
    }
    assert!(size > 0 && size <= KERNEL_IMAGE_WINDOW_SIZE);
    assert!(base >= KERNEL_IMAGE_WINDOW);
    assert!(base.checked_add(size).is_some());
    assert!(base + size <= KERNEL_IMAGE_WINDOW + KERNEL_IMAGE_WINDOW_SIZE);

    let offset: u64 = kani::any();
    kani::assume(offset < size);
    let phys = KERNEL_IMAGE_PHYS_BASE + offset;
    let virt = try_kernel_image_addr_with(phys, base, size).unwrap();
    assert!(virt == base + offset);
    assert!(virt >= base && virt < base + size);
    // Disjoint from the `[KERNEL_VIRT_OFFSET, KERNEL_IMAGE_WINDOW)` direct-map range.
    assert!(virt >= KERNEL_IMAGE_WINDOW);
    // Idempotent on already-mapped image virtual addresses.
    assert!(try_kernel_image_addr_with(virt, base, size) == Some(virt));
    // Exact round-trip back to physical address.
    assert!(lower_half_addr_with(virt, base, size) == phys);
    // Boundary addresses immediately outside `[base, base + size)` do not match.
    assert!(image_physical_addr(base - 1, base, size).is_none());
    assert!(image_physical_addr(base + size, base, size).is_none());
    kani::cover!(offset > 0);
}
