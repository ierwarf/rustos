//! Pure core-only kernel higher-half / direct-map / image address translation
//! and one-time BSP image mapping publication protocol.
//!
//! - **Owner:** `address` owns the single process-global `KernelImageMapping`
//!   instance; this module owns the atomic publication state machine and
//!   address-translation arithmetic.
//! - **Boundary:** `core` only, so Loom, Shuttle, and Kani execute this exact
//!   source unchanged.
//! - **Concurrency:** `size` is claimed once via `compare_exchange(0, size)`
//!   before `base` is Release-published via `compare_exchange(0, base)`. A
//!   racing or repeated publisher fails the `size` claim without modifying
//!   either word, so readers Acquire-loading `base != 0` can never observe a
//!   torn `(base1, size2)` or `(base, 0)` pair.

use core::sync::atomic::{AtomicU64, Ordering};

pub const KERNEL_VIRT_OFFSET: u64 = 0xffff_8000_0000_0000;
pub const KERNEL_IMAGE_WINDOW: u64 = KERNEL_VIRT_OFFSET + (2 << 39);
pub const KERNEL_IMAGE_WINDOW_SIZE: u64 = 1 << 39;
pub const KERNEL_IMAGE_PHYS_BASE: u64 = 0x20_0000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublishError {
    InvalidRange,
    AlreadyPublished,
}

/// Validates that `(base, size)` is non-empty and lies wholly inside
/// `[KERNEL_IMAGE_WINDOW, KERNEL_IMAGE_WINDOW + KERNEL_IMAGE_WINDOW_SIZE]`.
pub const fn validate_kernel_image_mapping(base: u64, size: u64) -> bool {
    if size == 0 || base < KERNEL_IMAGE_WINDOW {
        return false;
    }
    match base.checked_add(size) {
        Some(end) => end <= KERNEL_IMAGE_WINDOW + KERNEL_IMAGE_WINDOW_SIZE,
        None => false,
    }
}

/// Translates a virtual address inside `[base, base + size)` to its physical
/// kernel-image address, or `None` if `base == 0` or `addr` is outside the image.
pub const fn image_physical_addr(addr: u64, base: u64, size: u64) -> Option<u64> {
    if base == 0 {
        return None;
    }
    let Some(offset) = addr.checked_sub(base) else {
        return None;
    };
    if offset < size {
        KERNEL_IMAGE_PHYS_BASE.checked_add(offset)
    } else {
        None
    }
}

/// Translates either an already-mapped image virtual address (idempotently) or
/// a kernel-image physical address `[KERNEL_IMAGE_PHYS_BASE, +size)` into the
/// image virtual window `[base, base + size)`.
pub const fn try_kernel_image_addr_with(physical: u64, base: u64, size: u64) -> Option<u64> {
    if base == 0 {
        return None;
    }
    if image_physical_addr(physical, base, size).is_some() {
        return Some(physical);
    }
    let Some(offset) = physical.checked_sub(KERNEL_IMAGE_PHYS_BASE) else {
        return None;
    };
    if offset < size {
        base.checked_add(offset)
    } else {
        None
    }
}

/// Translates a physical/direct-map address into the higher-half direct-map
/// window, returning `None` if adding `KERNEL_VIRT_OFFSET` would wrap.
#[inline]
pub const fn try_higher_half_addr(addr: u64) -> Option<u64> {
    if addr >= KERNEL_VIRT_OFFSET {
        Some(addr)
    } else {
        addr.checked_add(KERNEL_VIRT_OFFSET)
    }
}

#[inline]
pub const fn higher_half_addr(addr: u64) -> u64 {
    match try_higher_half_addr(addr) {
        Some(mapped) => mapped,
        None => panic!("physical/direct-map address exceeds higher-half window"),
    }
}

/// Translates an image virtual address or higher-half direct-map address back
/// to its physical (lower-half) address.
pub const fn lower_half_addr_with(addr: u64, base: u64, size: u64) -> u64 {
    if let Some(physical) = image_physical_addr(addr, base, size) {
        return physical;
    }
    if addr >= KERNEL_VIRT_OFFSET {
        addr - KERNEL_VIRT_OFFSET
    } else {
        addr
    }
}

/// One-time atomic publication of `(KERNEL_IMAGE_BASE, KERNEL_IMAGE_SIZE)`.
pub struct KernelImageMapping {
    base: AtomicU64,
    size: AtomicU64,
}

impl KernelImageMapping {
    pub const fn new() -> Self {
        Self {
            base: AtomicU64::new(0),
            size: AtomicU64::new(0),
        }
    }

    /// Publishes `(base, size)` at most once. Fails without mutating either
    /// word if the range is invalid or another caller already claimed publication.
    pub fn try_publish(&self, base: u64, size: u64) -> Result<(), PublishError> {
        if !validate_kernel_image_mapping(base, size) {
            return Err(PublishError::InvalidRange);
        }
        // Claim `size` once via CAS (0 -> size) before publishing `base`.
        // Because `size > 0`, any racing or repeated publisher fails here
        // without overwriting `size` or exposing a torn `(base1, size2)` pair.
        if self
            .size
            .compare_exchange(0, size, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return Err(PublishError::AlreadyPublished);
        }
        // ORDERING: Release publishes `size` (claimed above) alongside `base`
        // to every reader that Acquire-loads `base != 0`.
        if self
            .base
            .compare_exchange(0, base, Ordering::Release, Ordering::Relaxed)
            .is_err()
        {
            return Err(PublishError::AlreadyPublished);
        }
        Ok(())
    }

    /// Acquires the published `(base, size)` pair, or `None` before publication.
    pub fn snapshot(&self) -> Option<(u64, u64)> {
        // ORDERING: Acquire pairs with the Release CAS on `base` in `try_publish`.
        let base = self.base.load(Ordering::Acquire);
        if base == 0 {
            return None;
        }
        let size = self.size.load(Ordering::Relaxed);
        Some((base, size))
    }

    pub fn kernel_image_addr(&self, physical: u64) -> u64 {
        let Some((base, size)) = self.snapshot() else {
            panic!("kernel image mapping is not published (physical={physical:#x})");
        };
        let Some(mapped) = try_kernel_image_addr_with(physical, base, size) else {
            panic!(
                "address is outside published kernel image range (physical={physical:#x}, base={base:#x}, size={size:#x})"
            );
        };
        mapped
    }

    pub fn lower_half_addr(&self, addr: u64) -> u64 {
        match self.snapshot() {
            Some((base, size)) => lower_half_addr_with(addr, base, size),
            None => lower_half_addr_with(addr, 0, 0),
        }
    }
}
