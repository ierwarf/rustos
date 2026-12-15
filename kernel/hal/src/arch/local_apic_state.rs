//! System-wide local-APIC register interface choice and MMIO binding.
//!
//! - **Owner:** `msi` owns the single x2APIC/xAPIC decision and the one-time
//!   physical-to-virtual APIC page binding; this file is only their atomics.
//! - **Boundary:** `core` only, so the ring-proof lane builds it unchanged.
//! - **Lifecycle:** both words move once from unset to set and never change.
//! - **Concurrency:** the first CPU's CAS fixes the mode for everyone; a later
//!   CPU acquires it and follows or fails closed. The MMIO binding claims the
//!   physical page with a CAS, then publishes the virtual address with a
//!   Release store; every caller of the same binding observes the pair it
//!   asked for or a refusal, never a spurious refusal while the winner is
//!   between its two stores.
//! - **Evidence:** `msi-apic-*` Loom/Shuttle proofs and Kani selection proof.

use core::hint::spin_loop;
use core::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};

pub(super) const LOCAL_APIC_MODE_UNSET: u8 = 0;
pub(super) const LOCAL_APIC_MODE_XAPIC: u8 = 1;
pub(super) const LOCAL_APIC_MODE_X2APIC: u8 = 2;

/// Register interface chosen by the first CPU to initialize its local APIC.
pub(super) struct LocalApicMode {
    word: AtomicU8,
}

/// Pure decision: `existing` is the already published mode (or unset).
/// Returns the mode this CPU must use, or `None` when it cannot follow.
pub(super) const fn mode_decision(
    chosen: u8,
    cpu_supports_x2apic: bool,
    already_x2apic: bool,
) -> Option<bool> {
    match chosen {
        LOCAL_APIC_MODE_X2APIC if cpu_supports_x2apic || already_x2apic => Some(true),
        LOCAL_APIC_MODE_XAPIC if !already_x2apic => Some(false),
        _ => None,
    }
}

impl LocalApicMode {
    pub(super) const fn new() -> Self {
        Self { word: AtomicU8::new(LOCAL_APIC_MODE_UNSET) }
    }

    pub(super) fn is_x2apic(&self) -> bool {
        // ORDERING: Acquire observes the first initializer's mode publication.
        self.word.load(Ordering::Acquire) == LOCAL_APIC_MODE_X2APIC
    }

    /// The first caller decides for the whole system: x2APIC when CPUID
    /// advertises it (or firmware already enabled it), otherwise xAPIC.
    pub(super) fn select(&self, cpu_supports_x2apic: bool, already_x2apic: bool) -> Option<bool> {
        let wanted = if cpu_supports_x2apic || already_x2apic {
            LOCAL_APIC_MODE_X2APIC
        } else {
            LOCAL_APIC_MODE_XAPIC
        };
        let chosen = match self.word.compare_exchange(
            LOCAL_APIC_MODE_UNSET,
            wanted,
            // ORDERING: AcqRel publishes or observes the single system-wide
            // choice; a losing CPU acquires the winner's publication.
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => wanted,
            Err(existing) => existing,
        };
        mode_decision(chosen, cpu_supports_x2apic, already_x2apic)
    }

    pub(super) fn raw(&self) -> u8 {
        // ORDERING: diagnostic read of a word that never changes once set.
        self.word.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn reset_for_test(&self) {
        // ORDERING: native fixture reset; no concurrent initializer exists.
        self.word.store(LOCAL_APIC_MODE_UNSET, Ordering::Release);
    }
}

/// The one admitted local-APIC MMIO mapping (physical page and its kernel
/// virtual address). Both fields are non-zero once bound.
pub(super) struct MmioBinding {
    physical: AtomicU64,
    virt: AtomicUsize,
}

impl MmioBinding {
    pub(super) const fn new() -> Self {
        Self { physical: AtomicU64::new(0), virt: AtomicUsize::new(0) }
    }

    pub(super) fn physical(&self) -> u64 {
        // ORDERING: Acquire observes the winning physical-page claim.
        self.physical.load(Ordering::Acquire)
    }

    pub(super) fn virt(&self) -> usize {
        // ORDERING: Acquire pairs with the Release publication in `bind`, so a
        // non-zero address implies the physical claim is visible too.
        self.virt.load(Ordering::Acquire)
    }

    /// Binds `physical` (non-zero) to `virt` (non-zero) once. A repeat of the
    /// same pair succeeds, also while the first binder is between its claim
    /// and its publication; any other pair is refused.
    pub(super) fn bind(&self, physical: u64, virt: usize) -> bool {
        match self.physical.compare_exchange(
            0,
            physical,
            // ORDERING: AcqRel claims the unique physical mapping identity.
            Ordering::AcqRel,
            // ORDERING: Acquire observes the winning mapping identity.
            Ordering::Acquire,
        ) {
            Ok(_) => {
                // ORDERING: Release publishes the kernel-mm mapping only after
                // the exact physical APIC page has been claimed above.
                self.virt.store(virt, Ordering::Release);
                true
            }
            Err(existing) if existing == physical => loop {
                // The winner publishes right after its claim; wait for it
                // rather than reporting a refusal for an identical request.
                let published = self.virt();
                if published != 0 {
                    return published == virt;
                }
                spin_loop();
            },
            Err(_) => false,
        }
    }
}
