//! Kani bitmath proofs over the verbatim PAT/MTRR/CR0/physical-width helpers
//! in `kernel/mm/src/memory/cache_attributes.rs` (exact production constants).

use crate::kani_src::w3_kern_cache_math::{
    cache_is_enabled, cpu_memory_type_features_are_admissible, mtrr_capacity_is_admissible,
    mtrr_variable_count, no_fill_cache_state, pat_entry,
    pat_initial_write_back_selector_is_admissible, pat_kernel_cache_contract_is_exact,
    pat_with_kernel_cache_contract, physical_address_limit_for_width,
    ARCHITECTURAL_PHYSICAL_ADDRESS_BITS, CPUID_FEATURE_MTRR, CPUID_FEATURE_PAT,
    CR0_CACHE_CONTROL_MASK, CR0_CACHE_DISABLE, CR0_NOT_WRITE_THROUGH, MAX_VARIABLE_MTRRS,
    MINIMUM_PHYSICAL_ADDRESS_BITS, PAT_ENTRY_MASK, PAT_SLOT0_SHIFT, PAT_SLOT2_SHIFT,
    PAT_SLOT4_SHIFT, PAT_UNCACHEABLE, PAT_WRITE_BACK, PAT_WRITE_COMBINING,
};

#[kani::proof]
fn w3_kern_cache_pat_contract_is_exact_and_preserves_other_slots() {
    let initial: u64 = kani::any();
    let observed: u64 = kani::any();
    let updated = pat_with_kernel_cache_contract(initial);

    // Kernel-owned slots 0, 2, 4 carry the exact WB/UC/WC encodings.
    assert!(pat_entry(updated, PAT_SLOT0_SHIFT) == PAT_WRITE_BACK);
    assert!(pat_entry(updated, PAT_SLOT2_SHIFT) == PAT_UNCACHEABLE);
    assert!(pat_entry(updated, PAT_SLOT4_SHIFT) == PAT_WRITE_COMBINING);
    assert!(pat_initial_write_back_selector_is_admissible(updated));

    // All non-kernel slots (1, 3, 5, 6, 7) are preserved bit-for-bit.
    for shift in [8_u32, 24, 40, 48, 56] {
        assert!(pat_entry(updated, shift) == pat_entry(initial, shift));
    }
    // Idempotence.
    assert!(pat_with_kernel_cache_contract(updated) == updated);

    // Exact readback predicate accepts iff observed == updated (since updated satisfies slots 0/2/4).
    let exact = pat_kernel_cache_contract_is_exact(updated, observed);
    assert!(exact == (observed == updated));
    kani::cover!(exact && initial != updated);
    kani::cover!(!exact && observed == initial);

    // For an arbitrary expected PAT that violates slot 0/2/4, exact check must still fail even if observed == expected.
    let raw_exact = pat_kernel_cache_contract_is_exact(initial, initial);
    let slots_match = ((initial >> PAT_SLOT0_SHIFT) & PAT_ENTRY_MASK) == PAT_WRITE_BACK
        && ((initial >> PAT_SLOT2_SHIFT) & PAT_ENTRY_MASK) == PAT_UNCACHEABLE
        && ((initial >> PAT_SLOT4_SHIFT) & PAT_ENTRY_MASK) == PAT_WRITE_COMBINING;
    assert!(raw_exact == slots_match);
    kani::cover!(!raw_exact);
}

#[kani::proof]
fn w3_kern_cache_mtrr_cr0_and_width_math_are_exact() {
    let cap: u64 = kani::any();
    let cr0: u64 = kani::any();
    let cpuid_edx: u32 = kani::any();
    let width: u64 = kani::any();

    let var_count = mtrr_variable_count(cap);
    assert!(var_count <= MAX_VARIABLE_MTRRS);
    assert!(mtrr_capacity_is_admissible(cap));
    // Every enumerated variable MTRR pair fits inside the 255-slot arrays and u32 MSR space.
    if var_count > 0 {
        let last_slot = (var_count - 1) as u32;
        assert!(0x200_u32.checked_add(last_slot * 2 + 1).is_some());
    }

    let no_fill = no_fill_cache_state(cr0);
    assert!(no_fill & CR0_CACHE_DISABLE == CR0_CACHE_DISABLE);
    assert!(no_fill & CR0_NOT_WRITE_THROUGH == 0);
    assert!(no_fill & !CR0_CACHE_CONTROL_MASK == cr0 & !CR0_CACHE_CONTROL_MASK);
    assert!(!cache_is_enabled(no_fill));
    assert!(cache_is_enabled(no_fill & !CR0_CACHE_CONTROL_MASK));
    assert!(cache_is_enabled(cr0) == ((cr0 & CR0_CACHE_CONTROL_MASK) == 0));

    let has_both = (cpuid_edx & CPUID_FEATURE_MTRR != 0) && (cpuid_edx & CPUID_FEATURE_PAT != 0);
    assert!(cpu_memory_type_features_are_admissible(cpuid_edx) == has_both);

    let limit = physical_address_limit_for_width(width);
    assert!(limit.is_power_of_two());
    assert!(limit >= (1_u64 << MINIMUM_PHYSICAL_ADDRESS_BITS));
    assert!(limit <= (1_u64 << ARCHITECTURAL_PHYSICAL_ADDRESS_BITS));
    if width < MINIMUM_PHYSICAL_ADDRESS_BITS {
        assert!(limit == (1_u64 << MINIMUM_PHYSICAL_ADDRESS_BITS));
    } else if width > ARCHITECTURAL_PHYSICAL_ADDRESS_BITS {
        assert!(limit == (1_u64 << ARCHITECTURAL_PHYSICAL_ADDRESS_BITS));
    } else {
        assert!(limit == (1_u64 << width));
    }

    kani::cover!(var_count == MAX_VARIABLE_MTRRS);
    kani::cover!(cache_is_enabled(cr0));
    kani::cover!(!has_both);
    kani::cover!(width > ARCHITECTURAL_PHYSICAL_ADDRESS_BITS);
}
