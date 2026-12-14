// Items the stream-B MMIO interval source reaches by absolute path. Included once per variant.

// `kernel/mm/src/memory/kernel_vm.rs`: the first physical address the kernel direct map does not
// cover (mirrored, see the `mirror` rows of `b_mmio_interval`). The source's
// `crate::memory::kernel_vm::DIRECT_MAP_PHYS_LIMIT` is rewritten to this by a rule row.
pub const DIRECT_MAP_PHYS_LIMIT: u64 = 512 * 1024 * 1024 * 1024;
