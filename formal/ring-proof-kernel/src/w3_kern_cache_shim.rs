// Per-thread simulated x86 CPU registers (CPUID/CR0/CR4/MSRs) and model-scoped
// baseline statics for `kernel/mm/src/memory/cache_attributes.rs`.
//
// Each thread represents one logical CPU (BSP or AP) with private registers;
// all threads share the `ProofRef` baseline words created fresh per model run.

use core::ops::Deref;
use std::cell::RefCell;

pub struct ProofRef<T: 'static>(crate::ProofTable<T>);

impl<T: 'static> ProofRef<T> {
    pub const fn new() -> Self {
        Self(crate::ProofTable::new())
    }
    pub fn exclusive(&self) -> std::sync::MutexGuard<'_, ()> {
        self.0.exclusive()
    }
    pub fn install(&self, value: T) {
        self.0.install(value);
    }
}

impl<T: 'static> Deref for ProofRef<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.0.table()
    }
}

pub static BASELINE_STATE: ProofRef<tool::sync::atomic::AtomicU8> = ProofRef::new();
pub static BSP_MTRR_CAP: ProofRef<tool::sync::atomic::AtomicU64> = ProofRef::new();
pub static BSP_MTRR_DEF_TYPE: ProofRef<tool::sync::atomic::AtomicU64> = ProofRef::new();
pub static BSP_PAT: ProofRef<tool::sync::atomic::AtomicU64> = ProofRef::new();
pub static BSP_FIXED_MTRRS: ProofRef<[tool::sync::atomic::AtomicU64; 2]> = ProofRef::new();
pub static BSP_VARIABLE_MTRR_BASES: ProofRef<[tool::sync::atomic::AtomicU64; 2]> = ProofRef::new();
pub static BSP_VARIABLE_MTRR_MASKS: ProofRef<[tool::sync::atomic::AtomicU64; 2]> = ProofRef::new();

pub fn install_fresh_baseline() {
    BASELINE_STATE.install(tool::sync::atomic::AtomicU8::new(0));
    BSP_MTRR_CAP.install(tool::sync::atomic::AtomicU64::new(0));
    BSP_MTRR_DEF_TYPE.install(tool::sync::atomic::AtomicU64::new(0));
    BSP_PAT.install(tool::sync::atomic::AtomicU64::new(0));
    BSP_FIXED_MTRRS.install(core::array::from_fn(|_| tool::sync::atomic::AtomicU64::new(0)));
    BSP_VARIABLE_MTRR_BASES.install(core::array::from_fn(|_| tool::sync::atomic::AtomicU64::new(0)));
    BSP_VARIABLE_MTRR_MASKS.install(core::array::from_fn(|_| tool::sync::atomic::AtomicU64::new(0)));
}

#[derive(Clone, Copy, Debug)]
pub struct CpuRegs {
    pub cpuid1_edx: u32,
    pub cr0: u64,
    pub cr4: u64,
    pub mtrr_cap: u64,
    pub mtrr_def_type: u64,
    pub pat: u64,
    pub fixed: [u64; 2],
    pub var_base: [u64; 2],
    pub var_mask: [u64; 2],
    pub wbinvd_count: u32,
    pub tlb_flush_count: u32,
}

impl Default for CpuRegs {
    fn default() -> Self {
        Self {
            cpuid1_edx: (1 << 12) | (1 << 16),
            cr0: 0,
            cr4: 0,
            mtrr_cap: 2 | (1 << 8),
            mtrr_def_type: 0,
            pat: 0x06,
            fixed: [0; 2],
            var_base: [0; 2],
            var_mask: [0; 2],
            wbinvd_count: 0,
            tlb_flush_count: 0,
        }
    }
}

tool::thread_local! {
    static LOCAL_CPU: RefCell<CpuRegs> = RefCell::new(CpuRegs::default());
}

pub fn set_local_cpu(regs: CpuRegs) {
    LOCAL_CPU.with(|cell| *cell.borrow_mut() = regs);
}

pub fn get_local_cpu() -> CpuRegs {
    LOCAL_CPU.with(|cell| *cell.borrow())
}

pub fn read_cpuid1_edx() -> u32 {
    LOCAL_CPU.with(|cell| cell.borrow().cpuid1_edx)
}

pub fn read_cr0() -> u64 {
    LOCAL_CPU.with(|cell| cell.borrow().cr0)
}

pub fn write_cr0(value: u64) {
    LOCAL_CPU.with(|cell| cell.borrow_mut().cr0 = value);
}

pub fn read_cr4() -> u64 {
    LOCAL_CPU.with(|cell| cell.borrow().cr4)
}

pub fn read_msr(index: u32) -> u64 {
    LOCAL_CPU.with(|cell| {
        let r = cell.borrow();
        match index {
            0x0fe => r.mtrr_cap,
            0x2ff => r.mtrr_def_type,
            0x277 => r.pat,
            0x250 => r.fixed[0],
            0x258 => r.fixed[1],
            0x200 => r.var_base[0],
            0x201 => r.var_mask[0],
            0x202 => r.var_base[1],
            0x203 => r.var_mask[1],
            other => panic!("unexpected MSR read {other:#x}"),
        }
    })
}

pub fn write_msr(index: u32, value: u64) {
    LOCAL_CPU.with(|cell| {
        let mut r = cell.borrow_mut();
        match index {
            0x2ff => r.mtrr_def_type = value,
            0x277 => r.pat = value,
            0x250 => r.fixed[0] = value,
            0x258 => r.fixed[1] = value,
            0x200 => r.var_base[0] = value,
            0x201 => r.var_mask[0] = value,
            0x202 => r.var_base[1] = value,
            0x203 => r.var_mask[1] = value,
            other => panic!("unexpected MSR write {other:#x}"),
        }
    })
}

pub fn flush_tlb_without_global_pages() {
    LOCAL_CPU.with(|cell| cell.borrow_mut().tlb_flush_count += 1);
}

pub fn writeback_and_invalidate_caches() {
    LOCAL_CPU.with(|cell| cell.borrow_mut().wbinvd_count += 1);
}
