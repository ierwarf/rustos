use boot_protocol::BootInfo;
use kernel_lowlevel::interrupts::SavedContext;

pub mod arch {
    pub mod acpi {
        pub use crate::arch::acpi::*;
    }

    pub mod asmtools {
        pub use crate::arch::asmtools::*;
    }

    pub mod clock {
        pub use crate::arch::clock::*;
    }

    pub mod gdt {
        pub use crate::arch::gdt::*;
    }

    pub mod msi {
        pub use crate::arch::msi::*;
    }

    pub mod pci {
        pub use crate::arch::pci::*;
    }

    pub mod pic {
        pub use crate::arch::pic::*;
    }

    pub mod rtc {
        pub use crate::arch::rtc::*;
    }

    pub mod simd {
        pub use crate::arch::simd::*;
    }

    pub mod user_access {
        pub use crate::arch::user_access::{copy_from_user, copy_to_user, enabled, probe_write};
        #[cfg(rustos_boot_image)]
        pub use crate::arch::user_access::{
            enable_if_write_protected, ensure_write_protect_on_this_cpu,
        };
    }

    pub mod tlb {
        pub use crate::arch::tlb_shootdown::{
            AddressSpaceMutationGuard, FlushedAddressSpaceMutationGuard, activate_address_space,
            admit_current_cpu_online, begin_address_space_mutation,
            begin_address_space_retirement, begin_global_mapping_mutation,
            begin_kernel_global_reclaim, enable_paravirtual_flush,
            try_begin_address_space_mutation_from_exception,
        };
    }

    pub mod timer {
        pub use crate::arch::timer::{
            QUANTUM_NANOS, arm_next_edge, enter_tickless_idle, exit_tickless_idle,
            init_current_cpu, request_local_device_wake_edge,
        };
    }

    pub mod tls {
        pub use crate::arch::fsgsbase::write_fs_base;
    }
}

pub mod boot {
    use super::BootInfo;
    #[cfg(rustos_boot_image)]
    pub use crate::arch::ibt::IbtStatus;

    pub fn init_gdt() {
        crate::arch::gdt::init();
    }

    pub fn init_gdt_for_cpu(logical_index: usize) {
        crate::arch::gdt::init_for_cpu(logical_index);
    }

    #[cfg(rustos_boot_image)]
    pub fn init_kernel_ibt() -> IbtStatus {
        crate::arch::ibt::enable_on_this_cpu()
    }

    pub fn init_idt() {
        crate::arch::idt::init();
    }

    pub fn init_acpi(boot_info_ptr: *const BootInfo) {
        crate::arch::acpi::init(boot_info_ptr);
        crate::arch::smp::stage_discovered_topology();
    }

    pub fn init_clocksource() -> Option<crate::arch::clock::ClockSourceInfo> {
        crate::arch::clock::init()
    }

    pub fn init_clocksource_ap(logical_index: u8) {
        crate::arch::clock::init_ap(logical_index);
    }

    /// # Safety
    ///
    /// See `arch::asmtools::enter_higher_half`; this wrapper preserves the
    /// same entry and boot-info validity requirements.
    pub unsafe fn enter_higher_half(entry: u64, boot_info_ptr: u64) -> ! {
        unsafe { crate::arch::asmtools::enter_higher_half(entry, boot_info_ptr) }
    }

    /// # Safety
    ///
    /// See `arch::asmtools::call_with_stack`; `stack_top` must name a valid
    /// writable kernel stack for `entry`.
    pub unsafe fn call_with_stack(entry: u64, arg0: u64, stack_top: u64) -> ! {
        unsafe { crate::arch::asmtools::call_with_stack(entry, arg0, stack_top) }
    }
}

pub mod cpu {
    pub use crate::arch::acpi::{CpuDescriptor, CpuTopology, MAX_SUPPORTED_CPUS};
    pub use crate::arch::smp::{CpuLifecycleSnapshot, CpuLifecycleState};

    pub fn topology() -> Option<CpuTopology> {
        crate::arch::acpi::cpu_topology()
    }

    /// Number of admitted CPUs, or `0` while the topology is not yet published.
    ///
    /// `0` means *not known yet*, not *no CPUs*: the registry stays unpublished
    /// until `init_acpi` stages the discovered topology, and every caller that
    /// runs before that point sees zero. Treat it as an error, the way the SMP
    /// bring-up and scheduler admission do
    /// (`assert!((1..=MAX).contains(&count))`). A bare comparison such as
    /// `discovered_count() > 1` silently reads the unpublished state as
    /// "uniprocessor" and skips whatever it guards - which is exactly how the
    /// AP trampoline range went unreserved on every boot.
    pub fn discovered_count() -> usize {
        crate::arch::smp::cpu_count()
    }

    pub fn admitted_online_mask() -> u64 {
        crate::arch::smp::admitted_online_mask()
    }

    /// Current Online set, including a partial set during CPU startup.
    /// Unlike `admitted_online_mask`, this is a placement observation rather
    /// than proof that the complete commercial topology finished admission.
    pub fn online_mask() -> u64 {
        crate::arch::smp::online_mask()
    }

    pub fn lifecycle_snapshot(logical_index: u8) -> Option<CpuLifecycleSnapshot> {
        crate::arch::smp::snapshot(logical_index)
    }

    pub fn transition_lifecycle(
        logical_index: u8,
        expected_generation: u64,
        next: CpuLifecycleState,
    ) {
        crate::arch::smp::transition(logical_index, expected_generation, next);
    }

    pub fn ap_bootstrap_stack_top(logical_index: u8, expected_generation: u64) -> u64 {
        crate::arch::smp::ap_bootstrap_stack_top(logical_index, expected_generation)
    }

    pub fn ap_bootstrap_stack_bounds(logical_index: u8, expected_generation: u64) -> (u64, u64) {
        crate::arch::smp::ap_bootstrap_stack_bounds(logical_index, expected_generation)
    }

    pub fn local_apic_physical_base() -> Option<u64> {
        crate::arch::msi::physical_base()
    }

    pub fn configure_local_apic_mmio(physical_base: u64, virtual_base: u64) -> bool {
        crate::arch::msi::configure_mmio(physical_base, virtual_base)
    }

    pub fn init_local_apic() -> bool {
        crate::arch::msi::init()
    }

    pub fn start_application_processor(
        apic_id: u32,
        startup_vector: u8,
    ) -> Result<(), crate::arch::msi::StartupIpiError> {
        crate::arch::msi::start_application_processor(apic_id, startup_vector)
    }

    pub fn init_simd() {
        crate::arch::simd::init();
    }

    pub fn simd_mode_name() -> &'static str {
        crate::arch::simd::mode_name()
    }

    pub fn simd_feature_summary() -> (u64, u64) {
        crate::arch::simd::feature_summary()
    }

    pub fn current_rip() -> u64 {
        crate::arch::asmtools::current_rip()
    }
}

pub mod interrupts {
    use core::ptr;

    use kernel_lowlevel::interrupts::SavedContext;

    use crate::hooks::{
        HeartbeatHooks, InterruptHooks, TaskHooks,
        register_heartbeat_hooks as install_heartbeat_hooks,
        register_interrupt_hooks as install_interrupt_hooks,
        register_task_hooks as install_task_hooks,
    };

    pub fn disable_interrupts() {
        x86_64::instructions::interrupts::disable();
    }

    pub fn init_pic() {
        crate::arch::pic::init();
        assert!(
            crate::arch::msi::init(),
            "local APIC initialization requires one admitted uncacheable MMIO mapping"
        );
        kernel_lowlevel::interrupts::register_timer_interrupt_dispatch(
            super::timer_interrupt_default_dispatch,
        );
        kernel_lowlevel::interrupts::register_software_schedule_interrupt_dispatch(
            super::software_schedule_interrupt_default_dispatch,
        );
        kernel_lowlevel::interrupts::register_saved_user_context_dispatch(
            super::saved_user_context_default_dispatch,
        );
        kernel_lowlevel::interrupts::register_reschedule_ipi_interrupt_dispatch(
            super::reschedule_ipi_interrupt_default_dispatch,
        );
    }

    pub fn register_task_hooks(hooks: TaskHooks) {
        install_task_hooks(hooks);
    }

    pub fn register_interrupt_hooks(hooks: InterruptHooks) {
        install_interrupt_hooks(hooks);
    }

    pub fn register_heartbeat_hooks(hooks: HeartbeatHooks) {
        install_heartbeat_hooks(hooks);
    }

    /// # Safety
    ///
    /// `context` must be a valid saved kernel context created by the matching
    /// low-level context-save path, and restoring it must be the next control
    /// transfer on this CPU.
    pub unsafe fn restore_kernel_saved_context(context: *mut SavedContext) -> ! {
        unsafe extern "C" {
            #[link_name = "restore_kernel_saved_context"]
            fn restore_kernel_saved_context_raw(context: *mut SavedContext) -> !;
        }

        unsafe { restore_kernel_saved_context_raw(context) }
    }

    /// Turn an already-saved syscall return image into the scheduler's native
    /// user context and dispatch it without manufacturing a second interrupt
    /// continuation and SIMD copy.
    ///
    /// # Safety
    ///
    /// `context_addr` must identify initialized GPR and XMM prefixes of a
    /// `SavedContext` on the current task's kernel stack. `user_rsp`,
    /// `user_rip`, and `user_rflags` must have passed the syscall-return
    /// contract. This function initializes the remaining context fields and
    /// does not return.
    pub unsafe fn dispatch_saved_syscall_user_context(
        context_addr: usize,
        user_rsp: u64,
        user_rip: u64,
        user_rflags: u64,
    ) -> ! {
        assert_eq!(
            context_addr & (core::mem::align_of::<SavedContext>() - 1),
            0,
            "saved syscall user context is misaligned"
        );
        let context = context_addr as *mut SavedContext;
        unsafe {
            ptr::addr_of_mut!((*context).rsp).write(user_rsp);
            ptr::addr_of_mut!((*context).ss).write(crate::arch::gdt::user_data_selector().0 as u64);
            ptr::addr_of_mut!((*context).rip).write(user_rip);
            ptr::addr_of_mut!((*context).cs).write(crate::arch::gdt::user_code_selector().0 as u64);
            ptr::addr_of_mut!((*context).rflags).write(user_rflags);
            kernel_lowlevel::interrupts::dispatch_saved_user_context(context)
        }
    }

    pub const SAVED_CONTEXT_BYTES: usize = kernel_lowlevel::interrupts::SAVED_CONTEXT_BYTES;
    pub const SAVED_CONTEXT_XMM_OFFSET: usize =
        kernel_lowlevel::interrupts::SAVED_CONTEXT_XMM_OFFSET;
}

pub mod time {
    pub fn init_rtc() {
        kernel_lowlevel::interrupts::register_rtc_interrupt_dispatch(
            super::rtc_interrupt_default_dispatch,
        );
        crate::arch::rtc::init();
    }
}

pub use crate::arch::idt::UserExceptionFrame;
pub use crate::hooks::{
    AnonymousPopulateStatus, HeartbeatHooks, HeartbeatSnapshot, InputEventQueueDebugSnapshot,
    InterruptHooks, PopulateCurrentAnonymousPageHook, RES_COW_MAPPINGS, RES_FRAMES,
    RES_JOB_PROCESS, RES_PROCESS_SLOT, RES_SIBLING_EXIT, RES_TASK_SLOT, RES_VFS_CURSOR,
    RES_VMA_STABLE,
    ResourceReturnNotifierHook, TaskHooks, TryDispatchUserExceptionHook, UserFaultDisposition,
    notify_resource_returned, populate_current_anonymous_page, register_kernel_stack_fault_hooks,
    register_populate_anonymous_page_hook, register_resource_return_notifier,
};
pub use boot::{
    call_with_stack, enter_higher_half, init_acpi, init_clocksource, init_gdt, init_idt,
};
pub use cpu::{current_rip, init_simd, simd_feature_summary, simd_mode_name};
pub use interrupts::{
    SAVED_CONTEXT_BYTES, SAVED_CONTEXT_XMM_OFFSET, disable_interrupts,
    dispatch_saved_syscall_user_context, init_pic, register_heartbeat_hooks,
    register_interrupt_hooks, register_task_hooks, restore_kernel_saved_context,
};
pub use kernel_lowlevel::interrupts::register_fast_ipc_resume_rip;
pub use time::init_rtc;

extern "C" fn timer_interrupt_default_dispatch(
    context_ptr: *mut SavedContext,
) -> *mut SavedContext {
    crate::arch::msi::local_apic_eoi();
    context_ptr
}

extern "C" fn rtc_interrupt_default_dispatch(context_ptr: *mut SavedContext) -> *mut SavedContext {
    crate::arch::rtc::on_interrupt();
    crate::arch::pic::send_eoi(crate::arch::pic::PIC_2_OFFSET);
    context_ptr
}

extern "C" fn software_schedule_interrupt_default_dispatch(
    context_ptr: *mut SavedContext,
) -> *mut SavedContext {
    context_ptr
}

extern "C" fn saved_user_context_default_dispatch(
    context_ptr: *mut SavedContext,
) -> kernel_lowlevel::interrupts::SavedUserContextDispatch {
    kernel_lowlevel::interrupts::SavedUserContextDispatch {
        context: context_ptr,
        // Syscall entry executes `swapgs`; without a scheduler callback no
        // architecture restore can have paired it before returning to user.
        swapgs_before_iret: 1,
    }
}

extern "C" fn reschedule_ipi_interrupt_default_dispatch(
    context_ptr: *mut SavedContext,
) -> *mut SavedContext {
    crate::arch::msi::local_apic_eoi();
    context_ptr
}
