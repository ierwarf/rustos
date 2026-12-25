//! Windows NT threads, cross-process memory, security tokens, and SEH exceptions.
//!
//! Replaces `wineserver` / `ntdll/unix` thread, context, process-inspection,
//! and exception-dispatch paths using RustOS `kernel-ps` task creation.

mod apc;
mod atoms;
mod context;
mod create;
mod exception;
mod lifecycle;
#[cfg(test)]
mod tests;

pub(crate) use exception::try_dispatch_windows_user_exception;
pub(super) use apc::{deliver_pending_user_apc, nt_queue_apc_thread};
pub(super) use atoms::{
    nt_add_atom, nt_delete_atom, nt_find_atom, nt_query_information_atom,
};
pub(super) use context::{nt_get_context_thread, nt_set_context_thread};
pub(super) use create::{nt_create_thread, nt_create_thread_ex, nt_create_user_process};
pub(super) use exception::nt_raise_exception;
pub(super) use lifecycle::{
    nt_allocate_locally_unique_id, nt_get_next_thread, nt_open_process, nt_open_thread,
    nt_query_security_object, nt_read_or_write_virtual_memory, nt_resume_thread,
    nt_suspend_thread, resolve_process_id, resolve_thread_id,
};

/// `THREAD_CREATE_FLAGS_CREATE_SUSPENDED` of `winternl.h`. Wine's `CreateRemoteThread` always
/// creates the thread suspended with this flag and resumes it afterwards, so a wrong value
/// starts every thread at creation (0x4 is `HIDE_FROM_DEBUGGER`).
const THREAD_CREATE_FLAGS_CREATE_SUSPENDED: u64 = 0x0000_0001;
const PS_ATTRIBUTE_CLIENT_ID: u64 = 0x0001_0003;
const STATUS_UNSUCCESSFUL: u64 = 0xc000_0001;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ClientId64 {
    unique_process: u64,
    unique_thread: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PsAttribute64 {
    attribute: u64,
    size: u64,
    value: u64,
    return_length: u64,
}

/// The live ring-3 code and data selectors (`gdt.rs` fixes their order).
fn user_code_selector() -> u16 {
    crate::arch::gdt::user_code_selector().0
}

fn user_data_selector() -> u16 {
    crate::arch::gdt::user_data_selector().0
}
