//! Windows NT Job Object policy, limits, accounting, and termination state.
//!
//! Stores per-job state in a global registry guarded by `LockClass::CompatWaitset`
//! so job handles can be shared across processes, queried via
//! `NtQueryInformationJobObject` / `NtIsProcessInJob`, signaled on termination,
//! post IOCP notifications, and terminate assigned processes on
//! `NtTerminateJobObject` or last-handle close (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).

use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use rustos_user_abi::windows::{
    STATUS_ACCESS_DENIED, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE,
    STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY,
    STATUS_OBJECT_NAME_EXISTS, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_PROCESS_IN_JOB,
    STATUS_PROCESS_NOT_IN_JOB, STATUS_SUCCESS, WIN32_JOB_HANDLE_BASE,
};

use super::super::SyscallFrame;
use super::nt_dispatch::{
    current_win32_pid, read_object_attributes_unicode, read_stack_arg, write_user_u32_checked,
    write_user_u64,
};
use super::process_thread::resolve_process_id;
use super::sync;
use crate::multitask;
use crate::user::process_state::{Win32JobHandleObject, Win32SyncObject};
use crate::user::sysops::usermem;

const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
const JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO: u32 = 4;
const JOB_OBJECT_MSG_NEW_PROCESS: u32 = 6;
const JOB_OBJECT_MSG_EXIT_PROCESS: u32 = 7;
const JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS: u32 = 8;

const INFO_BASIC_ACCOUNTING: u64 = 1;
const INFO_BASIC_LIMIT: u64 = 2;
const INFO_BASIC_PROCESS_ID_LIST: u64 = 3;
const INFO_BASIC_UI_RESTRICTIONS: u64 = 4;
const INFO_SECURITY_LIMIT: u64 = 5;
const INFO_END_OF_JOB_TIME: u64 = 6;
const INFO_ASSOCIATE_COMPLETION_PORT: u64 = 7;
const INFO_BASIC_AND_IO_ACCOUNTING: u64 = 8;
const INFO_EXTENDED_LIMIT: u64 = 9;
const INFO_GROUP_INFORMATION: u64 = 11;
const INFO_CPU_RATE_CONTROL: u64 = 14;

const MAX_EXIT_STATUS_CACHE: usize = 512;
const MAX_WIN32_JOBS: usize = 256;
const MAX_PIDS_PER_WIN32_JOB: usize = 1024;

static NEXT_WIN32_JOB_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct JobObject {
    id: u64,
    name: Option<String>,
    handle_refs: usize,
    terminated: bool,
    /// Shared `kernel-ps::JobId` when every assigned member belongs to the same
    /// kernel job. `kernel-ps::JobId` enforces immutable process membership and
    /// shares the 64-slot `CHARGE_GROUPS` table, so Win32 dynamic job assignment
    /// keeps its own overlay metadata here while reading real kernel accounting
    /// from `kernel-ps` when a Win32 job covers a single kernel job.
    kernel_job: Option<multitask::JobId>,
    kernel_job_mixed: bool,
    pids: Vec<u64>,
    total_processes: u32,
    terminated_processes: u32,
    limit_flags: u32,
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    minimum_working_set_size: u64,
    maximum_working_set_size: u64,
    active_process_limit: u32,
    affinity: u64,
    priority_class: u32,
    scheduling_class: u32,
    process_memory_limit: u64,
    job_memory_limit: u64,
    peak_process_memory_used: u64,
    peak_job_memory_used: u64,
    ui_restrictions: u32,
    end_of_job_time_action: u32,
    iocp: Option<(Weak<Win32SyncObject>, u64)>,
}

impl JobObject {
    fn new(id: u64, name: Option<String>) -> Self {
        Self {
            id,
            name,
            handle_refs: 1,
            terminated: false,
            kernel_job: None,
            kernel_job_mixed: false,
            pids: Vec::new(),
            total_processes: 0,
            terminated_processes: 0,
            limit_flags: 0,
            per_process_user_time_limit: 0,
            per_job_user_time_limit: 0,
            minimum_working_set_size: 0,
            maximum_working_set_size: 0,
            active_process_limit: 0,
            affinity: 0,
            priority_class: 0,
            scheduling_class: 0,
            process_memory_limit: 0,
            job_memory_limit: 0,
            peak_process_memory_used: 0,
            peak_job_memory_used: 0,
            ui_restrictions: 0,
            end_of_job_time_action: 0,
            iocp: None,
        }
    }
}

/// Fixed-capacity inline ring of `(pid, exit_status)` pairs so recording or
/// querying exit statuses never allocates or frees heap memory under the
/// `CompatWaitset` spinlock.
struct ExitStatusRing {
    entries: [(u64, u32); MAX_EXIT_STATUS_CACHE],
    head: usize,
    len: usize,
}

impl ExitStatusRing {
    const fn new() -> Self {
        Self {
            entries: [(0, 0); MAX_EXIT_STATUS_CACHE],
            head: 0,
            len: 0,
        }
    }

    fn record(&mut self, pid: u64, status: u32) {
        for offset in 0..self.len {
            let idx = (self.head + offset) % MAX_EXIT_STATUS_CACHE;
            if self.entries[idx].0 == pid {
                self.entries[idx].1 = status;
                return;
            }
        }
        if self.len < MAX_EXIT_STATUS_CACHE {
            let tail = (self.head + self.len) % MAX_EXIT_STATUS_CACHE;
            self.entries[tail] = (pid, status);
            self.len += 1;
        } else {
            self.entries[self.head] = (pid, status);
            self.head = (self.head + 1) % MAX_EXIT_STATUS_CACHE;
        }
    }

    fn lookup(&self, pid: u64) -> Option<u32> {
        for offset in 0..self.len {
            let idx = (self.head + offset) % MAX_EXIT_STATUS_CACHE;
            if self.entries[idx].0 == pid {
                return Some(self.entries[idx].1);
            }
        }
        None
    }
}

static WIN32_JOBS: TrackedSpinLock<Vec<JobObject>, { LockClass::CompatWaitset as u8 }> =
    TrackedSpinLock::new(Vec::new());
static WIN32_JOB_COUNT: AtomicUsize = AtomicUsize::new(0);

static WIN32_EXIT_STATUSES: TrackedSpinLock<ExitStatusRing, { LockClass::CompatWaitset as u8 }> =
    TrackedSpinLock::new(ExitStatusRing::new());

fn normalize_job_name(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn read_job_name(oa_ptr: u64) -> Result<Option<String>, u64> {
    if oa_ptr == 0 {
        return Ok(None);
    }
    let (_, raw) = read_object_attributes_unicode(oa_ptr)?;
    let norm = normalize_job_name(&raw);
    if norm.is_empty() {
        Ok(None)
    } else {
        Ok(Some(norm))
    }
}

pub(super) fn record_process_exit_status(pid: u64, status: u32) {
    WIN32_EXIT_STATUSES.lock().record(pid, status);
}

pub(super) fn lookup_process_exit_status(pid: u64) -> Option<u32> {
    WIN32_EXIT_STATUSES.lock().lookup(pid)
}

pub(super) fn resolve_job_id(handle: u64) -> Option<u64> {
    if !(WIN32_JOB_HANDLE_BASE..rustos_user_abi::windows::WIN32_KEY_HANDLE_BASE).contains(&handle) {
        return None;
    }
    multitask::with_current_user_process_state_mut(|_, _, st| {
        st.win32_objects()
            .jobs
            .iter()
            .find(|j| j.handle == handle)
            .map(|j| j.job_id)
    })
    .flatten()
}

pub(super) fn is_job_signaled(job_id: u64) -> bool {
    WIN32_JOBS
        .lock()
        .iter()
        .find(|j| j.id == job_id)
        .is_some_and(|j| j.terminated)
}

pub(super) fn retain_job_handle_ref(job_id: u64) -> bool {
    let mut jobs = WIN32_JOBS.lock();
    let Some(job) = jobs.iter_mut().find(|j| j.id == job_id) else {
        return false;
    };
    job.handle_refs = job.handle_refs.saturating_add(1);
    true
}

pub(super) fn release_job_handle_ref(job_id: u64) {
    let (kill_targets, removed_job) = {
        let mut jobs = WIN32_JOBS.lock();
        let Some(pos) = jobs.iter().position(|j| j.id == job_id) else {
            return;
        };
        jobs[pos].handle_refs = jobs[pos].handle_refs.saturating_sub(1);
        let refs = jobs[pos].handle_refs;
        let kill_on_close = (jobs[pos].limit_flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) != 0;
        let mut targets = Vec::new();
        let mut iocp_info = None;
        if refs == 0 && kill_on_close && !jobs[pos].terminated {
            jobs[pos].terminated = true;
            targets = core::mem::take(&mut jobs[pos].pids);
            iocp_info = jobs[pos].iocp.clone();
        }
        let removed = if refs == 0 && jobs[pos].pids.is_empty() {
            let job = jobs.remove(pos);
            WIN32_JOB_COUNT.store(jobs.len(), Ordering::Release);
            Some(job)
        } else {
            None
        };
        ((targets, iocp_info), removed)
    };
    drop(removed_job);

    if !kill_targets.0.is_empty() || kill_targets.1.is_some() {
        sync::wake_job_waiters(job_id);
        let cur_pid = current_win32_pid();
        let mut kill_self = false;
        for pid in kill_targets.0 {
            if pid == cur_pid {
                kill_self = true;
            } else {
                let _ = terminate_foreign_process(pid, 1);
            }
        }
        if let Some((weak_iocp, key)) = kill_targets.1
            && let Some(port) = weak_iocp.upgrade()
        {
            sync::post_iocp_completion(&port, key, 0, JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO as i32, 0);
        }
        if kill_self {
            record_process_exit_status(cur_pid, 1);
            sync::notify_task_exited(cur_pid, multitask::current_user_thread_id().unwrap_or(0), true);
            super::super::linux::record_linux_process_termination(cur_pid, (1 & 0xff) << 8);
            multitask::exit_current_user_process();
        }
    }
}

pub(super) fn terminate_foreign_process(target_pid: u64, exit_status: u64) -> bool {
    let linux_code = (((exit_status as u32) & 0xff) << 8) as i32;
    super::super::linux::terminate_process_with_status_once_and_finalize(
        target_pid,
        linux_code,
        || {
            record_process_exit_status(target_pid, exit_status as u32);
        },
    )
}

pub(super) fn on_process_exit(pid: u64, dropped_job_ids: &[u64]) {
    if WIN32_JOB_COUNT.load(Ordering::Acquire) == 0 {
        for &job_id in dropped_job_ids {
            release_job_handle_ref(job_id);
        }
        return;
    }
    let mut iocp_events: Vec<(Weak<Win32SyncObject>, u64, u32, u64)> = Vec::with_capacity(4);
    let mut removed_jobs: Vec<JobObject> = Vec::with_capacity(4);
    let exit_code = lookup_process_exit_status(pid).unwrap_or(0);
    let exit_msg = if exit_code == 0 {
        JOB_OBJECT_MSG_EXIT_PROCESS
    } else {
        JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS
    };

    {
        let mut jobs = WIN32_JOBS.lock();
        let mut idx = 0;
        while idx < jobs.len() {
            if let Some(ppos) = jobs[idx].pids.iter().position(|&p| p == pid) {
                jobs[idx].pids.swap_remove(ppos);
                jobs[idx].terminated_processes = jobs[idx].terminated_processes.saturating_add(1);
                if let Some((weak_iocp, key)) = jobs[idx].iocp.clone() {
                    iocp_events.push((weak_iocp.clone(), key, exit_msg, pid));
                    if jobs[idx].pids.is_empty() {
                        iocp_events.push((weak_iocp, key, JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO, 0));
                    }
                }
            }
            if jobs[idx].handle_refs == 0 && jobs[idx].pids.is_empty() {
                removed_jobs.push(jobs.remove(idx));
                WIN32_JOB_COUNT.store(jobs.len(), Ordering::Release);
            } else {
                idx += 1;
            }
        }
    }
    drop(removed_jobs);

    for (weak_iocp, key, msg, assoc_pid) in iocp_events {
        if let Some(port) = weak_iocp.upgrade() {
            sync::post_iocp_completion(&port, key, assoc_pid, msg as i32, 0);
        }
    }

    for &job_id in dropped_job_ids {
        release_job_handle_ref(job_id);
    }
}

fn install_job_handle(handle_ptr: u64, job_id: u64) -> u64 {
    let handle = multitask::with_current_user_process_state_mut(|_, _, st| {
        let objs = st.win32_objects_mut();
        objs.next_job_seq = objs.next_job_seq.saturating_add(1);
        let h = WIN32_JOB_HANDLE_BASE + objs.next_job_seq;
        objs.jobs.push(Win32JobHandleObject { handle: h, job_id });
        h
    });
    let Some(h) = handle else {
        release_job_handle_ref(job_id);
        return STATUS_NO_MEMORY;
    };
    if write_user_u64(handle_ptr, h) != STATUS_SUCCESS {
        let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
            let objs = st.win32_objects_mut();
            if let Some(pos) = objs.jobs.iter().position(|j| j.handle == h) {
                objs.jobs.remove(pos);
            }
        });
        release_job_handle_ref(job_id);
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

pub(super) fn nt_create_job_object(frame: &SyscallFrame) -> u64 {
    let (handle_ptr, _access, oa_ptr) = (frame.r10, frame.rdx, frame.r8);
    if handle_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let name = match read_job_name(oa_ptr) {
        Ok(name) => name,
        Err(status) => return status,
    };

    let mut candidate = Some(JobObject::new(
        NEXT_WIN32_JOB_ID.fetch_add(1, Ordering::Relaxed),
        name,
    ));

    let (job_id, existed) = {
        let mut jobs = WIN32_JOBS.lock();
        if let Some(ref target_name) = candidate.as_ref().and_then(|c| c.name.as_ref())
            && let Some(existing) = jobs
                .iter_mut()
                .find(|j| j.name.as_ref() == Some(*target_name))
        {
            existing.handle_refs = existing.handle_refs.saturating_add(1);
            (existing.id, true)
        } else if jobs.len() >= MAX_WIN32_JOBS {
            drop(jobs);
            drop(candidate);
            return STATUS_NO_MEMORY;
        } else {
            let job = candidate.take().expect("candidate job");
            let id = job.id;
            jobs.push(job);
            WIN32_JOB_COUNT.store(jobs.len(), Ordering::Release);
            (id, false)
        }
    };
    drop(candidate);

    let status = install_job_handle(handle_ptr, job_id);
    if status == STATUS_SUCCESS && existed {
        STATUS_OBJECT_NAME_EXISTS
    } else {
        status
    }
}

pub(super) fn nt_open_job_object(frame: &SyscallFrame) -> u64 {
    let (handle_ptr, _access, oa_ptr) = (frame.r10, frame.rdx, frame.r8);
    if handle_ptr == 0 || oa_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let name = match read_job_name(oa_ptr) {
        Ok(Some(name)) => name,
        Ok(None) => return STATUS_OBJECT_NAME_NOT_FOUND,
        Err(status) => return status,
    };
    let job_id = {
        let mut jobs = WIN32_JOBS.lock();
        let Some(existing) = jobs.iter_mut().find(|j| j.name.as_ref() == Some(&name)) else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        };
        existing.handle_refs = existing.handle_refs.saturating_add(1);
        existing.id
    };
    install_job_handle(handle_ptr, job_id)
}

pub(super) fn assign_pid_to_job_id(job_id: u64, target_pid: u64) -> u64 {
    if multitask::user_target_abi_if_alive(target_pid, 0).is_none() {
        return STATUS_INVALID_HANDLE;
    }
    let target_kernel_job = multitask::process_job(target_pid);
    let (res, iocp_info, affinity) = {
        let mut jobs = WIN32_JOBS.lock();
        if jobs
            .iter()
            .any(|j| j.id != job_id && j.pids.contains(&target_pid))
        {
            (Err(STATUS_ACCESS_DENIED), None, 0)
        } else if let Some(job) = jobs.iter_mut().find(|j| j.id == job_id) {
            if job.terminated {
                (Err(STATUS_ACCESS_DENIED), None, 0)
            } else if job.pids.contains(&target_pid) {
                (Ok(()), None, 0)
            } else if job.active_process_limit != 0
                && job.pids.len() >= job.active_process_limit as usize
            {
                (Err(STATUS_ACCESS_DENIED), None, 0)
            } else if job.pids.len() >= MAX_PIDS_PER_WIN32_JOB {
                (Err(STATUS_NO_MEMORY), None, 0)
            } else {
                job.pids.push(target_pid);
                job.total_processes = job.total_processes.saturating_add(1);
                if let Some(kjob) = target_kernel_job {
                    match (job.kernel_job_mixed, job.kernel_job) {
                        (false, None) => job.kernel_job = Some(kjob),
                        (false, Some(existing)) if existing != kjob => {
                            job.kernel_job = None;
                            job.kernel_job_mixed = true;
                        }
                        _ => {}
                    }
                }
                (Ok(()), job.iocp.clone(), job.affinity)
            }
        } else {
            (Err(STATUS_INVALID_HANDLE), None, 0)
        }
    };
    if let Err(status) = res {
        return status;
    }
    if affinity != 0 {
        let _ = multitask::set_windows_process_affinity(target_pid, affinity);
    }
    if let Some((weak_iocp, key)) = iocp_info
        && let Some(port) = weak_iocp.upgrade()
    {
        sync::post_iocp_completion(&port, key, target_pid, JOB_OBJECT_MSG_NEW_PROCESS as i32, 0);
    }
    STATUS_SUCCESS
}

pub(super) fn nt_assign_process_to_job_object(frame: &SyscallFrame) -> u64 {
    let (job_handle, proc_handle) = (frame.r10, frame.rdx);
    let Some(job_id) = resolve_job_id(job_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let Some(target_pid) = resolve_process_id(proc_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    assign_pid_to_job_id(job_id, target_pid)
}

pub(super) fn nt_is_process_in_job(frame: &SyscallFrame) -> u64 {
    let (proc_handle, job_handle) = (frame.r10, frame.rdx);
    let Some(target_pid) = resolve_process_id(proc_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    if multitask::user_target_abi_if_alive(target_pid, 0).is_none() {
        return STATUS_INVALID_HANDLE;
    }
    let filter_job_id = if job_handle == 0 {
        None
    } else {
        let Some(id) = resolve_job_id(job_handle) else {
            return STATUS_INVALID_HANDLE;
        };
        Some(id)
    };
    let jobs = WIN32_JOBS.lock();
    let in_job = match filter_job_id {
        Some(id) => jobs
            .iter()
            .find(|j| j.id == id)
            .is_some_and(|j| j.pids.contains(&target_pid)),
        None => jobs.iter().any(|j| j.pids.contains(&target_pid)),
    };
    if in_job {
        STATUS_PROCESS_IN_JOB
    } else {
        STATUS_PROCESS_NOT_IN_JOB
    }
}

pub(super) fn nt_terminate_job_object(frame: &SyscallFrame) -> u64 {
    let (job_handle, exit_status) = (frame.r10, (frame.rdx as u32) as u64);
    let Some(job_id) = resolve_job_id(job_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let (pids, iocp_info) = {
        let mut jobs = WIN32_JOBS.lock();
        let Some(job) = jobs.iter_mut().find(|j| j.id == job_id) else {
            return STATUS_INVALID_HANDLE;
        };
        job.terminated = true;
        (core::mem::take(&mut job.pids), job.iocp.clone())
    };
    sync::wake_job_waiters(job_id);
    let cur_pid = current_win32_pid();
    let mut kill_self = false;
    for pid in pids {
        if pid == cur_pid {
            kill_self = true;
        } else {
            let _ = terminate_foreign_process(pid, exit_status);
        }
    }
    if let Some((weak_iocp, key)) = iocp_info
        && let Some(port) = weak_iocp.upgrade()
    {
        sync::post_iocp_completion(&port, key, 0, JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO as i32, 0);
    }
    if kill_self {
        record_process_exit_status(cur_pid, exit_status as u32);
        sync::notify_task_exited(cur_pid, multitask::current_user_thread_id().unwrap_or(0), true);
        super::super::linux::record_linux_process_termination(
            cur_pid,
            (((exit_status as u32) & 0xff) << 8) as i32,
        );
        multitask::exit_current_user_process();
    }
    STATUS_SUCCESS
}

#[derive(Clone, Copy)]
struct JobScalarSnapshot {
    kernel_job: Option<multitask::JobId>,
    kernel_job_mixed: bool,
    total_processes: u32,
    terminated_processes: u32,
    limit_flags: u32,
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    minimum_working_set_size: u64,
    maximum_working_set_size: u64,
    active_process_limit: u32,
    affinity: u64,
    priority_class: u32,
    scheduling_class: u32,
    process_memory_limit: u64,
    job_memory_limit: u64,
    peak_process_memory_used: u64,
    peak_job_memory_used: u64,
    ui_restrictions: u32,
    end_of_job_time_action: u32,
}

impl JobScalarSnapshot {
    fn from_job(job: &JobObject) -> Self {
        Self {
            kernel_job: job.kernel_job,
            kernel_job_mixed: job.kernel_job_mixed,
            total_processes: job.total_processes,
            terminated_processes: job.terminated_processes,
            limit_flags: job.limit_flags,
            per_process_user_time_limit: job.per_process_user_time_limit,
            per_job_user_time_limit: job.per_job_user_time_limit,
            minimum_working_set_size: job.minimum_working_set_size,
            maximum_working_set_size: job.maximum_working_set_size,
            active_process_limit: job.active_process_limit,
            affinity: job.affinity,
            priority_class: job.priority_class,
            scheduling_class: job.scheduling_class,
            process_memory_limit: job.process_memory_limit,
            job_memory_limit: job.job_memory_limit,
            peak_process_memory_used: job.peak_process_memory_used,
            peak_job_memory_used: job.peak_job_memory_used,
            ui_restrictions: job.ui_restrictions,
            end_of_job_time_action: job.end_of_job_time_action,
        }
    }
}

fn fill_basic_limit_bytes(job: &JobScalarSnapshot, buf: &mut [u8]) {
    buf[0..8].copy_from_slice(&job.per_process_user_time_limit.to_le_bytes());
    buf[8..16].copy_from_slice(&job.per_job_user_time_limit.to_le_bytes());
    buf[16..20].copy_from_slice(&job.limit_flags.to_le_bytes());
    buf[24..32].copy_from_slice(&job.minimum_working_set_size.to_le_bytes());
    buf[32..40].copy_from_slice(&job.maximum_working_set_size.to_le_bytes());
    buf[40..44].copy_from_slice(&job.active_process_limit.to_le_bytes());
    buf[48..56].copy_from_slice(&job.affinity.to_le_bytes());
    buf[56..60].copy_from_slice(&job.priority_class.to_le_bytes());
    buf[60..64].copy_from_slice(&job.scheduling_class.to_le_bytes());
}

fn parse_basic_limit_bytes(job: &mut JobObject, buf: &[u8]) {
    job.per_process_user_time_limit = i64::from_le_bytes(buf[0..8].try_into().unwrap_or([0; 8]));
    job.per_job_user_time_limit = i64::from_le_bytes(buf[8..16].try_into().unwrap_or([0; 8]));
    job.limit_flags = u32::from_le_bytes(buf[16..20].try_into().unwrap_or([0; 4]));
    job.minimum_working_set_size = u64::from_le_bytes(buf[24..32].try_into().unwrap_or([0; 8]));
    job.maximum_working_set_size = u64::from_le_bytes(buf[32..40].try_into().unwrap_or([0; 8]));
    job.active_process_limit = u32::from_le_bytes(buf[40..44].try_into().unwrap_or([0; 4]));
    job.affinity = u64::from_le_bytes(buf[48..56].try_into().unwrap_or([0; 8]));
    job.priority_class = u32::from_le_bytes(buf[56..60].try_into().unwrap_or([0; 4]));
    job.scheduling_class = u32::from_le_bytes(buf[60..64].try_into().unwrap_or([0; 4]));
}

pub(super) fn nt_query_information_job_object(frame: &SyscallFrame) -> u64 {
    let (job_handle, info_class, info_ptr, length) = (
        frame.r10,
        (frame.rdx as u32) as u64,
        frame.r8,
        (frame.r9 as u32) as usize,
    );
    let ret_len_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let lookup_id = if job_handle == 0 {
        None
    } else {
        let Some(job_id) = resolve_job_id(job_handle) else {
            return STATUS_INVALID_HANDLE;
        };
        Some(job_id)
    };
    let cur_pid = if lookup_id.is_none() {
        current_win32_pid()
    } else {
        0
    };
    let mut job_pids: Vec<u64> = Vec::with_capacity(16);
    let job = loop {
        let step = {
            let jobs = WIN32_JOBS.lock();
            let found = match lookup_id {
                Some(job_id) => jobs.iter().find(|j| j.id == job_id),
                None => jobs.iter().find(|j| j.pids.contains(&cur_pid)),
            };
            match found {
                None => Ok(None),
                Some(j) if job_pids.capacity() < j.pids.len() => Err(j.pids.len()),
                Some(j) => {
                    job_pids.clear();
                    job_pids.extend_from_slice(&j.pids);
                    Ok(Some(JobScalarSnapshot::from_job(j)))
                }
            }
        };
        match step {
            Ok(Some(snap)) => break snap,
            Ok(None) => return STATUS_INVALID_HANDLE,
            Err(needed) => job_pids.reserve(needed - job_pids.len()),
        }
    };
    job_pids.retain(|&p| multitask::user_target_abi_if_alive(p, 0).is_some());

    match info_class {
        INFO_BASIC_ACCOUNTING => {
            const NEED: usize = 48;
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, NEED as u32);
            }
            if length < NEED || info_ptr == 0 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut out = [0_u8; NEED];
            out[36..40].copy_from_slice(&job.total_processes.to_le_bytes());
            out[40..44].copy_from_slice(&(job_pids.len() as u32).to_le_bytes());
            out[44..48].copy_from_slice(&job.terminated_processes.to_le_bytes());
            if usermem::write_current_user_bytes(info_ptr, &out).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        INFO_BASIC_AND_IO_ACCOUNTING => {
            const NEED: usize = 96;
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, NEED as u32);
            }
            if length < NEED || info_ptr == 0 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut out = [0_u8; NEED];
            out[36..40].copy_from_slice(&job.total_processes.to_le_bytes());
            out[40..44].copy_from_slice(&(job_pids.len() as u32).to_le_bytes());
            out[44..48].copy_from_slice(&job.terminated_processes.to_le_bytes());
            if usermem::write_current_user_bytes(info_ptr, &out).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        INFO_BASIC_LIMIT => {
            const NEED: usize = 64;
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, NEED as u32);
            }
            if length < NEED || info_ptr == 0 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut out = [0_u8; NEED];
            fill_basic_limit_bytes(&job, &mut out);
            if usermem::write_current_user_bytes(info_ptr, &out).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        INFO_EXTENDED_LIMIT => {
            const NEED: usize = 144;
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, NEED as u32);
            }
            if length < NEED || info_ptr == 0 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut peak_job_memory_used = job.peak_job_memory_used;
            if let Some(kjob) = job.kernel_job
                && let Ok(kinfo) = multitask::job_info(kjob)
                && kinfo.subtree_processes == job_pids.len() as u64
            {
                let live_bytes = kinfo.usage_memory_pages.saturating_mul(4096);
                if live_bytes > peak_job_memory_used {
                    peak_job_memory_used = live_bytes;
                }
            } else if job.kernel_job_mixed {
                // Members span multiple kernel Jobs: aggregate distinct kernel
                // Job usages instead of falling back to a stale peak.
                let mut seen: Vec<multitask::JobId> = Vec::new();
                let mut total_pages = 0_u64;
                for &pid in &job_pids {
                    if let Some(kjob) = multitask::process_job(pid)
                        && !seen.contains(&kjob)
                    {
                        seen.push(kjob);
                        if let Ok(kinfo) = multitask::job_info(kjob) {
                            total_pages = total_pages.saturating_add(kinfo.usage_memory_pages);
                        }
                    }
                }
                let live_bytes = total_pages.saturating_mul(4096);
                if live_bytes > peak_job_memory_used {
                    peak_job_memory_used = live_bytes;
                }
            }
            let mut out = [0_u8; NEED];
            fill_basic_limit_bytes(&job, &mut out);
            out[112..120].copy_from_slice(&job.process_memory_limit.to_le_bytes());
            out[120..128].copy_from_slice(&job.job_memory_limit.to_le_bytes());
            out[128..136].copy_from_slice(&job.peak_process_memory_used.to_le_bytes());
            out[136..144].copy_from_slice(&peak_job_memory_used.to_le_bytes());
            if usermem::write_current_user_bytes(info_ptr, &out).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        INFO_BASIC_PROCESS_ID_LIST => {
            if length < 16 || info_ptr == 0 {
                if ret_len_ptr != 0 {
                    let _ = write_user_u32_checked(ret_len_ptr, (16 + job_pids.len() * 8) as u32);
                }
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let max_ids = (length - 16) / 8;
            let count = job_pids.len().min(max_ids);
            let need = 16 + count * 8;
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, need as u32);
            }
            let mut out = alloc::vec![0_u8; need];
            out[0..4].copy_from_slice(&(job_pids.len() as u32).to_le_bytes());
            out[4..8].copy_from_slice(&(count as u32).to_le_bytes());
            for (idx, &pid) in job_pids.iter().take(count).enumerate() {
                out[16 + idx * 8..24 + idx * 8].copy_from_slice(&pid.to_le_bytes());
            }
            if usermem::write_current_user_bytes(info_ptr, &out).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            if count < job_pids.len() {
                rustos_user_abi::windows::STATUS_BUFFER_OVERFLOW
            } else {
                STATUS_SUCCESS
            }
        }
        INFO_BASIC_UI_RESTRICTIONS => {
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, 4);
            }
            if length < 4 || info_ptr == 0 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            write_user_u32_checked(info_ptr, job.ui_restrictions)
        }
        INFO_END_OF_JOB_TIME => {
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, 4);
            }
            if length < 4 || info_ptr == 0 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            write_user_u32_checked(info_ptr, job.end_of_job_time_action)
        }
        INFO_GROUP_INFORMATION => {
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, 2);
            }
            if length < 2 || info_ptr == 0 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            if usermem::write_current_user_bytes(info_ptr, &0_u16.to_le_bytes()).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

pub(super) fn nt_set_information_job_object(frame: &SyscallFrame) -> u64 {
    let (job_handle, info_class, info_ptr, length) = (
        frame.r10,
        (frame.rdx as u32) as u64,
        frame.r8,
        (frame.r9 as u32) as usize,
    );
    let Some(job_id) = resolve_job_id(job_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    if info_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }

    match info_class {
        INFO_BASIC_LIMIT => {
            if length < 64 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut buf = [0_u8; 64];
            if usermem::copy_from_current_user_exact(info_ptr, &mut buf).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            let mut pids = Vec::with_capacity(16);
            let affinity = loop {
                let step = {
                    let mut jobs = WIN32_JOBS.lock();
                    let Some(job) = jobs.iter_mut().find(|j| j.id == job_id) else {
                        return STATUS_INVALID_HANDLE;
                    };
                    if pids.capacity() < job.pids.len() {
                        Err(job.pids.len())
                    } else {
                        parse_basic_limit_bytes(job, &buf);
                        pids.clear();
                        pids.extend_from_slice(&job.pids);
                        Ok(job.affinity)
                    }
                };
                match step {
                    Ok(affinity) => break affinity,
                    Err(needed) => pids.reserve(needed - pids.len()),
                }
            };
            if affinity != 0 {
                for pid in pids {
                    let _ = multitask::set_windows_process_affinity(pid, affinity);
                }
            }
            STATUS_SUCCESS
        }
        INFO_EXTENDED_LIMIT => {
            if length < 144 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut buf = [0_u8; 144];
            if usermem::copy_from_current_user_exact(info_ptr, &mut buf).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            let mut pids = Vec::with_capacity(16);
            let affinity = loop {
                let step = {
                    let mut jobs = WIN32_JOBS.lock();
                    let Some(job) = jobs.iter_mut().find(|j| j.id == job_id) else {
                        return STATUS_INVALID_HANDLE;
                    };
                    if pids.capacity() < job.pids.len() {
                        Err(job.pids.len())
                    } else {
                        parse_basic_limit_bytes(job, &buf[..64]);
                        job.process_memory_limit =
                            u64::from_le_bytes(buf[112..120].try_into().unwrap_or([0; 8]));
                        job.job_memory_limit =
                            u64::from_le_bytes(buf[120..128].try_into().unwrap_or([0; 8]));
                        pids.clear();
                        pids.extend_from_slice(&job.pids);
                        Ok(job.affinity)
                    }
                };
                match step {
                    Ok(affinity) => break affinity,
                    Err(needed) => pids.reserve(needed - pids.len()),
                }
            };
            if affinity != 0 {
                for pid in pids {
                    let _ = multitask::set_windows_process_affinity(pid, affinity);
                }
            }
            STATUS_SUCCESS
        }
        INFO_BASIC_UI_RESTRICTIONS => {
            if length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut buf = [0_u8; 4];
            if usermem::copy_from_current_user_exact(info_ptr, &mut buf).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            let ui = u32::from_le_bytes(buf);
            let mut jobs = WIN32_JOBS.lock();
            let Some(job) = jobs.iter_mut().find(|j| j.id == job_id) else {
                return STATUS_INVALID_HANDLE;
            };
            job.ui_restrictions = ui;
            STATUS_SUCCESS
        }
        INFO_END_OF_JOB_TIME => {
            if length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut buf = [0_u8; 4];
            if usermem::copy_from_current_user_exact(info_ptr, &mut buf).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            let action = u32::from_le_bytes(buf);
            let mut jobs = WIN32_JOBS.lock();
            let Some(job) = jobs.iter_mut().find(|j| j.id == job_id) else {
                return STATUS_INVALID_HANDLE;
            };
            job.end_of_job_time_action = action;
            STATUS_SUCCESS
        }
        INFO_ASSOCIATE_COMPLETION_PORT => {
            if length < 16 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut buf = [0_u8; 16];
            if usermem::copy_from_current_user_exact(info_ptr, &mut buf).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            let key = u64::from_le_bytes(buf[0..8].try_into().unwrap_or([0; 8]));
            let port_handle = u64::from_le_bytes(buf[8..16].try_into().unwrap_or([0; 8]));
            let port_weak = if port_handle == 0 {
                None
            } else {
                let Some(port) = sync::resolve_iocp_object(port_handle) else {
                    return STATUS_INVALID_HANDLE;
                };
                Some(Arc::downgrade(&port))
            };
            let new_iocp = port_weak.map(|w| (w, key));
            let old_iocp = {
                let mut jobs = WIN32_JOBS.lock();
                let Some(job) = jobs.iter_mut().find(|j| j.id == job_id) else {
                    drop(jobs);
                    drop(new_iocp);
                    return STATUS_INVALID_HANDLE;
                };
                core::mem::replace(&mut job.iocp, new_iocp)
            };
            drop(old_iocp);
            STATUS_SUCCESS
        }
        INFO_SECURITY_LIMIT | INFO_CPU_RATE_CONTROL => STATUS_SUCCESS,
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

pub(super) fn assign_inherited_job_if_any(
    parent_pid: u64,
    child_pid: u64,
    proc_flags: u64,
) -> Result<(), u64> {
    if WIN32_JOB_COUNT.load(Ordering::Acquire) == 0 {
        return Ok(());
    }
    const PROCESS_CREATE_FLAGS_BREAKAWAY: u64 = 0x0000_0001;
    const JOB_OBJECT_LIMIT_BREAKAWAY_OK: u32 = 0x0800;
    const JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK: u32 = 0x1000;
    let parent_job = {
        let jobs = WIN32_JOBS.lock();
        jobs.iter()
            .find(|j| j.pids.contains(&parent_pid))
            .map(|j| (j.id, j.limit_flags))
    };
    let Some((job_id, limit_flags)) = parent_job else {
        return Ok(());
    };
    if (limit_flags & JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK) != 0 {
        return Ok(());
    }
    if (proc_flags & PROCESS_CREATE_FLAGS_BREAKAWAY) != 0
        && (limit_flags & JOB_OBJECT_LIMIT_BREAKAWAY_OK) != 0
    {
        return Ok(());
    }
    let status = assign_pid_to_job_id(job_id, child_pid);
    if status == STATUS_SUCCESS {
        Ok(())
    } else {
        Err(status)
    }
}
