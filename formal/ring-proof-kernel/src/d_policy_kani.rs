//! Kani harnesses (stream D) over pure Ring 3 admission logic that guards a
//! trust boundary: the production files are compiled verbatim (see
//! `formal/ring-proofs.d/d_policy_wire.tsv`), so each harness exercises the
//! shipped function, not a model of it.

mod mmap {
    use crate::kani_src::d_mmap_policy::*;

    fn any_kind() -> MmapFdKind {
        match kani::any::<u8>() % 6 {
            0 => MmapFdKind::File,
            1 => MmapFdKind::Memfd,
            2 => MmapFdKind::DisplaySurface,
            3 => MmapFdKind::Device,
            4 => MmapFdKind::DeviceBuffer,
            _ => MmapFdKind::Other,
        }
    }

    fn any_sharing() -> MmapSharing {
        if kani::any() { MmapSharing::Private } else { MmapSharing::Shared }
    }

    /// Every plan the classifier admits has exactly the anonymous/sharing/
    /// descriptor shape the broker is able to honour, and every other shape is
    /// refused before any address-space mutation.
    #[kani::proof]
    fn mmap_plan_admits_only_shapes_the_broker_can_honour() {
        let anonymous: bool = kani::any();
        let sharing = any_sharing();
        let prot_none: bool = kani::any();
        let writable: bool = kani::any();
        let fd_kind = if kani::any() { Some(any_kind()) } else { None };
        let plan = plan_mmap_with_write(anonymous, sharing, prot_none, writable, fd_kind);
        let private = sharing == MmapSharing::Private;
        let shared = !private;
        kani::cover!(plan == Ok(MmapPlan::Reserved));
        kani::cover!(plan == Ok(MmapPlan::Anonymous));
        kani::cover!(plan == Ok(MmapPlan::FilePrivate));
        kani::cover!(plan == Ok(MmapPlan::FileShared));
        kani::cover!(plan == Ok(MmapPlan::MemfdShared));
        kani::cover!(plan == Ok(MmapPlan::DeviceShared));
        kani::cover!(plan == Err(MmapPlanError::InvalidFlags));
        kani::cover!(plan == Err(MmapPlanError::InvalidBacking));
        kani::cover!(plan == Err(MmapPlanError::AccessDenied));
        match plan {
            Ok(MmapPlan::Reserved) => {
                assert!(anonymous && private && fd_kind.is_none() && prot_none);
            }
            Ok(MmapPlan::Anonymous) => {
                assert!(anonymous && private && fd_kind.is_none() && !prot_none);
            }
            Ok(MmapPlan::FilePrivate) => {
                assert!(!anonymous && private && fd_kind == Some(MmapFdKind::File));
            }
            Ok(MmapPlan::FileShared) => {
                assert!(!anonymous && shared && fd_kind == Some(MmapFdKind::File));
            }
            Ok(MmapPlan::MemfdShared) => {
                // A writable private memfd view would need a COW copy the memfd
                // backing cannot provide: it is never admitted.
                assert!(!anonymous && fd_kind == Some(MmapFdKind::Memfd));
                assert!(shared || (private && !writable));
            }
            Ok(MmapPlan::DeviceShared) => {
                assert!(!anonymous && shared);
                assert!(matches!(
                    fd_kind,
                    Some(MmapFdKind::DisplaySurface | MmapFdKind::Device | MmapFdKind::DeviceBuffer)
                ));
            }
            Err(MmapPlanError::AccessDenied) => {
                assert!(!anonymous && shared && fd_kind == Some(MmapFdKind::Other));
            }
            Err(MmapPlanError::InvalidBacking) => {
                assert!(!anonymous && private && fd_kind.is_some());
                assert!(fd_kind != Some(MmapFdKind::File));
            }
            Err(MmapPlanError::InvalidFlags) => {}
        }
        // An anonymous mapping with a descriptor, a descriptor mapping without
        // one, and an anonymous shared mapping are never silently reinterpreted.
        if anonymous && fd_kind.is_some() {
            assert!(plan.is_err());
        }
        if !anonymous && fd_kind.is_none() {
            assert!(plan == Err(MmapPlanError::InvalidFlags));
        }
        if anonymous && shared {
            assert!(plan == Err(MmapPlanError::InvalidFlags));
        }
    }

    /// Exactly one of MAP_PRIVATE and MAP_SHARED in the type nibble is
    /// accepted; MAP_SHARED_VALIDATE (0x3), zero and every other nibble are not.
    #[kani::proof]
    fn mmap_type_nibble_is_exactly_private_or_shared() {
        let flags: u64 = kani::any();
        let parsed = parse_mmap_sharing(flags);
        kani::cover!(parsed == Ok(MmapSharing::Private));
        kani::cover!(parsed == Ok(MmapSharing::Shared));
        kani::cover!(parsed.is_err());
        assert!((parsed == Ok(MmapSharing::Private)) == (flags & MAP_TYPE == MAP_PRIVATE));
        assert!((parsed == Ok(MmapSharing::Shared)) == (flags & MAP_TYPE == MAP_SHARED));
        if parsed.is_err() {
            assert!(parsed == Err(MmapPlanError::InvalidFlags));
        }
    }

    /// The library-bind hint only ever fires for a readable, page-aligned
    /// private file mapping, and the demand hint additionally needs a long map.
    #[kani::proof]
    fn library_bind_hints_require_a_readable_aligned_private_file_mapping() {
        let plan = match kani::any::<u8>() % 6 {
            0 => MmapPlan::Reserved,
            1 => MmapPlan::Anonymous,
            2 => MmapPlan::FilePrivate,
            3 => MmapPlan::FileShared,
            4 => MmapPlan::MemfdShared,
            _ => MmapPlan::DeviceShared,
        };
        let prot: u64 = kani::any();
        let offset: u64 = kani::any();
        let map_len: u64 = kani::any();
        let bind = library_bind_candidate(plan, prot, offset);
        let demand = library_demand_candidate(plan, prot, offset, map_len);
        kani::cover!(bind);
        kani::cover!(demand);
        kani::cover!(bind && !demand);
        assert!(bind == (plan == MmapPlan::FilePrivate && prot & 1 != 0 && offset % 4096 == 0));
        assert!(demand == (bind && map_len >= LIBRARY_DEMAND_MIN_MAP_BYTES));
    }
}

mod affinity {
    use crate::kani_src::d_affinity_policy::*;
    use rustos_user_abi::syscall::{
        CPU_TOPOLOGY_MAX_LOGICAL_CPUS, CPU_TOPOLOGY_OBSERVATION_ABI_VERSION,
        LinuxSyscallOffloadRequest, Win32SyscallOffloadRequest,
        WIN32_TOPOLOGY_OBSERVATION_RESERVED_SHIFT, WIN32_TOPOLOGY_OBSERVATION_VERSION_SHIFT,
    };
    use rustos_user_abi::windows::{HANDLE_CURRENT_PROCESS, HANDLE_CURRENT_THREAD};

    const VALID_BITS: u64 = (1 << CPU_TOPOLOGY_MAX_LOGICAL_CPUS) - 1;

    fn any_linux() -> LinuxSyscallOffloadRequest {
        LinuxSyscallOffloadRequest {
            pid: kani::any(),
            arg0: kani::any(),
            arg1: kani::any(),
            arg2: kani::any(),
            arg3: kani::any(),
            mask: kani::any(),
            ..LinuxSyscallOffloadRequest::default()
        }
    }

    fn any_win32() -> Win32SyscallOffloadRequest {
        Win32SyscallOffloadRequest {
            arg0: kani::any(),
            arg1: kani::any(),
            arg2: kani::any(),
            arg3: kani::any(),
            arg4: kani::any(),
            arg5: kani::any(),
            ..Win32SyscallOffloadRequest::default()
        }
    }

    /// A Linux topology stamp is admitted exactly when the kernel's versioned,
    /// owner-bound, bounded, count-consistent observation is intact: a stale
    /// version, foreign target, empty/oversized mask or wrong count never is.
    #[kani::proof]
    fn linux_topology_stamp_is_admitted_exactly_when_intact() {
        let request = any_linux();
        let admitted = admit_online_mask(&request);
        let intact = request.arg2 == CPU_TOPOLOGY_OBSERVATION_ABI_VERSION
            && request.pid != 0
            && request.arg3 == request.pid
            && request.arg0 != 0
            && request.arg0 & !VALID_BITS == 0
            && request.arg1 != 0
            && request.arg1 <= CPU_TOPOLOGY_MAX_LOGICAL_CPUS
            && request.arg1 == u64::from(request.arg0.count_ones());
        kani::cover!(admitted.is_some());
        kani::cover!(admitted.is_none() && request.arg0 != 0);
        assert!(admitted.is_some() == intact);
        if let Some(mask) = admitted {
            assert!(mask == request.arg0 && mask != 0 && mask & !VALID_BITS == 0);
        }
        // The per-task mask never escapes the online mask and is never empty.
        let task = admit_linux_task_mask(&request);
        kani::cover!(task.is_some());
        if let Some((online, task_mask)) = task {
            assert!(admitted == Some(online));
            assert!(task_mask != 0 && task_mask & !online == 0);
            assert!(task_mask == u64::from(request.mask));
        }
        if admitted.is_none() {
            assert!(task.is_none());
        }
    }

    /// The Windows packed stamp carries one count byte, one version byte and no
    /// reserved bits; the count returned never truncates when narrowed to u8.
    #[kani::proof]
    fn windows_topology_stamp_is_exact_and_its_count_never_truncates() {
        let request = any_win32();
        let admitted = admit_windows_online_mask(&request);
        let count = request.arg5 & 0xff;
        let version = (request.arg5 >> WIN32_TOPOLOGY_OBSERVATION_VERSION_SHIFT) & 0xff;
        let reserved = request.arg5 >> WIN32_TOPOLOGY_OBSERVATION_RESERVED_SHIFT;
        let intact = version == CPU_TOPOLOGY_OBSERVATION_ABI_VERSION
            && reserved == 0
            && request.arg4 != 0
            && request.arg4 & !VALID_BITS == 0
            && count != 0
            && count <= CPU_TOPOLOGY_MAX_LOGICAL_CPUS
            && count == u64::from(request.arg4.count_ones());
        kani::cover!(admitted.is_some());
        kani::cover!(admitted.is_none() && request.arg4 != 0);
        assert!(admitted.is_some() == intact);
        if let Some((mask, online_count)) = admitted {
            assert!(mask == request.arg4);
            assert!(u64::from(online_count) == count);
            assert!(online_count >= 1 && u64::from(online_count) <= CPU_TOPOLOGY_MAX_LOGICAL_CPUS);
        }
    }

    /// Windows affinity requests name the exact pseudo handle, a nonempty mask
    /// inside the online mask, and (for a query) both output pointers.
    #[kani::proof]
    fn windows_affinity_admission_is_handle_exact_and_online_bounded() {
        let request = any_win32();
        let stamp = admit_windows_online_mask(&request);

        let process = admit_windows_set_process_affinity(&request);
        kani::cover!(process.is_some());
        if let Some(mask) = process {
            let (online, _) = stamp.unwrap();
            assert!(request.arg0 == HANDLE_CURRENT_PROCESS);
            assert!(mask == request.arg1 && mask != 0 && mask & !online == 0);
        }
        let thread = admit_windows_set_thread_affinity(&request);
        kani::cover!(thread.is_some());
        if let Some(mask) = thread {
            let (online, _) = stamp.unwrap();
            assert!(request.arg0 == HANDLE_CURRENT_THREAD);
            assert!(mask == request.arg1 && mask != 0 && mask & !online == 0);
        }
        // A handle is only ever one pseudo handle.
        assert!(process.is_none() || thread.is_none());

        let query = admit_windows_query_process_affinity(&request);
        kani::cover!(query.is_some());
        if let Some((process_mask, online)) = query {
            assert!(request.arg0 == HANDLE_CURRENT_PROCESS);
            assert!(request.arg1 != 0 && request.arg2 != 0);
            assert!(process_mask == request.arg3 && process_mask != 0 && process_mask & !online == 0);
        }
        if stamp.is_none() {
            assert!(process.is_none() && thread.is_none() && query.is_none());
        }
    }
}

mod rootd_job_policy {
    use crate::kani_src::d_rootd_job_policy::*;
    use rustos_user_abi::syscall::{
        JOB_POLICY_ABI_VERSION, JOB_POLICY_OP_SET, RustosJobPolicy, RustosJobPolicyArgs,
    };

    fn any_policy() -> RustosJobPolicy {
        RustosJobPolicy { words: [kani::any(), kani::any(), kani::any(), kani::any()] }
    }

    // Word compare: derived array equality lowers to `memcmp` and unwinds badly.
    fn same(a: &RustosJobPolicy, b: &RustosJobPolicy) -> bool {
        a.words[0] == b.words[0]
            && a.words[1] == b.words[1]
            && a.words[2] == b.words[2]
            && a.words[3] == b.words[3]
    }

    /// A reply is accepted only when it echoes the closed request exactly and
    /// its effective ceiling is a subset of its own; every Linux errno is
    /// preserved and every other failure is a protocol error, never success.
    // The production envelope compares 32-byte policies with derived `==` (memcmp).
    #[kani::proof]
    #[kani::unwind(34)]
    fn job_policy_reply_is_accepted_only_when_it_echoes_the_request() {
        let op: u16 = kani::any();
        let handle: u64 = kani::any();
        let subject_pid: u64 = kani::any();
        let own = any_policy();
        let mut seen: Option<RustosJobPolicyArgs> = None;
        let mut status_seen: i64 = 0;
        let result = call_with(op, handle, subject_pid, own, |args| {
            *args = RustosJobPolicyArgs {
                abi_version: kani::any(),
                op: kani::any(),
                flags: kani::any(),
                job_handle: kani::any(),
                job: kani::any(),
                own: any_policy(),
                effective: any_policy(),
                subject_pid: kani::any(),
            };
            seen = Some(*args);
            let status: i64 = kani::any();
            status_seen = status;
            status
        });
        let reply = seen.unwrap();
        kani::cover!(result.is_ok());
        kani::cover!(matches!(result, Err(e) if e == EPROTO));
        kani::cover!(matches!(result, Err(e) if e != EPROTO));
        match result {
            Ok(info) => {
                assert!(status_seen == 0);
                assert!(reply.abi_version == JOB_POLICY_ABI_VERSION);
                assert!(reply.op == op && reply.job_handle == handle);
                assert!(reply.flags == 0 && reply.subject_pid == subject_pid);
                assert!(reply.job != 0);
                assert!(reply.effective.is_subset_of(reply.own));
                if op == JOB_POLICY_OP_SET {
                    assert!(same(&reply.own, &own));
                }
                assert!(info.id == reply.job && same(&info.own, &reply.own) && same(&info.effective, &reply.effective));
            }
            Err(errno) => {
                if (-4095..=-1).contains(&status_seen) {
                    assert!(errno == -status_seen);
                } else {
                    assert!(errno == EPROTO);
                }
            }
        }
    }
}

mod winsrvd_wire {
    use crate::kani_src::d_winsrvd_wire::*;

    /// Bytes beyond the fixed header are never inspected, so a small frame
    /// body is enough: the declared request size is what drives admission.
    const BODY: usize = 8;

    /// A hello is attached only with our magic, our protocol version, a nonzero
    /// thread id and a zero reserved word, and then carries exactly that tid.
    #[kani::proof]
    fn hello_is_accepted_only_with_magic_version_tid_and_zero_reserved() {
        let raw: [u8; HELLO_LEN] = kani::any();
        let word = |at: usize| u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
        let hello = parse_hello(&raw);
        let intact = word(0) == HELLO_MAGIC
            && word(4) == generated::SERVER_PROTOCOL_VERSION
            && word(8) != 0
            && word(12) == 0;
        kani::cover!(hello.is_some());
        kani::cover!(hello.is_none() && word(0) == HELLO_MAGIC);
        assert!(hello.is_some() == intact);
        if let Some(hello) = hello {
            assert!(hello.tid == word(8) && hello.tid != 0);
        }
    }

    /// Framing never reads past the declared request, never completes a frame
    /// the buffer does not hold, and refuses an unknown request id or an
    /// oversize payload before any byte of it is consumed.
    #[kani::proof]
    fn framing_never_completes_past_the_buffer_and_refuses_oversize_or_unknown() {
        let bytes: [u8; REQUEST_MAX_SIZE + BODY] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let buf = &bytes[..len];
        let frame = frame_request(buf);
        let id = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        kani::cover!(matches!(frame, Frame::Incomplete) && len >= REQUEST_MAX_SIZE);
        kani::cover!(matches!(frame, Frame::Incomplete) && len < REQUEST_MAX_SIZE);
        kani::cover!(matches!(frame, Frame::Complete(_)));
        kani::cover!(matches!(frame, Frame::Invalid) && size > MAX_REQUEST_DATA);
        kani::cover!(matches!(frame, Frame::Invalid) && id as usize >= REQUEST_COUNT);
        match frame {
            Frame::Incomplete => {
                assert!(len < REQUEST_MAX_SIZE || len < REQUEST_MAX_SIZE + size);
            }
            Frame::Complete(total) => {
                assert!(len >= REQUEST_MAX_SIZE);
                assert!((id as usize) < REQUEST_COUNT && size <= MAX_REQUEST_DATA);
                assert!(total == REQUEST_MAX_SIZE + size && total <= len);
                // A completed frame decodes without a panic and its data is
                // exactly the declared size.
                let Some(request) = decode_request(&buf[..total]) else {
                    panic!("complete frame must decode");
                };
                assert!(request.id == id);
                assert!(request.data.len() == size);
                assert!(request.fixed.len() == REQUEST_MAX_SIZE);
            }
            Frame::Invalid => {
                assert!(len >= REQUEST_MAX_SIZE);
                assert!(id as usize >= REQUEST_COUNT || size > MAX_REQUEST_DATA);
            }
        }
        if len >= REQUEST_MAX_SIZE && (id as usize >= REQUEST_COUNT || size > MAX_REQUEST_DATA) {
            assert!(matches!(frame, Frame::Invalid));
        }
    }
}

mod windows_api {
    use crate::kani_src::d_windows_api::{Api, WineNtApi};

    /// Both Windows decoders are total over every `u64` syscall number, a
    /// decoded variant always carries exactly the number it was decoded from
    /// (a table arm cannot name a different variant's number), the RustOS
    /// range and the Wine NT range never both claim a number, and every
    /// RustOS call decodes from its own number.
    #[kani::proof]
    #[kani::unwind(20)]
    fn windows_syscall_numbers_decode_to_exactly_their_own_discriminant() {
        let raw: u64 = kani::any();
        let wine = WineNtApi::from_syscall_number(raw);
        let native = Api::from_syscall_number(raw);
        kani::cover!(wine.is_some());
        kani::cover!(native.is_some());
        kani::cover!(wine.is_none() && native.is_none());
        if let Some(api) = wine {
            assert!(raw < 0x1000);
            assert!(api as u16 as u64 == raw);
        }
        if let Some(api) = native {
            assert!(api.syscall_number() == raw);
        }
        assert!(wine.is_none() || native.is_none());
        for api in [
            Api::NtWriteFile,
            Api::NtReadFile,
            Api::NtDelayExecution,
            Api::NtClose,
            Api::NtGetConsoleMode,
            Api::NtSetConsoleMode,
            Api::RtlExitUserProcess,
            Api::NtAllocateVirtualMemory,
            Api::NtFreeVirtualMemory,
            Api::NtProtectVirtualMemory,
            Api::NtQueryVirtualMemory,
            Api::NtQuerySystemInformation,
            Api::RustosQueryProcessAffinity,
            Api::RustosSetProcessAffinity,
            Api::RustosSetThreadAffinity,
            Api::RustosGetCurrentProcessorNumber,
        ] {
            assert!(Api::from_syscall_number(api.syscall_number()) == Some(api));
        }
    }
}
