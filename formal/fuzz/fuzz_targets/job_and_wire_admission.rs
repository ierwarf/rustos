#![no_main]

use libfuzzer_sys::fuzz_target;
use rustos_user_abi::application_request::ApplicationRequest;
use rustos_user_abi::syscall::{
    RustosJobArgs, RustosJobKmemArgs, RustosJobMemoryQosArgs, RustosJobPolicy,
    RustosJobPolicyArgs, RustosJobSessionArgs, JOB_EVENT_ALL, JOB_KMEM_ABI_VERSION,
    JOB_KMEM_CLASS_TOTAL, JOB_KMEM_OP_SET_CLASS_LIMIT, JOB_OP_WAIT_EVENTS,
    JOB_POLICY_ABI_VERSION, JOB_POLICY_OP_GET, JOB_POLICY_OP_GET_PROCESS, JOB_POLICY_OP_SET,
};

fuzz_target!(|data: &[u8]| {
    if data.len() < 48 {
        return;
    }
    let words = [
        u64::from_le_bytes(data[0..8].try_into().unwrap()),
        u64::from_le_bytes(data[8..16].try_into().unwrap()),
        u64::from_le_bytes(data[16..24].try_into().unwrap()),
        u64::from_le_bytes(data[24..32].try_into().unwrap()),
        u64::from_le_bytes(data[32..40].try_into().unwrap()),
        u64::from_le_bytes(data[40..48].try_into().unwrap()),
    ];
    let p1 = RustosJobPolicy { words: [words[0], words[1], words[2], words[3]] };
    let p2 = RustosJobPolicy {
        words: [words[3], words[2], words[1], words[0]],
    };
    let inter = p1.intersection(p2);
    assert!(inter.is_subset_of(p1));
    assert!(inter.is_subset_of(p2));
    for bit in 0..256 {
        assert_eq!(inter.allows(bit), p1.allows(bit) && p2.allows(bit));
    }
    let policy_args = RustosJobPolicyArgs {
        abi_version: words[4] as u16,
        op: (words[4] >> 16) as u16,
        flags: (words[4] >> 32) as u32,
        job_handle: words[5],
        job: words[0],
        own: p1,
        effective: p2,
        subject_pid: words[1],
    };
    if policy_args.request_shape_valid() {
        assert_eq!(policy_args.abi_version, JOB_POLICY_ABI_VERSION);
        assert_eq!(policy_args.flags, 0);
        assert_eq!(policy_args.job, 0);
        assert!(policy_args.effective.is_empty());
        match policy_args.op {
            JOB_POLICY_OP_GET => {
                assert!(policy_args.subject_pid == 0 && policy_args.own.is_empty());
            }
            JOB_POLICY_OP_GET_PROCESS => {
                assert!(policy_args.subject_pid != 0 && policy_args.own.is_empty());
            }
            JOB_POLICY_OP_SET => assert_eq!(policy_args.subject_pid, 0),
            other => panic!("unexpected accepted op={other}"),
        }
    }
    let _ = ApplicationRequest {
        processes: words[0],
        threads: words[1],
        memory_pages_per_process: words[2],
    }
    .is_declared();
    let _ = RustosJobArgs {
        op: JOB_OP_WAIT_EVENTS,
        limit_mask: (words[0] as u32) & JOB_EVENT_ALL,
        limit_processes: words[1],
        limit_threads: words[2],
        ..RustosJobArgs::default()
    };
    for &op in &[0_u16, 1, 63, 64, 255, 256, u16::MAX] {
        let updated = p1.with_operation(op, (words[5] & 1) != 0);
        assert_eq!(updated.is_some(), op < 256);
        if let Some(u) = updated {
            assert_eq!(u.allows(op), (words[5] & 1) != 0);
        }
    }
    let _ = RustosJobKmemArgs {
        abi_version: JOB_KMEM_ABI_VERSION,
        op: JOB_KMEM_OP_SET_CLASS_LIMIT,
        flags: JOB_KMEM_CLASS_TOTAL,
        process_object_max_bytes: words[3],
        ..RustosJobKmemArgs::default()
    };
    let _ = RustosJobMemoryQosArgs::default();
    let _ = RustosJobSessionArgs::default();
});
