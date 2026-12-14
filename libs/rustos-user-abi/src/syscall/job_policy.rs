//! Versioned qualitative job ceilings, separate from Job ABI v4 limits.
//!
//! A set bit permits an operation at this ceiling; it does not grant authority
//! to a process. Broker bindings must also require their exact subject grant.
//! All 256 positions are ceiling positions, not service-role bits. Operation
//! bindings assign their meanings; an out-of-range index never permits access.
//!
//! - Owner: the ABI defines the wire; userspace chooses qualitative ceilings.
//! - Boundary: JobPolicy v1 is separate from the unchanged Job limits ABI v4.
//! - Lifecycle: masks carry no descriptor or positive subject authority.
//! - Concurrency: the wire gives no atomic whole-subtree snapshot guarantee.
//! - Failure: operation indexes outside the bitmap refuse rather than wrap.
//! - Forbidden: never interpret a ceiling bit as a service-role grant.
//! - Evidence: native all-word algebra/wire tests and job-policy-lifecycle.

pub const JOB_POLICY_ABI_VERSION: u16 = 1;
pub const JOB_POLICY_OP_GET: u16 = 1;
pub const JOB_POLICY_OP_SET: u16 = 2;
pub const JOB_POLICY_OP_GET_PROCESS: u16 = 3;
pub const JOB_POLICY_WORDS: usize = 4;
pub const JOB_POLICY_OPERATIONS: usize = JOB_POLICY_WORDS * u64::BITS as usize;

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosJobPolicy {
    pub words: [u64; JOB_POLICY_WORDS],
}

impl RustosJobPolicy {
    pub const EMPTY: Self = Self { words: [0; JOB_POLICY_WORDS] };
    pub const ALL: Self = Self { words: [u64::MAX; JOB_POLICY_WORDS] };

    pub const fn allows(self, operation: u16) -> bool {
        let operation = operation as usize;
        if operation >= JOB_POLICY_OPERATIONS {
            return false;
        }
        self.words[operation / 64] & (1_u64 << (operation % 64)) != 0
    }

    pub const fn with_operation(mut self, operation: u16, allowed: bool) -> Option<Self> {
        let operation = operation as usize;
        if operation >= JOB_POLICY_OPERATIONS {
            return None;
        }
        let word = &mut self.words[operation / 64];
        let bit = 1_u64 << (operation % 64);
        if allowed {
            *word |= bit;
        } else {
            *word &= !bit;
        }
        Some(self)
    }

    pub const fn intersection(self, parent: Self) -> Self {
        Self { words: [
            self.words[0] & parent.words[0],
            self.words[1] & parent.words[1],
            self.words[2] & parent.words[2],
            self.words[3] & parent.words[3],
        ] }
    }

    pub const fn is_subset_of(self, parent: Self) -> bool {
        ((self.words[0] & !parent.words[0])
            | (self.words[1] & !parent.words[1])
            | (self.words[2] & !parent.words[2])
            | (self.words[3] & !parent.words[3])) == 0
    }

    pub const fn is_empty(self) -> bool {
        (self.words[0] | self.words[1] | self.words[2] | self.words[3]) == 0
    }
}

/// Request/reply for `SYS_RUSTOS_JOB_POLICY`, ABI v1 (96 bytes).
///
/// All operations require a local typed Job descriptor: GET requires INSPECT,
/// SET requires SET_POLICY, and GET_PROCESS requires INSPECT | DUPLICATE on a
/// descriptor whose subtree contains the live `subject_pid`. GET_PROCESS reads
/// the process's exact Job identity and policy together without opening a new
/// descriptor; absent or out-of-scope processes return ESRCH. `flags`, `job`
/// and `effective` must be zero on input. `subject_pid` is nonzero only for
/// GET_PROCESS, and the two read operations require empty `own`. Replies return
/// exact job identity, own ceiling and live ancestor intersection. SET changes only the own
/// ceiling; it neither grants broker authority nor widens an ancestor ceiling.
/// Copyout failure does not undo a committed SET, as for SET_LIMITS.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosJobPolicyArgs {
    pub abi_version: u16,
    pub op: u16,
    pub flags: u32,
    pub job_handle: u64,
    pub job: u64,
    pub own: RustosJobPolicy,
    pub effective: RustosJobPolicy,
    pub subject_pid: u64,
}

impl RustosJobPolicyArgs {
    /// The closed request envelope ring0 admits before it consults any job
    /// authority: current ABI version, zero flags, no preset job or effective
    /// ceiling, and the operation's own `subject_pid`/`own` shape. GET and
    /// GET_PROCESS carry an empty `own`; only GET_PROCESS names a subject; SET
    /// carries the requested ceiling and no subject. Anything else is refused.
    pub const fn request_shape_valid(&self) -> bool {
        self.abi_version == JOB_POLICY_ABI_VERSION
            && self.flags == 0
            && self.job == 0
            && self.effective.is_empty()
            && match self.op {
                JOB_POLICY_OP_GET => self.subject_pid == 0 && self.own.is_empty(),
                JOB_POLICY_OP_GET_PROCESS => self.subject_pid != 0 && self.own.is_empty(),
                JOB_POLICY_OP_SET => self.subject_pid == 0,
                _ => false,
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_policy_wire_is_fixed_width_and_separate_from_v4_job_limits() {
        assert_eq!(super::super::SYS_RUSTOS_JOB_POLICY, 0x5255_005a);
        assert_eq!(core::mem::size_of::<RustosJobPolicy>(), 32);
        assert_eq!(core::mem::size_of::<RustosJobPolicyArgs>(), 96);
        assert_eq!(core::mem::align_of::<RustosJobPolicyArgs>(), 8);
        assert_eq!(core::mem::offset_of!(RustosJobPolicyArgs, job_handle), 8);
        assert_eq!(core::mem::offset_of!(RustosJobPolicyArgs, job), 16);
        assert_eq!(core::mem::offset_of!(RustosJobPolicyArgs, own), 24);
        assert_eq!(core::mem::offset_of!(RustosJobPolicyArgs, effective), 56);
        assert_eq!(core::mem::offset_of!(RustosJobPolicyArgs, subject_pid), 88);
        assert_eq!(super::super::JOB_ABI_VERSION, 4);
    }

    #[test]
    fn request_envelope_is_closed_per_operation() {
        let base = RustosJobPolicyArgs { abi_version: JOB_POLICY_ABI_VERSION, ..Default::default() };
        let get = RustosJobPolicyArgs { op: JOB_POLICY_OP_GET, job_handle: 9, ..base };
        let set = RustosJobPolicyArgs { op: JOB_POLICY_OP_SET, own: RustosJobPolicy::ALL, ..base };
        let process = RustosJobPolicyArgs { op: JOB_POLICY_OP_GET_PROCESS, subject_pid: 7, ..base };
        assert!(get.request_shape_valid() && set.request_shape_valid() && process.request_shape_valid());
        for invalid in [
            RustosJobPolicyArgs { abi_version: JOB_POLICY_ABI_VERSION + 1, ..get },
            RustosJobPolicyArgs { flags: 1, ..get },
            RustosJobPolicyArgs { job: 1, ..get },
            RustosJobPolicyArgs { effective: RustosJobPolicy::ALL, ..get },
            RustosJobPolicyArgs { subject_pid: 1, ..get },
            RustosJobPolicyArgs { own: RustosJobPolicy::ALL, ..get },
            RustosJobPolicyArgs { subject_pid: 1, ..set },
            RustosJobPolicyArgs { subject_pid: 0, ..process },
            RustosJobPolicyArgs { own: RustosJobPolicy::ALL, ..process },
            RustosJobPolicyArgs { op: 0, ..get },
            RustosJobPolicyArgs { op: 4, ..get },
        ] {
            assert!(!invalid.request_shape_valid());
        }
    }

    #[test]
    fn job_policy_checks_every_word_and_refuses_out_of_range_operations() {
        let mut policy = RustosJobPolicy::EMPTY;
        for operation in [0, 63, 64, 127, 128, 191, 192, 255] {
            policy = policy.with_operation(operation, true).unwrap();
            assert!(policy.allows(operation));
        }
        for operation in [1, 62, 65, 126, 129, 190, 193, 254, 256, u16::MAX] {
            assert!(!policy.allows(operation));
        }
        assert!(policy.with_operation(256, true).is_none());
        assert!(policy.with_operation(u16::MAX, false).is_none());
        assert!(!RustosJobPolicy::ALL.allows(256));
        for operation in [0, 63, 64, 127, 128, 191, 192, 255] {
            policy = policy.with_operation(operation, false).unwrap();
        }
        assert!(policy.is_empty());
    }

    #[test]
    fn job_policy_intersection_is_monotone_and_cannot_restore_ancestor_denials() {
        let child = RustosJobPolicy { words: [0xff, 0xff00, 0xff0000, 0xff000000] };
        let parent = RustosJobPolicy { words: [0x0f, 0x0f00, 0x0f0000, 0x0f000000] };
        let grandparent = RustosJobPolicy { words: [0x33, 0x3300, 0x330000, 0x33000000] };
        let effective = child.intersection(parent).intersection(grandparent);
        assert_eq!(effective.words, [3, 0x300, 0x30000, 0x3000000]);
        assert!(effective.is_subset_of(child));
        assert!(effective.is_subset_of(parent));
        assert!(effective.is_subset_of(grandparent));
        assert_eq!(effective.intersection(RustosJobPolicy::ALL), effective);
        assert!(effective.intersection(RustosJobPolicy::EMPTY).is_empty());
        assert!(!child.is_subset_of(parent));
        assert_eq!(child.intersection(parent), parent.intersection(child));
        assert_eq!(child.intersection(parent).intersection(grandparent),
                   child.intersection(parent.intersection(grandparent)));
    }
}

#[cfg(kani)]
mod verification {
    use super::*;

    fn any_policy() -> RustosJobPolicy {
        RustosJobPolicy { words: [kani::any(), kani::any(), kani::any(), kani::any()] }
    }

    /// One bit per operation, for every `u16` operation index: an index
    /// outside the 256-bit bitmap is refused rather than wrapped into a word.
    #[kani::proof]
    fn operation_index_selects_exactly_its_bit_and_out_of_range_never_permits() {
        let policy = any_policy();
        let operation: u16 = kani::any();
        let allowed: bool = kani::any();
        let in_range = (operation as usize) < JOB_POLICY_OPERATIONS;
        kani::cover!(in_range);
        kani::cover!(!in_range);
        if !in_range {
            assert!(!policy.allows(operation));
            assert!(!RustosJobPolicy::ALL.allows(operation));
            assert!(policy.with_operation(operation, allowed).is_none());
            return;
        }
        let word = operation as usize / 64;
        let bit = operation as usize % 64;
        assert_eq!(policy.allows(operation), (policy.words[word] >> bit) & 1 == 1);
        let Some(updated) = policy.with_operation(operation, allowed) else {
            panic!("an in-range operation must be settable");
        };
        assert_eq!(updated.allows(operation), allowed);
        // No other operation changes, so one grant cannot leak into a neighbour.
        let other: u16 = kani::any();
        kani::assume(other != operation);
        assert_eq!(updated.allows(other), policy.allows(other));
        assert!(!RustosJobPolicy::EMPTY.allows(operation));
        assert!(RustosJobPolicy::ALL.allows(operation));
    }

    /// The request envelope admits exactly the three closed shapes and nothing
    /// else, for every field value.
    #[kani::proof]
    fn request_envelope_admits_exactly_the_three_closed_shapes() {
        let args = RustosJobPolicyArgs {
            abi_version: kani::any(),
            op: kani::any(),
            flags: kani::any(),
            job_handle: kani::any(),
            job: kani::any(),
            own: any_policy(),
            effective: any_policy(),
            subject_pid: kani::any(),
        };
        let accepted = args.request_shape_valid();
        let common = args.abi_version == JOB_POLICY_ABI_VERSION
            && args.flags == 0
            && args.job == 0
            && args.effective.is_empty();
        kani::cover!(accepted && args.op == JOB_POLICY_OP_GET);
        kani::cover!(accepted && args.op == JOB_POLICY_OP_GET_PROCESS);
        kani::cover!(accepted && args.op == JOB_POLICY_OP_SET);
        kani::cover!(!accepted && common);
        if accepted {
            assert!(common);
            match args.op {
                JOB_POLICY_OP_GET => assert!(args.subject_pid == 0 && args.own.is_empty()),
                JOB_POLICY_OP_GET_PROCESS => assert!(args.subject_pid != 0 && args.own.is_empty()),
                JOB_POLICY_OP_SET => assert!(args.subject_pid == 0),
                _ => panic!("an unknown operation was admitted"),
            }
        }
        // Each rejected deviation is rejected for every other field value.
        if !common {
            assert!(!accepted);
        }
        if args.op != JOB_POLICY_OP_GET && args.op != JOB_POLICY_OP_GET_PROCESS && args.op != JOB_POLICY_OP_SET {
            assert!(!accepted);
        }
        // A GET-class read can never smuggle a ceiling in through `own`.
        if args.op != JOB_POLICY_OP_SET && !args.own.is_empty() {
            assert!(!accepted);
        }
    }

    /// The effective ceiling is the bitwise meet: an ancestor denial can never
    /// be restored by a descendant, and subset/empty agree with `allows`.
    #[kani::proof]
    fn ceiling_algebra_is_the_bitwise_meet_for_every_operation() {
        let child = any_policy();
        let parent = any_policy();
        let operation: u16 = kani::any();
        let meet = child.intersection(parent);
        assert_eq!(
            meet.allows(operation),
            child.allows(operation) && parent.allows(operation)
        );
        assert!(meet.is_subset_of(child));
        assert!(meet.is_subset_of(parent));
        if child.is_subset_of(parent) {
            kani::cover!(child.allows(operation));
            assert!(!child.allows(operation) || parent.allows(operation));
            assert_eq!(meet, child);
        } else {
            // A non-subset has a witness operation the parent denies.
            let witness = (0..JOB_POLICY_WORDS).find(|w| child.words[*w] & !parent.words[*w] != 0);
            kani::cover!(witness.is_some());
            assert!(witness.is_some());
        }
        kani::assume((operation as usize) < JOB_POLICY_OPERATIONS);
        if child.allows(operation) && !parent.allows(operation) {
            kani::cover!(true);
            assert!(!child.is_subset_of(parent));
        }
        assert_eq!(
            child.is_empty(),
            child.words[0] == 0 && child.words[1] == 0 && child.words[2] == 0 && child.words[3] == 0
        );
        if child.allows(operation) {
            assert!(!child.is_empty());
        }
    }
}

// Copy-out safety: no padding bytes (see `wire`).
crate::user_wire!(RustosJobPolicyArgs { abi_version: u16, op: u16, flags: u32, job_handle: u64, job: u64, own: RustosJobPolicy, effective: RustosJobPolicy, subject_pid: u64 });
crate::user_wire!(RustosJobPolicy { words: [u64; JOB_POLICY_WORDS] });
