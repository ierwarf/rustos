//! Syscall-subject capture for service capability decisions.
//!
//! - **Owner:** `kernel-compat` owns the live service-endpoint capability
//!   snapshot; policy remains in the named service.
//! - **Boundary:** scheduler current identity is sampled before the registry
//!   raw lock and returned only when the same PID owns the live capability.
//! - **Lifecycle:** validate capability → capture PID → lock registry →
//!   validate live owner → retain or reject the exact subject.
//! - **Concurrency:** callers carry the returned PID across blocking IPC and
//!   later raw critical sections instead of re-reading scheduler current state.
//! - **Failure:** zero capability, missing user subject, or stale/foreign
//!   endpoint returns `None` without manufacturing authority.
//! - **Forbidden:** no wildcard identity and no scheduler lookup while a raw
//!   service registry guard is live.
//! - **Evidence:** `service-call-authority` and `loader-request-authority`.

use super::*;

pub(crate) fn current_process_has_service_capability(capability: ServiceCapability) -> bool {
    current_process_with_service_capability(capability).is_some()
}

/// Return the exact syscall subject whose live endpoint owns `capability`.
pub(crate) fn current_process_with_service_capability(
    capability: ServiceCapability,
) -> Option<u64> {
    let process_id = multitask::current_user_process_id()?;
    if multitask::is_user_process_exiting(process_id) {
        return None;
    }
    for _ in 0..SERVICE_ENDPOINT_STABLE_READ_ATTEMPTS {
        let Some(seq) = SERVICE_PUBLICATION_SEQ.read_begin() else {
            core::hint::spin_loop();
            continue;
        };
        let mut found = false;
        for index in 0..MAX_SERVICE_ENDPOINTS {
            // ORDERING: Acquire pairs with Release stores in PublicationWords::{commit,clear};
            // PublicationSeq::read_validate rejects any interleaved publish/revoke.
            if SERVICE_ENDPOINTS[index].load(Ordering::Acquire) != 0
                && SERVICE_ENDPOINT_OWNERS[index].load(Ordering::Acquire) == process_id
                && ServiceCapabilitySet::from_wire(
                    // ORDERING: Acquire pairs with Release cap publication before endpoint commit.
                    SERVICE_ENDPOINT_CAPS[index].load(Ordering::Acquire),
                )
                .is_some_and(|held| held.contains(capability))
            {
                found = true;
                break;
            }
        }
        // ORDERING: Acquire fence keeps slot loads ahead of `SERVICE_PUBLICATION_SEQ` revalidation.
        core::sync::atomic::fence(Ordering::Acquire);
        if SERVICE_PUBLICATION_SEQ.read_validate(seq) {
            return found.then_some(process_id);
        }
    }
    let _registry = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
    current_process_has_service_capability_locked(capability, process_id).then_some(process_id)
}
