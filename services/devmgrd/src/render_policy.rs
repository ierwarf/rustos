//! Ring3 `/dev/dri/renderD128` open admission, quota grants, and fault strikes.
//!
//! - **Owner:** `devmgrd` owns render-node open admission, per-owner concurrency
//!   limits, quota budgets, and strike/quarantine enforcement; Ring0 compat
//!   enforces only the admitted grant bounds on the data path.
//! - **Boundary:** `pid`/`tid` must match the kernel-attested IPC sender on
//!   open; `CLOSE_RELEASE` requires the exact unforgeable `lease_token` issued
//!   by `OPEN_ADMIT` (so delayed teardown reaps cannot be spoofed by another
//!   process).

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use gpu_policy::{JobGrant, Owner, StrikePolicy, Tier};
use rustos_user_abi::syscall::{
    DevmgrdRenderPolicyRequest, DevmgrdRenderPolicyResponse, DEVMGRD_RENDER_OP_CLOSE_RELEASE,
    DEVMGRD_RENDER_OP_OPEN_ADMIT, DEVMGRD_RENDER_POLICY_ABI_VERSION,
};

const RENDER_MAX_TOTAL_CONTEXTS: usize = 64;
const RENDER_MAX_CONTEXTS_PER_OWNER: u32 = 16;
const RENDER_MAX_BUFFER_OBJECTS: u32 = 4096;
const RENDER_MAX_TRACKED_OWNERS: usize = 1024;
const RENDER_MAX_GPU_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const RENDER_MAX_VISIBLE_BYTES: u64 = 512 * 1024 * 1024;
const RENDER_MAX_INFLIGHT: u32 = 64;
const RENDER_MAX_SUBMITS_PER_SEC: u32 = 4096;
const RENDER_STRIKE_LIMIT: u32 = 3;
const MIB: u64 = 1024 * 1024;
const PAGE_BYTES: u64 = 4096;
/// Headroom reserved for Linux NUMA node-1 metadata/slab (measured ~22-30 MiB
/// on a 256 MiB zone). Capped at 256 MiB on large pools.
const POOL_RESERVE_MAX_BYTES: u64 = 256 * MIB;

fn usable_pool_bytes(pool_bytes: u64) -> u64 {
    let reserve = (pool_bytes / 8).min(POOL_RESERVE_MAX_BYTES);
    pool_bytes.saturating_sub(reserve) & !(PAGE_BYTES - 1)
}

/// Bind per-context GPU and CPU-visible byte quotas to the attested pool window
/// when one is active, so quota refusal precedes a DVM node-1 `-ENOMEM`.
fn effective_quotas(base: JobGrant, pool_bytes: u64) -> (u64, u64) {
    if pool_bytes == 0 {
        return (base.max_gpu_bytes, base.max_visible_bytes);
    }
    let usable = usable_pool_bytes(pool_bytes);
    if usable == 0 {
        return (0, 0);
    }
    let max_gpu = base.max_gpu_bytes.min(usable);
    let max_visible = usable.min(max_gpu);
    (max_gpu, max_visible)
}

#[derive(Clone, Copy)]
struct OwnerState {
    grant: JobGrant,
    active_contexts: u32,
    strikes: u32,
    quarantined: bool,
}

impl OwnerState {
    fn shared_default() -> Self {
        Self {
            grant: JobGrant {
                tier: Tier::Shared,
                max_contexts: RENDER_MAX_CONTEXTS_PER_OWNER,
                max_gpu_bytes: RENDER_MAX_GPU_BYTES,
                max_visible_bytes: RENDER_MAX_VISIBLE_BYTES,
                max_inflight: RENDER_MAX_INFLIGHT,
                max_submits_per_sec: RENDER_MAX_SUBMITS_PER_SEC,
            },
            active_contexts: 0,
            strikes: 0,
            quarantined: false,
        }
    }
}

struct ActiveLease {
    owner: Owner,
    context_id: u32,
}

pub(crate) struct RenderPolicyManager {
    inner: Mutex<State>,
}

struct State {
    strikes: StrikePolicy,
    next_lease_token: u64,
    next_salt: u64,
    owners: BTreeMap<Owner, OwnerState>,
    leases: HashMap<u64, ActiveLease>,
}

impl RenderPolicyManager {
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(State {
                strikes: StrikePolicy {
                    limit: RENDER_STRIKE_LIMIT,
                },
                next_lease_token: 1,
                next_salt: 0x9e37_79b9_7f4a_7c15,
                owners: BTreeMap::new(),
                leases: HashMap::new(),
            }),
        }
    }

    pub(crate) fn handle(
        &self,
        request: &DevmgrdRenderPolicyRequest,
        sender_pid: u64,
        sender_tid: u64,
        render_rights: u64,
    ) -> DevmgrdRenderPolicyResponse {
        let mut response = DevmgrdRenderPolicyResponse {
            version: DEVMGRD_RENDER_POLICY_ABI_VERSION,
            ..DevmgrdRenderPolicyResponse::default()
        };
        if request.version != DEVMGRD_RENDER_POLICY_ABI_VERSION {
            response.status = libc::EINVAL;
            return response;
        }
        match request.op {
            DEVMGRD_RENDER_OP_OPEN_ADMIT => {
                if request.pid == 0
                    || request.tid == 0
                    || request.owner_generation == 0
                    || request.pid != sender_pid
                    || request.tid != sender_tid
                {
                    response.status = libc::EACCES;
                    return response;
                }
                if (request.open_flags & libc::O_DIRECTORY as u64) != 0 {
                    response.status = libc::ENOTDIR;
                    return response;
                }
                let owner = Owner {
                    pid: request.pid,
                    generation: request.owner_generation,
                };
                self.admit_open(
                    owner,
                    request.context_id,
                    render_rights,
                    request.pool_bytes,
                    &mut response,
                );
            }
            DEVMGRD_RENDER_OP_CLOSE_RELEASE => {
                if request.lease_token == 0 {
                    response.status = libc::EINVAL;
                    return response;
                }
                response.status =
                    self.release_lease(request.lease_token, request.context_id, request.had_fault != 0);
            }
            _ => {
                response.status = libc::EINVAL;
            }
        }
        response
    }

    fn admit_open(
        &self,
        owner: Owner,
        context_id: u32,
        render_rights: u64,
        pool_bytes: u64,
        response: &mut DevmgrdRenderPolicyResponse,
    ) {
        let mut state = self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.leases.len() >= RENDER_MAX_TOTAL_CONTEXTS {
            response.status = libc::ENOMEM;
            return;
        }
        let owner_state = state
            .owners
            .get(&owner)
            .copied()
            .unwrap_or_else(OwnerState::shared_default);
        if owner_state.quarantined || owner_state.grant.tier != Tier::Shared {
            response.status = libc::EACCES;
            return;
        }
        let (max_gpu_bytes, max_visible_bytes) = effective_quotas(owner_state.grant, pool_bytes);
        if max_gpu_bytes == 0 || max_visible_bytes == 0 {
            response.status = libc::EINVAL;
            return;
        }
        if owner_state.active_contexts >= owner_state.grant.max_contexts {
            response.status = libc::ENOMEM;
            return;
        }
        if !state.owners.contains_key(&owner) && state.owners.len() >= RENDER_MAX_TRACKED_OWNERS {
            let default_grant = OwnerState::shared_default().grant;
            state.owners.retain(|_, st| {
                st.active_contexts > 0
                    || st.quarantined
                    || st.strikes > 0
                    || st.grant != default_grant
            });
            if state.owners.len() >= RENDER_MAX_TRACKED_OWNERS {
                response.status = libc::ENOMEM;
                return;
            }
        }
        let lease_token = state.mint_lease_token();
        let entry = state
            .owners
            .entry(owner)
            .or_insert_with(OwnerState::shared_default);
        entry.active_contexts = entry.active_contexts.saturating_add(1);
        state.leases.insert(lease_token, ActiveLease { owner, context_id });

        response.status = 0;
        response.rights = render_rights;
        response.lease_token = lease_token;
        response.max_buffer_objects = RENDER_MAX_BUFFER_OBJECTS;
        response.max_inflight = owner_state.grant.max_inflight;
        response.max_submits_per_sec = owner_state.grant.max_submits_per_sec;
        response.max_gpu_bytes = max_gpu_bytes;
        response.max_visible_bytes = max_visible_bytes;
    }

    fn release_lease(&self, lease_token: u64, context_id: u32, had_fault: bool) -> i32 {
        let mut state = self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(lease) = state.leases.remove(&lease_token) else {
            return libc::ENOENT;
        };
        if context_id != 0 && lease.context_id != 0 && lease.context_id != context_id {
            // Restore lease if caller supplied an incompatible context_id.
            state.leases.insert(lease_token, lease);
            return libc::EINVAL;
        }
        let strike_limit = state.strikes.limit;
        let default_grant = OwnerState::shared_default().grant;
        let mut prune_owner = false;
        if let Some(owner_state) = state.owners.get_mut(&lease.owner) {
            owner_state.active_contexts = owner_state.active_contexts.saturating_sub(1);
            if had_fault {
                owner_state.strikes = owner_state.strikes.saturating_add(1);
                if owner_state.strikes >= strike_limit {
                    owner_state.quarantined = true;
                    owner_state.grant.tier = Tier::None;
                }
            }
            if owner_state.active_contexts == 0
                && !owner_state.quarantined
                && owner_state.strikes == 0
                && owner_state.grant == default_grant
            {
                prune_owner = true;
            }
        }
        if prune_owner {
            state.owners.remove(&lease.owner);
        }
        0
    }
}

impl State {
    fn mint_lease_token(&mut self) -> u64 {
        loop {
            let seq = self.next_lease_token;
            self.next_lease_token = seq.wrapping_add(1).max(1);
            // Mix bits so lease tokens are unpredictable and non-zero.
            self.next_salt = self
                .next_salt
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let candidate = (seq ^ self.next_salt).max(1);
            if !self.leases.contains_key(&candidate) {
                return candidate;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_req(pid: u64, gen: u64, context_id: u32) -> DevmgrdRenderPolicyRequest {
        DevmgrdRenderPolicyRequest {
            version: DEVMGRD_RENDER_POLICY_ABI_VERSION,
            op: DEVMGRD_RENDER_OP_OPEN_ADMIT,
            pid,
            tid: pid + 100,
            owner_generation: gen,
            open_flags: libc::O_RDWR as u64,
            lease_token: 0,
            context_id,
            had_fault: 0,
            pool_bytes: 0,
        }
    }

    fn close_req(lease_token: u64, context_id: u32, had_fault: bool) -> DevmgrdRenderPolicyRequest {
        DevmgrdRenderPolicyRequest {
            version: DEVMGRD_RENDER_POLICY_ABI_VERSION,
            op: DEVMGRD_RENDER_OP_CLOSE_RELEASE,
            pid: 999,
            tid: 1000,
            owner_generation: 0,
            open_flags: 0,
            lease_token,
            context_id,
            had_fault: u32::from(had_fault),
            pool_bytes: 0,
        }
    }

    #[test]
    fn quotas_scale_with_attested_pool_window_and_stay_clamped() {
        let mgr = RenderPolicyManager::new();
        for (pool_mib, expected_mib) in [
            (16, 14),
            (64, 56),
            (256, 224),
            (512, 448),
            (1024, 896),
            (4096, 2048),
        ] {
            let mut req = open_req(30 + pool_mib, 1, pool_mib as u32);
            req.pool_bytes = pool_mib * MIB;
            let reply = mgr.handle(&req, 30 + pool_mib, 130 + pool_mib, 0x17);
            assert_eq!(reply.status, 0, "pool_mib={pool_mib}");
            assert_eq!(reply.max_gpu_bytes, expected_mib * MIB, "pool_mib={pool_mib}");
            assert_eq!(reply.max_visible_bytes, expected_mib * MIB, "pool_mib={pool_mib}");
        }
        // Spoofed/huge pool sizes never exceed the default GPU ceiling.
        let mut huge = open_req(90, 1, 90);
        huge.pool_bytes = u64::MAX;
        let reply = mgr.handle(&huge, 90, 190, 0x17);
        assert_eq!(reply.status, 0);
        assert_eq!(reply.max_gpu_bytes, RENDER_MAX_GPU_BYTES);
        assert_eq!(reply.max_visible_bytes, RENDER_MAX_GPU_BYTES);

        // Sub-page non-zero pool sizes fail closed.
        let mut tiny = open_req(91, 1, 91);
        tiny.pool_bytes = 1024;
        assert_eq!(mgr.handle(&tiny, 91, 191, 0x17).status, libc::EINVAL);
    }

    #[test]
    fn admit_enforces_exact_sender_and_per_owner_context_cap() {
        let mgr = RenderPolicyManager::new();
        // Spoofed sender fails closed.
        let spoof = mgr.handle(&open_req(10, 1, 1), 11, 110, 0x17);
        assert_eq!(spoof.status, libc::EACCES);

        let mut tokens = Vec::new();
        for ctx in 1..=RENDER_MAX_CONTEXTS_PER_OWNER {
            let reply = mgr.handle(&open_req(10, 1, ctx), 10, 110, 0x17);
            assert_eq!(reply.status, 0);
            assert_ne!(reply.lease_token, 0);
            assert_eq!(reply.max_gpu_bytes, RENDER_MAX_GPU_BYTES);
            tokens.push((reply.lease_token, ctx));
        }

        // Next context for same owner is refused.
        let overflow = mgr.handle(&open_req(10, 1, 99), 10, 110, 0x17);
        assert_eq!(overflow.status, libc::ENOMEM);

        // Releasing one slot frees capacity cleanly (even via delayed maintenance PID).
        let (tok, ctx) = tokens.pop().unwrap();
        let rel = mgr.handle(&close_req(tok, ctx, false), 999, 1000, 0x17);
        assert_eq!(rel.status, 0);

        let reused = mgr.handle(&open_req(10, 1, 100), 10, 110, 0x17);
        assert_eq!(reused.status, 0);
    }

    #[test]
    fn fault_strikes_quarantine_repeat_offender_without_affecting_new_generation() {
        let mgr = RenderPolicyManager::new();
        for strike in 1..=RENDER_STRIKE_LIMIT {
            let admit = mgr.handle(&open_req(20, 5, strike), 20, 120, 0x17);
            assert_eq!(admit.status, 0);
            let rel = mgr.handle(&close_req(admit.lease_token, strike, true), 20, 120, 0x17);
            assert_eq!(rel.status, 0);
        }

        // Quarantined owner is now refused on open.
        let blocked = mgr.handle(&open_req(20, 5, 10), 20, 120, 0x17);
        assert_eq!(blocked.status, libc::EACCES);

        // Reused PID with a fresh generation is an independent process and admitted.
        let fresh_gen = mgr.handle(&open_req(20, 6, 11), 20, 120, 0x17);
        assert_eq!(fresh_gen.status, 0);
    }

    #[test]
    fn clean_release_prunes_idle_default_owners_without_leaking() {
        let mgr = RenderPolicyManager::new();
        for gen in 1..=128_u32 {
            let pid = 1000 + u64::from(gen);
            let admit = mgr.handle(&open_req(pid, u64::from(gen), gen), pid, pid + 100, 0x17);
            assert_eq!(admit.status, 0);
            let rel = mgr.handle(&close_req(admit.lease_token, gen, false), pid, pid + 100, 0x17);
            assert_eq!(rel.status, 0);
        }
        let state = mgr.inner.lock().unwrap();
        assert!(state.owners.is_empty(), "clean releases must prune idle default owners");
    }
}
