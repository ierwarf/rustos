// SPDX-License-Identifier: MIT
#![no_std]
//! Policy state machine of the `shared` GPU tier (owned by `gpud`).
//!
//! Pure and single-threaded: the owning service thread feeds it requests that
//! the kernel has already authenticated (pid + pid generation, never a
//! client-claimed identity) and provider records that the DVM transport has
//! already validated, and performs the I/O it describes through [`Event`]s.
//! It never reads command-stream bytes; it sees envelopes and charges.
//!
//! Invariants (checked by [`GpuPolicy::check_invariants`] and the tests):
//! - a job's charged bytes and context count equal the sum over its live
//!   contexts, and return to zero when they are destroyed;
//! - a data slot is held by exactly one in-flight submission;
//! - a fence is signaled only by a provider completion that names the exact
//!   context identity, ring, fence and ticket; there is no other path, so a
//!   fence is never fabricated;
//! - a context that is lost (hang, fault, provider reset, policy) fails every
//!   unfinished submission and accepts no new one;
//! - a software provider is refused outside the test profile.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use driver_domain_protocol::{
    DVM_GPU_CTX_DATA_SLOTS, DVM_GPU_CTX_LOSS_HANG, DVM_GPU_CTX_LOSS_FAULT,
    DVM_GPU_CTX_LOSS_POLICY, DVM_GPU_CTX_LOSS_PROVIDER_RESET, DVM_GPU_CTX_MAX_RINGS,
    DVM_GPU_CTX_PROVIDER_SOFTWARE_TEST, DVM_GPU_CTX_STATUS_DEVICE_LOST,
    DVM_GPU_CTX_STATUS_FAULT, DVM_GPU_CTX_STATUS_OK, DVM_GPU_CTX_STATUS_TIMEOUT, GpuCtxContext,
    GpuCtxMessage, GpuCtxPriority, GpuCtxResource, GpuCtxResourceKind, GpuCtxSubmit,
    GpuCtxSurface,
};

const _: () = assert!(DVM_GPU_CTX_DATA_SLOTS <= 64, "slot bitmap is one u64");

/// Linux errno numbers `gpud` maps errors onto (negated by the caller).
pub mod errno {
    pub const EPERM: i32 = 1;
    pub const ENOENT: i32 = 2;
    pub const EAGAIN: i32 = 11;
    pub const ENOMEM: i32 = 12;
    pub const EACCES: i32 = 13;
    pub const EBUSY: i32 = 16;
    pub const ENODEV: i32 = 19;
    pub const EINVAL: i32 = 22;
    pub const ESTALE: i32 = 116;
}

pub type JobId = u64;

/// Authenticated process identity. The generation defeats PID reuse.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Owner {
    pub pid: u64,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tier {
    /// No render node: the application renders in software in its own process.
    None,
    /// Accelerated through `gpud` with per-context isolation and budgets.
    Shared,
}

/// Per-Job grant. The numbers are derived by the caller (loaderd/gpud from the
/// machine's memory, like thread budgets); this crate never invents defaults.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JobGrant {
    pub tier: Tier,
    pub max_contexts: u32,
    /// Bytes of every resource kind, including DVM-private memory.
    pub max_gpu_bytes: u64,
    /// Bytes backed by the shared app-buffer aperture.
    pub max_visible_bytes: u64,
    pub max_inflight: u32,
    pub max_submits_per_sec: u32,
}

impl JobGrant {
    pub const fn none() -> Self {
        Self {
            tier: Tier::None,
            max_contexts: 0,
            max_gpu_bytes: 0,
            max_visible_bytes: 0,
            max_inflight: 0,
            max_submits_per_sec: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    Production,
    /// Allows a CPU-rendering provider. Its output is never GPU evidence.
    Test,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StrikePolicy {
    /// Hangs/faults a job may cause before it loses the `shared` tier.
    pub limit: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LimitKind {
    Contexts,
    GpuBytes,
    VisibleBytes,
    InFlight,
    ProviderContexts,
    Slots,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    NoProvider,
    SoftwareProviderRefused,
    NoGrant,
    Denied,
    Quarantined,
    NoSuchContext,
    NoSuchResource,
    NotOwner,
    /// The context was lost; the application sees device-lost.
    ContextLost,
    UnsupportedCapset,
    Invalid,
    Limit(LimitKind),
    RateLimited { retry_after_ns: u64 },
    /// A provider record that matches no live state (no state was changed).
    Stale,
}

impl Error {
    pub const fn errno(self) -> i32 {
        match self {
            Self::NoProvider | Self::SoftwareProviderRefused | Self::ContextLost => errno::ENODEV,
            Self::NoGrant | Self::Denied | Self::Quarantined => errno::EACCES,
            Self::NoSuchContext | Self::NoSuchResource => errno::ENOENT,
            Self::NotOwner => errno::EPERM,
            Self::UnsupportedCapset | Self::Invalid => errno::EINVAL,
            Self::Limit(LimitKind::InFlight | LimitKind::Slots) => errno::EBUSY,
            Self::Limit(_) => errno::ENOMEM,
            Self::RateLimited { .. } => errno::EAGAIN,
            Self::Stale => errno::ESTALE,
        }
    }
}

/// Side effects for the service loop to perform, in order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Event {
    /// Record to publish to the DVM render provider.
    Send(GpuCtxMessage),
    /// The provider completed this fence successfully.
    FenceSignaled { context_id: u64, ring_idx: u32, fence_id: u64 },
    /// The fence will never complete normally; the kernel must fail waiters
    /// with `status` (a `DVM_GPU_CTX_STATUS_*` value) and never signal success.
    FenceFailed { context_id: u64, ring_idx: u32, fence_id: u64, status: u32 },
    ContextLost { context_id: u64, reason: u32 },
    /// The job lost the `shared` tier; notify the user/admin API.
    Quarantined { job: JobId },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Live,
    Lost(u32),
}

#[derive(Clone, Copy)]
struct Charge {
    kind: GpuCtxResourceKind,
    bytes: u64,
}

#[derive(Clone, Copy)]
struct InFlight {
    fence_id: u64,
    ring_idx: u32,
    slot: u32,
}

struct Context {
    job: JobId,
    owner: Owner,
    ident: GpuCtxContext,
    rings: u32,
    state: State,
    resources: BTreeMap<u64, Charge>,
    /// ticket -> submission
    in_flight: BTreeMap<u64, InFlight>,
    next_ticket: u64,
    next_resource: u64,
    last_fence: [u64; DVM_GPU_CTX_MAX_RINGS as usize],
}

const SUBMIT_COST: u64 = 1_000_000_000;

struct JobState {
    grant: JobGrant,
    strikes: u32,
    quarantined: bool,
    contexts: u32,
    gpu_bytes: u64,
    visible_bytes: u64,
    in_flight: u32,
    /// Token bucket in units of 1e-9 submissions.
    tokens: u64,
    refilled_ns: u64,
    gpu_time_ns: u64,
}

impl JobState {
    fn new(grant: JobGrant, now_ns: u64) -> Self {
        Self {
            grant,
            strikes: 0,
            quarantined: false,
            contexts: 0,
            gpu_bytes: 0,
            visible_bytes: 0,
            in_flight: 0,
            tokens: bucket_cap(grant.max_submits_per_sec),
            refilled_ns: now_ns,
            gpu_time_ns: 0,
        }
    }
}

fn bucket_cap(rate: u32) -> u64 {
    u64::from(rate).saturating_mul(SUBMIT_COST)
}

#[derive(Clone, Copy)]
struct Provider {
    generation: u64,
    capset_mask: u64,
    max_contexts: u32,
    max_rings: u32,
}

pub struct GpuPolicy {
    profile: Profile,
    strikes: StrikePolicy,
    provider: Option<Provider>,
    /// Bumped whenever a provider generation ends; stamps new contexts.
    epoch: u32,
    jobs: BTreeMap<JobId, JobState>,
    contexts: BTreeMap<u64, Context>,
    next_context: u64,
    slots_used: u64,
    events: Vec<Event>,
}

impl GpuPolicy {
    pub fn new(profile: Profile, strikes: StrikePolicy) -> Self {
        Self {
            profile,
            strikes,
            provider: None,
            epoch: 1,
            jobs: BTreeMap::new(),
            contexts: BTreeMap::new(),
            next_context: 1,
            slots_used: 0,
            events: Vec::new(),
        }
    }

    /// Effects produced since the last call, oldest first.
    pub fn take_events(&mut self) -> Vec<Event> {
        core::mem::take(&mut self.events)
    }

    // ---- provider lifecycle -------------------------------------------------

    /// A provider announced itself. A different generation than the current one
    /// ends the old generation first (all its contexts are lost).
    pub fn provider_up(&mut self, info: GpuCtxMessage) -> Result<(), Error> {
        let GpuCtxMessage::ProviderInfo {
            provider_generation,
            capset_mask,
            max_contexts,
            max_rings,
            flags,
        } = info
        else {
            return Err(Error::Invalid);
        };
        if !info.is_valid() {
            return Err(Error::Invalid);
        }
        if flags & DVM_GPU_CTX_PROVIDER_SOFTWARE_TEST != 0 && self.profile != Profile::Test {
            return Err(Error::SoftwareProviderRefused);
        }
        if let Some(current) = self.provider {
            if current.generation == provider_generation {
                return Err(Error::Stale);
            }
            self.provider_down();
        }
        self.provider = Some(Provider {
            generation: provider_generation,
            capset_mask,
            max_contexts,
            max_rings,
        });
        Ok(())
    }

    /// The provider is gone (restart, reset, revoke). Every context is lost and
    /// every unfinished submission fails; the epoch advances so a late record
    /// from the old generation cannot match a new context.
    pub fn provider_down(&mut self) {
        self.provider = None;
        self.epoch = self.epoch.wrapping_add(1).max(1);
        let ids: Vec<u64> = self.contexts.keys().copied().collect();
        for id in ids {
            self.lose(id, DVM_GPU_CTX_LOSS_PROVIDER_RESET, false);
        }
    }

    pub fn has_provider(&self) -> bool {
        self.provider.is_some()
    }

    // ---- job grants ---------------------------------------------------------

    pub fn set_grant(&mut self, job: JobId, grant: JobGrant, now_ns: u64) {
        match self.jobs.get_mut(&job) {
            Some(state) => {
                state.grant = grant;
                state.tokens = state.tokens.min(bucket_cap(grant.max_submits_per_sec));
            }
            None => {
                self.jobs.insert(job, JobState::new(grant, now_ns));
            }
        }
    }

    /// Admin API: restore the `shared` tier after quarantine.
    pub fn readmit(&mut self, job: JobId) -> Result<(), Error> {
        let state = self.jobs.get_mut(&job).ok_or(Error::NoGrant)?;
        state.quarantined = false;
        state.strikes = 0;
        Ok(())
    }

    pub fn strikes(&self, job: JobId) -> Option<u32> {
        self.jobs.get(&job).map(|j| j.strikes)
    }

    pub fn gpu_time_ns(&self, job: JobId) -> Option<u64> {
        self.jobs.get(&job).map(|j| j.gpu_time_ns)
    }

    /// May this job open the render node now? Fail closed on every doubt.
    pub fn admit_open(&self, job: JobId) -> Result<(), Error> {
        let provider = self.provider.ok_or(Error::NoProvider)?;
        let _ = provider;
        let state = self.jobs.get(&job).ok_or(Error::NoGrant)?;
        if state.quarantined {
            return Err(Error::Quarantined);
        }
        match state.grant.tier {
            Tier::Shared => Ok(()),
            Tier::None => Err(Error::Denied),
        }
    }

    // ---- contexts -----------------------------------------------------------

    pub fn create_context(
        &mut self,
        job: JobId,
        owner: Owner,
        capset: u32,
        priority: GpuCtxPriority,
        rings: u32,
    ) -> Result<GpuCtxContext, Error> {
        self.admit_open(job)?;
        let provider = self.provider.ok_or(Error::NoProvider)?;
        if capset >= 64 || provider.capset_mask & (1 << capset) == 0 {
            return Err(Error::UnsupportedCapset);
        }
        if rings == 0 || rings > provider.max_rings {
            return Err(Error::Invalid);
        }
        let live = self
            .contexts
            .values()
            .filter(|c| c.state == State::Live)
            .count();
        if live >= provider.max_contexts as usize {
            return Err(Error::Limit(LimitKind::ProviderContexts));
        }
        let state = self.jobs.get_mut(&job).ok_or(Error::NoGrant)?;
        if state.contexts >= state.grant.max_contexts {
            return Err(Error::Limit(LimitKind::Contexts));
        }
        let ident = GpuCtxContext {
            provider_generation: provider.generation,
            context_id: self.next_context,
            context_epoch: self.epoch,
        };
        let message = GpuCtxMessage::CtxCreate {
            ctx: ident,
            capset,
            priority,
            rings,
            memory_budget_bytes: state.grant.max_gpu_bytes,
        };
        if !message.is_valid() {
            return Err(Error::Invalid);
        }
        self.next_context += 1;
        state.contexts += 1;
        self.contexts.insert(
            ident.context_id,
            Context {
                job,
                owner,
                ident,
                rings,
                state: State::Live,
                resources: BTreeMap::new(),
                in_flight: BTreeMap::new(),
                next_ticket: 1,
                next_resource: 1,
                last_fence: [0; DVM_GPU_CTX_MAX_RINGS as usize],
            },
        );
        self.events.push(Event::Send(message));
        Ok(ident)
    }

    /// The owner closed its last handle (or the kernel reports it exited).
    pub fn destroy_context(&mut self, context_id: u64, owner: Owner) -> Result<(), Error> {
        let ctx = self.contexts.get(&context_id).ok_or(Error::NoSuchContext)?;
        if ctx.owner != owner {
            return Err(Error::NotOwner);
        }
        self.remove(context_id);
        Ok(())
    }

    /// Every context of a process that exited (or whose PID was reused).
    pub fn owner_exited(&mut self, owner: Owner) {
        let ids: Vec<u64> = self
            .contexts
            .iter()
            .filter(|(_, c)| c.owner == owner)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.remove(id);
        }
    }

    fn remove(&mut self, context_id: u64) {
        let Some(ctx) = self.contexts.remove(&context_id) else {
            return;
        };
        if ctx.state == State::Live {
            self.events.push(Event::Send(GpuCtxMessage::CtxDestroy { ctx: ctx.ident }));
        }
        for submission in ctx.in_flight.values() {
            self.slots_used &= !(1u64 << submission.slot);
        }
        if let Some(job) = self.jobs.get_mut(&ctx.job) {
            job.in_flight -= ctx.in_flight.len() as u32;
            job.contexts -= 1;
            for charge in ctx.resources.values() {
                job.gpu_bytes -= charge.bytes;
                if charge.kind != GpuCtxResourceKind::GpuPrivate {
                    job.visible_bytes -= charge.bytes;
                }
            }
        }
    }

    // ---- resources ----------------------------------------------------------

    /// Charge and describe a new resource. The aperture range itself is owned by
    /// the kernel registry, which also guarantees ranges never overlap.
    pub fn create_resource(
        &mut self,
        context_id: u64,
        owner: Owner,
        kind: GpuCtxResourceKind,
        size_bytes: u64,
        aperture_offset: u64,
        surface: Option<GpuCtxSurface>,
    ) -> Result<u64, Error> {
        let ctx = self.live_context(context_id, owner)?;
        let resource_id = ctx.next_resource;
        let resource = GpuCtxResource {
            resource_id,
            kind,
            size_bytes,
            aperture_offset,
            surface,
        };
        let ident = ctx.ident;
        let job_id = ctx.job;
        let message = GpuCtxMessage::ResourceCreate { ctx: ident, resource };
        if !message.is_valid() {
            return Err(Error::Invalid);
        }
        let visible = kind != GpuCtxResourceKind::GpuPrivate;
        let job = self.jobs.get_mut(&job_id).ok_or(Error::NoGrant)?;
        let gpu_total = job.gpu_bytes.checked_add(size_bytes).ok_or(Error::Limit(LimitKind::GpuBytes))?;
        if gpu_total > job.grant.max_gpu_bytes {
            return Err(Error::Limit(LimitKind::GpuBytes));
        }
        let visible_total = if visible {
            job.visible_bytes
                .checked_add(size_bytes)
                .ok_or(Error::Limit(LimitKind::VisibleBytes))?
        } else {
            job.visible_bytes
        };
        if visible_total > job.grant.max_visible_bytes {
            return Err(Error::Limit(LimitKind::VisibleBytes));
        }
        job.gpu_bytes = gpu_total;
        job.visible_bytes = visible_total;
        let ctx = self.contexts.get_mut(&context_id).ok_or(Error::NoSuchContext)?;
        ctx.next_resource += 1;
        ctx.resources.insert(resource_id, Charge { kind, bytes: size_bytes });
        self.events.push(Event::Send(message));
        Ok(resource_id)
    }

    pub fn destroy_resource(
        &mut self,
        context_id: u64,
        owner: Owner,
        resource_id: u64,
    ) -> Result<(), Error> {
        let ctx = self.owned_context(context_id, owner)?;
        let charge = ctx.resources.remove(&resource_id).ok_or(Error::NoSuchResource)?;
        let (ident, live, job_id) = (ctx.ident, ctx.state == State::Live, ctx.job);
        let job = self.jobs.get_mut(&job_id).ok_or(Error::NoGrant)?;
        job.gpu_bytes -= charge.bytes;
        if charge.kind != GpuCtxResourceKind::GpuPrivate {
            job.visible_bytes -= charge.bytes;
        }
        if live {
            self.events.push(Event::Send(GpuCtxMessage::ResourceDestroy {
                ctx: ident,
                resource_id,
            }));
        }
        Ok(())
    }

    // ---- submission ---------------------------------------------------------

    /// Admit one submission. `fence_id` is the per-ring timeline value the kernel
    /// will signal on completion and must strictly increase per (context, ring).
    /// Returns the minted ticket and the data slot the kernel must copy the
    /// payload and resource id list into.
    #[allow(clippy::too_many_arguments)]
    pub fn submit(
        &mut self,
        context_id: u64,
        owner: Owner,
        ring_idx: u32,
        fence_id: u64,
        wait_ticket: u64,
        payload_bytes: u32,
        resources: &[u64],
        now_ns: u64,
    ) -> Result<(u64, u32), Error> {
        let ctx = self.live_context(context_id, owner)?;
        if ring_idx >= ctx.rings || fence_id <= ctx.last_fence[ring_idx as usize] {
            return Err(Error::Invalid);
        }
        let ticket = ctx.next_ticket;
        if wait_ticket >= ticket {
            return Err(Error::Invalid);
        }
        if resources.iter().any(|id| !ctx.resources.contains_key(id)) {
            return Err(Error::NoSuchResource);
        }
        let ident = ctx.ident;
        let job_id = ctx.job;
        let submit = GpuCtxSubmit {
            ticket,
            fence_id,
            wait_ticket,
            payload_bytes,
            resource_count: u32::try_from(resources.len()).map_err(|_| Error::Invalid)?,
            ring_idx,
            slot: 0,
        };
        if !(GpuCtxMessage::Submit { ctx: ident, submit }).is_valid() {
            return Err(Error::Invalid);
        }
        let job = self.jobs.get_mut(&job_id).ok_or(Error::NoGrant)?;
        if job.in_flight >= job.grant.max_inflight {
            return Err(Error::Limit(LimitKind::InFlight));
        }
        let elapsed = now_ns.saturating_sub(job.refilled_ns);
        let cap = bucket_cap(job.grant.max_submits_per_sec);
        let refilled = job
            .tokens
            .saturating_add(elapsed.saturating_mul(u64::from(job.grant.max_submits_per_sec)))
            .min(cap);
        if refilled < SUBMIT_COST {
            let rate = u64::from(job.grant.max_submits_per_sec).max(1);
            return Err(Error::RateLimited {
                retry_after_ns: (SUBMIT_COST - refilled).div_ceil(rate),
            });
        }
        let Some(slot) = (0..DVM_GPU_CTX_DATA_SLOTS).find(|s| self.slots_used & (1u64 << s) == 0)
        else {
            return Err(Error::Limit(LimitKind::Slots));
        };
        job.tokens = refilled - SUBMIT_COST;
        job.refilled_ns = now_ns;
        job.in_flight += 1;
        self.slots_used |= 1u64 << slot;
        let ctx = self.contexts.get_mut(&context_id).ok_or(Error::NoSuchContext)?;
        ctx.next_ticket += 1;
        ctx.last_fence[ring_idx as usize] = fence_id;
        ctx.in_flight.insert(ticket, InFlight { fence_id, ring_idx, slot });
        self.events.push(Event::Send(GpuCtxMessage::Submit {
            ctx: ident,
            submit: GpuCtxSubmit { slot, ..submit },
        }));
        Ok((ticket, slot))
    }

    /// A provider completion. Anything that does not match live state exactly is
    /// `Stale` and changes nothing.
    pub fn complete(&mut self, record: GpuCtxMessage) -> Result<(), Error> {
        let GpuCtxMessage::FenceComplete {
            ctx,
            ring_idx,
            status,
            fence_id,
            ticket,
            gpu_time_ns,
        } = record
        else {
            return Err(Error::Invalid);
        };
        if !record.is_valid() {
            return Err(Error::Invalid);
        }
        let known = self.contexts.get_mut(&ctx.context_id).ok_or(Error::Stale)?;
        if known.ident != ctx {
            return Err(Error::Stale);
        }
        let submission = *known.in_flight.get(&ticket).ok_or(Error::Stale)?;
        if submission.fence_id != fence_id || submission.ring_idx != ring_idx {
            return Err(Error::Stale);
        }
        known.in_flight.remove(&ticket);
        let job_id = known.job;
        self.slots_used &= !(1u64 << submission.slot);
        let mut strike = false;
        if let Some(job) = self.jobs.get_mut(&job_id) {
            job.in_flight -= 1;
            job.gpu_time_ns = job.gpu_time_ns.saturating_add(gpu_time_ns);
            strike = matches!(status, DVM_GPU_CTX_STATUS_TIMEOUT | DVM_GPU_CTX_STATUS_FAULT);
        }
        if status == DVM_GPU_CTX_STATUS_OK {
            self.events.push(Event::FenceSignaled {
                context_id: ctx.context_id,
                ring_idx,
                fence_id,
            });
        } else {
            self.events.push(Event::FenceFailed {
                context_id: ctx.context_id,
                ring_idx,
                fence_id,
                status,
            });
        }
        if strike {
            self.add_strike(job_id);
        }
        Ok(())
    }

    /// The provider reports that a context is lost.
    pub fn context_lost(&mut self, record: GpuCtxMessage) -> Result<(), Error> {
        let GpuCtxMessage::CtxLost { ctx, reason } = record else {
            return Err(Error::Invalid);
        };
        if !record.is_valid() {
            return Err(Error::Invalid);
        }
        let known = self.contexts.get(&ctx.context_id).ok_or(Error::Stale)?;
        if known.ident != ctx {
            return Err(Error::Stale);
        }
        self.lose(ctx.context_id, reason, false);
        Ok(())
    }

    // ---- internals ----------------------------------------------------------

    fn lose(&mut self, context_id: u64, reason: u32, notify_provider: bool) {
        let Some(ctx) = self.contexts.get_mut(&context_id) else {
            return;
        };
        if ctx.state != State::Live {
            return;
        }
        ctx.state = State::Lost(reason);
        let ident = ctx.ident;
        let job_id = ctx.job;
        let failed: Vec<(u64, InFlight)> = ctx.in_flight.iter().map(|(t, s)| (*t, *s)).collect();
        ctx.in_flight.clear();
        for (_, submission) in &failed {
            self.slots_used &= !(1u64 << submission.slot);
        }
        if let Some(job) = self.jobs.get_mut(&job_id) {
            job.in_flight -= failed.len() as u32;
        }
        for (_, submission) in failed {
            self.events.push(Event::FenceFailed {
                context_id,
                ring_idx: submission.ring_idx,
                fence_id: submission.fence_id,
                status: DVM_GPU_CTX_STATUS_DEVICE_LOST,
            });
        }
        self.events.push(Event::ContextLost { context_id, reason });
        if notify_provider {
            self.events.push(Event::Send(GpuCtxMessage::CtxDestroy { ctx: ident }));
        }
        if matches!(reason, DVM_GPU_CTX_LOSS_HANG | DVM_GPU_CTX_LOSS_FAULT) {
            self.add_strike(job_id);
        }
    }

    fn add_strike(&mut self, job_id: JobId) {
        let limit = self.strikes.limit;
        let Some(job) = self.jobs.get_mut(&job_id) else {
            return;
        };
        job.strikes = job.strikes.saturating_add(1);
        if job.quarantined || job.strikes < limit {
            return;
        }
        job.quarantined = true;
        self.events.push(Event::Quarantined { job: job_id });
        let ids: Vec<u64> = self
            .contexts
            .iter()
            .filter(|(_, c)| c.job == job_id && c.state == State::Live)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.lose(id, DVM_GPU_CTX_LOSS_POLICY, true);
        }
    }

    fn owned_context(&mut self, context_id: u64, owner: Owner) -> Result<&mut Context, Error> {
        let ctx = self.contexts.get_mut(&context_id).ok_or(Error::NoSuchContext)?;
        if ctx.owner != owner {
            return Err(Error::NotOwner);
        }
        Ok(ctx)
    }

    fn live_context(&mut self, context_id: u64, owner: Owner) -> Result<&mut Context, Error> {
        let ctx = self.owned_context(context_id, owner)?;
        match ctx.state {
            State::Live => Ok(ctx),
            State::Lost(_) => Err(Error::ContextLost),
        }
    }

    /// Cross-check every redundant counter against the source of truth.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        let mut slots = 0u64;
        for ctx in self.contexts.values() {
            for submission in ctx.in_flight.values() {
                let bit = 1u64 << submission.slot;
                if slots & bit != 0 {
                    return Err("a data slot is held by two submissions");
                }
                slots |= bit;
            }
            if matches!(ctx.state, State::Lost(_)) && !ctx.in_flight.is_empty() {
                return Err("a lost context still has submissions in flight");
            }
        }
        if slots != self.slots_used {
            return Err("slot bitmap disagrees with in-flight submissions");
        }
        for (id, job) in &self.jobs {
            let mut contexts = 0u32;
            let mut gpu = 0u64;
            let mut visible = 0u64;
            let mut in_flight = 0u32;
            for ctx in self.contexts.values().filter(|c| c.job == *id) {
                contexts += 1;
                in_flight += ctx.in_flight.len() as u32;
                for charge in ctx.resources.values() {
                    gpu += charge.bytes;
                    if charge.kind != GpuCtxResourceKind::GpuPrivate {
                        visible += charge.bytes;
                    }
                }
            }
            if contexts != job.contexts {
                return Err("job context count disagrees with the context table");
            }
            if gpu != job.gpu_bytes || visible != job.visible_bytes {
                return Err("job byte charge disagrees with its resources");
            }
            if in_flight != job.in_flight {
                return Err("job in-flight count disagrees with its contexts");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
