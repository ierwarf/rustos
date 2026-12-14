extern crate std;

use super::*;
use driver_domain_protocol::{
    DVM_APP_BUFFER_FORMAT_ARGB8888, DVM_GPU_CTX_ADMITTED_CAPSET_MASK, DVM_GPU_CTX_CAPSET_DRM,
    DVM_GPU_CTX_CAPSET_VENUS, DVM_GPU_CTX_LOSS_WORKER_EXIT,
};

const JOB: JobId = 7;
const OWNER: Owner = Owner { pid: 100, generation: 1 };

fn info(generation: u64, flags: u32) -> GpuCtxMessage {
    GpuCtxMessage::ProviderInfo {
        provider_generation: generation,
        capset_mask: DVM_GPU_CTX_ADMITTED_CAPSET_MASK,
        max_contexts: 4,
        max_rings: 4,
        flags,
    }
}

fn grant() -> JobGrant {
    JobGrant {
        tier: Tier::Shared,
        max_contexts: 2,
        max_gpu_bytes: 64 << 20,
        max_visible_bytes: 8 << 20,
        max_inflight: 4,
        max_submits_per_sec: 1000,
    }
}

fn policy() -> GpuPolicy {
    let mut p = GpuPolicy::new(Profile::Production, StrikePolicy { limit: 2 });
    p.provider_up(info(1, 0)).unwrap();
    p.set_grant(JOB, grant(), 0);
    p
}

fn context(p: &mut GpuPolicy) -> GpuCtxContext {
    let ctx = p
        .create_context(JOB, OWNER, DVM_GPU_CTX_CAPSET_DRM, GpuCtxPriority::Interactive, 2)
        .unwrap();
    p.take_events();
    ctx
}

fn complete(ctx: GpuCtxContext, ring: u32, status: u32, fence: u64, ticket: u64) -> GpuCtxMessage {
    GpuCtxMessage::FenceComplete {
        ctx,
        ring_idx: ring,
        status,
        fence_id: fence,
        ticket,
        gpu_time_ns: 10,
    }
}

#[test]
fn open_fails_closed_without_provider_grant_or_tier() {
    let mut p = GpuPolicy::new(Profile::Production, StrikePolicy { limit: 2 });
    assert_eq!(p.admit_open(JOB), Err(Error::NoProvider));
    p.provider_up(info(1, 0)).unwrap();
    assert_eq!(p.admit_open(JOB), Err(Error::NoGrant));
    p.set_grant(JOB, JobGrant::none(), 0);
    assert_eq!(p.admit_open(JOB), Err(Error::Denied));
    p.set_grant(JOB, grant(), 0);
    assert_eq!(p.admit_open(JOB), Ok(()));
    p.provider_down();
    assert_eq!(p.admit_open(JOB), Err(Error::NoProvider));
}

#[test]
fn software_provider_is_refused_in_production_only() {
    let mut prod = GpuPolicy::new(Profile::Production, StrikePolicy { limit: 2 });
    assert_eq!(
        prod.provider_up(info(1, DVM_GPU_CTX_PROVIDER_SOFTWARE_TEST)),
        Err(Error::SoftwareProviderRefused)
    );
    assert!(!prod.has_provider());
    let mut test = GpuPolicy::new(Profile::Test, StrikePolicy { limit: 2 });
    assert_eq!(test.provider_up(info(1, DVM_GPU_CTX_PROVIDER_SOFTWARE_TEST)), Ok(()));
}

#[test]
fn context_creation_is_bounded_by_capset_job_and_provider() {
    let mut p = policy();
    assert_eq!(
        p.create_context(JOB, OWNER, 1, GpuCtxPriority::Background, 1),
        Err(Error::UnsupportedCapset)
    );
    assert_eq!(
        p.create_context(JOB, OWNER, DVM_GPU_CTX_CAPSET_VENUS, GpuCtxPriority::Background, 9),
        Err(Error::Invalid)
    );
    context(&mut p);
    context(&mut p);
    assert_eq!(
        p.create_context(JOB, OWNER, DVM_GPU_CTX_CAPSET_DRM, GpuCtxPriority::Background, 1),
        Err(Error::Limit(LimitKind::Contexts))
    );
    p.check_invariants().unwrap();
}

#[test]
fn resources_are_charged_and_refunded() {
    let mut p = policy();
    let ctx = context(&mut p);
    let id = ctx.context_id;
    let private = p
        .create_resource(id, OWNER, GpuCtxResourceKind::GpuPrivate, 32 << 20, 0, None)
        .unwrap();
    let visible = p
        .create_resource(id, OWNER, GpuCtxResourceKind::CpuVisible, 4 << 20, 0, None)
        .unwrap();
    assert_eq!(
        p.create_resource(id, OWNER, GpuCtxResourceKind::CpuVisible, 8 << 20, 4 << 20, None),
        Err(Error::Limit(LimitKind::VisibleBytes))
    );
    assert_eq!(
        p.create_resource(id, OWNER, GpuCtxResourceKind::GpuPrivate, 40 << 20, 0, None),
        Err(Error::Limit(LimitKind::GpuBytes))
    );
    p.check_invariants().unwrap();
    p.destroy_resource(id, OWNER, private).unwrap();
    p.destroy_resource(id, OWNER, visible).unwrap();
    assert_eq!(p.destroy_resource(id, OWNER, visible), Err(Error::NoSuchResource));
    p.check_invariants().unwrap();
    // A failed charge leaves no trace: the whole budget is available again.
    assert!(p.create_resource(id, OWNER, GpuCtxResourceKind::GpuPrivate, 64 << 20, 0, None).is_ok());
}

#[test]
fn surface_resource_validates_geometry() {
    let mut p = policy();
    let ctx = context(&mut p);
    let surface = GpuCtxSurface {
        width: 32,
        height: 32,
        stride: 128,
        format: DVM_APP_BUFFER_FORMAT_ARGB8888,
    };
    assert!(p
        .create_resource(ctx.context_id, OWNER, GpuCtxResourceKind::Surface, 8192, 4096, Some(surface))
        .is_ok());
    assert_eq!(
        p.create_resource(ctx.context_id, OWNER, GpuCtxResourceKind::Surface, 8192, 4096, None),
        Err(Error::Invalid)
    );
}

#[test]
fn only_the_owner_may_act_on_a_context() {
    let mut p = policy();
    let ctx = context(&mut p);
    let stranger = Owner { pid: 100, generation: 2 };
    assert_eq!(p.destroy_context(ctx.context_id, stranger), Err(Error::NotOwner));
    assert_eq!(
        p.create_resource(ctx.context_id, stranger, GpuCtxResourceKind::GpuPrivate, 4096, 0, None),
        Err(Error::NotOwner)
    );
    assert_eq!(
        p.submit(ctx.context_id, stranger, 0, 1, 0, 64, &[], 0),
        Err(Error::NotOwner)
    );
}

#[test]
fn submit_then_provider_completion_signals_exactly_once() {
    let mut p = policy();
    let ctx = context(&mut p);
    let (ticket, slot) = p.submit(ctx.context_id, OWNER, 1, 5, 0, 256, &[], 0).unwrap();
    assert_eq!(ticket, 1);
    assert!(matches!(p.take_events().as_slice(), [Event::Send(GpuCtxMessage::Submit { .. })]));
    // Wrong ring, wrong fence, wrong ticket and a stale epoch all change nothing.
    assert_eq!(p.complete(complete(ctx, 0, 0, 5, ticket)), Err(Error::Stale));
    assert_eq!(p.complete(complete(ctx, 1, 0, 6, ticket)), Err(Error::Stale));
    assert_eq!(p.complete(complete(ctx, 1, 0, 5, ticket + 1)), Err(Error::Stale));
    let mut old = ctx;
    old.context_epoch += 1;
    assert_eq!(p.complete(complete(old, 1, 0, 5, ticket)), Err(Error::Stale));
    assert!(p.take_events().is_empty());
    p.check_invariants().unwrap();
    assert_eq!(p.complete(complete(ctx, 1, 0, 5, ticket)), Ok(()));
    assert_eq!(
        p.take_events(),
        std::vec![Event::FenceSignaled { context_id: ctx.context_id, ring_idx: 1, fence_id: 5 }]
    );
    assert_eq!(p.complete(complete(ctx, 1, 0, 5, ticket)), Err(Error::Stale), "no double signal");
    assert_eq!(p.gpu_time_ns(JOB), Some(10));
    let _ = slot;
    p.check_invariants().unwrap();
}

#[test]
fn fence_timeline_must_increase_and_waits_must_name_earlier_tickets() {
    let mut p = policy();
    let ctx = context(&mut p);
    let id = ctx.context_id;
    p.submit(id, OWNER, 0, 4, 0, 64, &[], 0).unwrap();
    assert_eq!(p.submit(id, OWNER, 0, 4, 0, 64, &[], 0), Err(Error::Invalid), "equal fence");
    assert_eq!(p.submit(id, OWNER, 0, 3, 0, 64, &[], 0), Err(Error::Invalid), "older fence");
    assert_eq!(p.submit(id, OWNER, 1, 1, 0, 64, &[], 0).map(|_| ()), Ok(()), "rings are independent");
    assert_eq!(p.submit(id, OWNER, 0, 9, 99, 64, &[], 0), Err(Error::Invalid), "future wait");
    assert_eq!(p.submit(id, OWNER, 0, 9, 1, 64, &[], 0).map(|_| ()), Ok(()));
    assert_eq!(p.submit(id, OWNER, 2, 1, 0, 64, &[], 0), Err(Error::Invalid), "ring out of range");
}

#[test]
fn submit_checks_resources_slots_inflight_and_rate() {
    let mut p = policy();
    let ctx = context(&mut p);
    let id = ctx.context_id;
    assert_eq!(p.submit(id, OWNER, 0, 1, 0, 64, &[42], 0), Err(Error::NoSuchResource));
    let res = p.create_resource(id, OWNER, GpuCtxResourceKind::GpuPrivate, 4096, 0, None).unwrap();
    for fence in 1..=4u64 {
        p.submit(id, OWNER, 0, fence, 0, 64, &[res], 0).unwrap();
    }
    assert_eq!(
        p.submit(id, OWNER, 0, 5, 0, 64, &[res], 0),
        Err(Error::Limit(LimitKind::InFlight))
    );
    p.check_invariants().unwrap();

    let mut limited = policy();
    limited.set_grant(JOB, JobGrant { max_submits_per_sec: 2, ..grant() }, 0);
    let ctx = context(&mut limited);
    limited.submit(ctx.context_id, OWNER, 0, 1, 0, 64, &[], 0).unwrap();
    limited.submit(ctx.context_id, OWNER, 0, 2, 0, 64, &[], 0).unwrap();
    let Err(Error::RateLimited { retry_after_ns }) =
        limited.submit(ctx.context_id, OWNER, 0, 3, 0, 64, &[], 0)
    else {
        panic!("third submit in the same instant must be rate limited");
    };
    assert!(retry_after_ns > 0);
    assert_eq!(
        limited.submit(ctx.context_id, OWNER, 0, 3, 0, 64, &[], retry_after_ns).map(|_| ()),
        Ok(())
    );
}

#[test]
fn global_slots_are_exhausted_across_jobs() {
    let mut p = policy();
    for job in 0..16u64 {
        p.set_grant(100 + job, JobGrant { max_inflight: 8, max_contexts: 1, ..grant() }, 0);
    }
    let mut taken = 0;
    'outer: for job in 0..16u64 {
        let owner = Owner { pid: 200 + job, generation: 1 };
        let ctx = p
            .create_context(100 + job, owner, DVM_GPU_CTX_CAPSET_DRM, GpuCtxPriority::Background, 1)
            .map(|c| c.context_id);
        let Ok(id) = ctx else { continue };
        for fence in 1..=8u64 {
            match p.submit(id, owner, 0, fence, 0, 64, &[], 0) {
                Ok(_) => taken += 1,
                Err(Error::Limit(LimitKind::Slots)) => break 'outer,
                Err(_) => break,
            }
        }
    }
    assert!(taken <= DVM_GPU_CTX_DATA_SLOTS);
    p.check_invariants().unwrap();
}

#[test]
fn lost_context_fails_everything_and_accepts_nothing() {
    let mut p = policy();
    let ctx = context(&mut p);
    let id = ctx.context_id;
    p.submit(id, OWNER, 0, 1, 0, 64, &[], 0).unwrap();
    p.submit(id, OWNER, 1, 1, 0, 64, &[], 0).unwrap();
    p.take_events();
    p.context_lost(GpuCtxMessage::CtxLost { ctx, reason: DVM_GPU_CTX_LOSS_WORKER_EXIT }).unwrap();
    let events = p.take_events();
    assert_eq!(
        events.iter().filter(|e| matches!(e, Event::FenceFailed { status: DVM_GPU_CTX_STATUS_DEVICE_LOST, .. })).count(),
        2
    );
    assert!(events.contains(&Event::ContextLost { context_id: id, reason: DVM_GPU_CTX_LOSS_WORKER_EXIT }));
    assert!(!events.iter().any(|e| matches!(e, Event::FenceSignaled { .. })));
    assert_eq!(p.submit(id, OWNER, 0, 9, 0, 64, &[], 0), Err(Error::ContextLost));
    p.check_invariants().unwrap();
    // The owner may still close it; nothing is sent to a provider that lost it.
    p.destroy_context(id, OWNER).unwrap();
    assert!(p.take_events().is_empty());
    p.check_invariants().unwrap();
}

#[test]
fn hangs_and_faults_strike_then_quarantine_until_readmitted() {
    let mut p = policy(); // limit 2
    let first = context(&mut p);
    let second = context(&mut p);
    p.submit(first.context_id, OWNER, 0, 1, 0, 64, &[], 0).unwrap();
    p.context_lost(GpuCtxMessage::CtxLost { ctx: first, reason: DVM_GPU_CTX_LOSS_HANG }).unwrap();
    assert_eq!(p.strikes(JOB), Some(1));
    assert_eq!(p.admit_open(JOB), Ok(()));
    p.take_events();
    p.submit(second.context_id, OWNER, 0, 1, 0, 64, &[], 0).unwrap();
    p.context_lost(GpuCtxMessage::CtxLost { ctx: second, reason: DVM_GPU_CTX_LOSS_FAULT }).unwrap();
    assert_eq!(p.admit_open(JOB), Err(Error::Quarantined));
    assert!(p.take_events().contains(&Event::Quarantined { job: JOB }));
    assert_eq!(
        p.create_context(JOB, OWNER, DVM_GPU_CTX_CAPSET_DRM, GpuCtxPriority::Background, 1),
        Err(Error::Quarantined)
    );
    p.readmit(JOB).unwrap();
    assert_eq!(p.admit_open(JOB), Ok(()));
    assert_eq!(p.strikes(JOB), Some(0));
    p.check_invariants().unwrap();
}

#[test]
fn timeout_completion_strikes_without_signaling_success() {
    let mut p = policy();
    let ctx = context(&mut p);
    let (ticket, _) = p.submit(ctx.context_id, OWNER, 0, 1, 0, 64, &[], 0).unwrap();
    p.take_events();
    p.complete(complete(ctx, 0, DVM_GPU_CTX_STATUS_TIMEOUT, 1, ticket)).unwrap();
    let events = p.take_events();
    assert_eq!(
        events,
        std::vec![Event::FenceFailed {
            context_id: ctx.context_id,
            ring_idx: 0,
            fence_id: 1,
            status: DVM_GPU_CTX_STATUS_TIMEOUT
        }]
    );
    assert_eq!(p.strikes(JOB), Some(1));
}

#[test]
fn quarantine_revokes_the_jobs_other_live_contexts() {
    let mut p = policy(); // limit 2, two contexts allowed
    let a = context(&mut p);
    let b = context(&mut p);
    p.context_lost(GpuCtxMessage::CtxLost { ctx: a, reason: DVM_GPU_CTX_LOSS_HANG }).unwrap();
    let (ticket, _) = p.submit(b.context_id, OWNER, 0, 1, 0, 64, &[], 0).unwrap();
    p.take_events();
    // The second strike comes from `b` itself; quarantine then revokes `b`.
    p.complete(complete(b, 0, DVM_GPU_CTX_STATUS_FAULT, 1, ticket)).unwrap();
    let events = p.take_events();
    assert!(events.contains(&Event::Quarantined { job: JOB }));
    assert!(events.contains(&Event::ContextLost {
        context_id: b.context_id,
        reason: DVM_GPU_CTX_LOSS_POLICY
    }));
    assert!(events.contains(&Event::Send(GpuCtxMessage::CtxDestroy { ctx: b })));
    assert_eq!(p.submit(b.context_id, OWNER, 0, 2, 0, 64, &[], 0), Err(Error::ContextLost));
    p.check_invariants().unwrap();
}

#[test]
fn provider_generation_change_loses_every_context_and_advances_the_epoch() {
    let mut p = policy();
    let ctx = context(&mut p);
    p.submit(ctx.context_id, OWNER, 0, 1, 0, 64, &[], 0).unwrap();
    p.take_events();
    assert_eq!(p.provider_up(info(1, 0)), Err(Error::Stale), "same generation twice");
    p.provider_up(info(2, 0)).unwrap();
    let events = p.take_events();
    assert!(events.contains(&Event::ContextLost {
        context_id: ctx.context_id,
        reason: DVM_GPU_CTX_LOSS_PROVIDER_RESET
    }));
    // A provider reset is not the application's fault.
    assert_eq!(p.strikes(JOB), Some(0));
    let fresh = context(&mut p);
    assert!(fresh.context_epoch > ctx.context_epoch);
    assert_eq!(p.complete(complete(ctx, 0, 0, 1, 1)), Err(Error::Stale));
    p.check_invariants().unwrap();
}

#[test]
fn owner_exit_destroys_all_contexts_and_returns_every_charge() {
    let mut p = policy();
    let a = context(&mut p);
    let b = context(&mut p);
    p.create_resource(a.context_id, OWNER, GpuCtxResourceKind::GpuPrivate, 1 << 20, 0, None).unwrap();
    p.create_resource(b.context_id, OWNER, GpuCtxResourceKind::CpuVisible, 4096, 0, None).unwrap();
    p.submit(a.context_id, OWNER, 0, 1, 0, 64, &[], 0).unwrap();
    p.take_events();
    p.owner_exited(OWNER);
    let sent = p
        .take_events()
        .into_iter()
        .filter(|e| matches!(e, Event::Send(GpuCtxMessage::CtxDestroy { .. })))
        .count();
    assert_eq!(sent, 2);
    p.check_invariants().unwrap();
    // The whole budget and every slot are available again.
    let again = context(&mut p);
    assert!(p
        .create_resource(again.context_id, OWNER, GpuCtxResourceKind::GpuPrivate, 64 << 20, 0, None)
        .is_ok());
}

#[test]
fn errno_mapping_is_total_and_distinguishes_device_lost() {
    for (error, errno) in [
        (Error::NoProvider, errno::ENODEV),
        (Error::ContextLost, errno::ENODEV),
        (Error::Denied, errno::EACCES),
        (Error::NotOwner, errno::EPERM),
        (Error::Invalid, errno::EINVAL),
        (Error::Limit(LimitKind::GpuBytes), errno::ENOMEM),
        (Error::Limit(LimitKind::InFlight), errno::EBUSY),
        (Error::RateLimited { retry_after_ns: 1 }, errno::EAGAIN),
        (Error::Stale, errno::ESTALE),
    ] {
        assert_eq!(error.errno(), errno, "{error:?}");
    }
}

/// Deterministic pseudo-random operation mix; invariants must hold after each.
#[test]
fn random_operation_mix_preserves_invariants() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut p = GpuPolicy::new(Profile::Production, StrikePolicy { limit: 3 });
    p.provider_up(info(1, 0)).unwrap();
    let owners: [Owner; 3] = [1, 2, 3].map(|n| Owner { pid: n, generation: 1 });
    for (i, _) in owners.iter().enumerate() {
        p.set_grant(i as u64 + 1, JobGrant { max_contexts: 3, ..grant() }, 0);
    }
    let mut live: std::vec::Vec<(GpuCtxContext, Owner, u64, u64, [u64; 4])> = std::vec::Vec::new();
    let mut now = 0u64;
    for step in 0..4000u32 {
        now += 1_000_000;
        let op = next() % 9;
        let who = (next() % 3) as usize;
        match op {
            0 => {
                if let Ok(ctx) = p.create_context(
                    who as u64 + 1,
                    owners[who],
                    DVM_GPU_CTX_CAPSET_DRM,
                    GpuCtxPriority::Background,
                    4,
                ) {
                    live.push((ctx, owners[who], 0, 0, [0; 4]));
                }
            }
            1 if !live.is_empty() => {
                let i = (next() as usize) % live.len();
                let (ctx, owner, ..) = live.remove(i);
                let _ = p.destroy_context(ctx.context_id, owner);
            }
            2 if !live.is_empty() => {
                let i = (next() as usize) % live.len();
                let (ctx, owner, ..) = live[i];
                let size = 4096 * (1 + next() % 64);
                let _ = p.create_resource(ctx.context_id, owner, GpuCtxResourceKind::GpuPrivate, size, 0, None);
            }
            3 if !live.is_empty() => {
                let i = (next() as usize) % live.len();
                let (ctx, owner, ..) = live[i];
                let _ = p.destroy_resource(ctx.context_id, owner, 1 + next() % 4);
            }
            4 | 5 if !live.is_empty() => {
                let i = (next() as usize) % live.len();
                let ring = (next() % 4) as usize;
                let (ctx, owner, _, _, ref mut fences) = live[i];
                fences[ring] += 1;
                let fence = fences[ring];
                let _ = p.submit(ctx.context_id, owner, ring as u32, fence, 0, 64, &[], now);
            }
            6 if !live.is_empty() => {
                let i = (next() as usize) % live.len();
                let (ctx, ..) = live[i];
                let ticket = 1 + next() % 8;
                let _ = p.complete(complete(ctx, (next() % 4) as u32, 0, 1 + next() % 8, ticket));
            }
            7 if !live.is_empty() => {
                let i = (next() as usize) % live.len();
                let (ctx, ..) = live[i];
                let _ = p.context_lost(GpuCtxMessage::CtxLost { ctx, reason: DVM_GPU_CTX_LOSS_WORKER_EXIT });
            }
            8 if step % 500 == 499 => {
                p.provider_down();
                let _ = p.provider_up(info(2 + u64::from(step), 0));
                live.clear();
                p.owner_exited(owners[0]);
                p.owner_exited(owners[1]);
                p.owner_exited(owners[2]);
            }
            _ => {}
        }
        p.take_events();
        p.check_invariants().unwrap_or_else(|why| panic!("step {step}: {why}"));
    }
}
