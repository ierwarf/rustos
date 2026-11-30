//! One initd subscriber. The notification carries no authority or data.
use super::{Lease, PostInitLease, BOOTSTRAP_MANIFEST, POST_INIT_MANIFEST, INITD_LEASE_ID};
use crate::service_updates::{Inspected, UpdateBook};
use rustos_user_abi::syscall::ROOTD_LEASE_STATE_RUNNING;

type LeaseState = (u64, u64, u16, u32, i32);
type Report = (u64, u64, u64, u16, i32, bool);

#[derive(Eq, PartialEq)]
struct Snapshot {
    core: [Option<LeaseState>; BOOTSTRAP_MANIFEST.len()],
    reports: [Option<Report>; POST_INIT_MANIFEST.len()],
    updates: [Option<Inspected>; POST_INIT_MANIFEST.len()],
}

impl Snapshot {
    fn read(core: &[Lease], reports: &[PostInitLease], updates: &UpdateBook) -> Self {
        Self {
            core: core::array::from_fn(|i| core.get(i).map(|l| {
                (l.service_id, l.pid, l.state, l.restart_budget, l.exit_status)
            })),
            reports: core::array::from_fn(|i| reports.get(i).map(|l| {
                let ready = l.state == ROOTD_LEASE_STATE_RUNNING && l.pid != 0
                    && rustos_svc_runtime::ipc::validate_service_owner(l.service_id, l.pid) >= 0;
                (l.service_id, l.pid, l.reporter_pid, l.state, l.exit_status, ready)
            })),
            updates: POST_INIT_MANIFEST.map(|spec| updates.inspect(spec.service_id).ok()),
        }
    }
}

struct Subscriber {
    pid: u64,
    endpoint: u64,
    observed: Snapshot,
}

pub(super) struct Watch(Option<Subscriber>);

impl Watch {
    pub(super) const fn new() -> Self { Self(None) }

    pub(super) fn install(&mut self, pid: u64, endpoint: u64, core: &[Lease], reports: &[PostInitLease], updates: &UpdateBook) {
        self.0 = Some(Subscriber { pid, endpoint, observed: Snapshot::read(core, reports, updates) });
    }

    pub(super) fn publish(&mut self, core: &[Lease], reports: &[PostInitLease], updates: &UpdateBook) {
        let Some(subscriber) = self.0.as_mut() else { return };
        if !core.iter().any(|l| l.service_id == INITD_LEASE_ID && l.pid == subscriber.pid && l.state == ROOTD_LEASE_STATE_RUNNING) {
            self.0 = None;
            return;
        }
        let published = Snapshot::read(core, reports, updates);
        if subscriber.observed != published {
            subscriber.observed = published;
            // Rootd's single broker has already applied the transition. The
            // exact endpoint handle bounds notification to this subscriber.
            if rustos_svc_runtime::ipc::notify_endpoint(subscriber.endpoint) < 0 {
                self.0 = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_state_is_quiet_and_old_initd_custody_is_discarded() {
        let mut core = [super::super::lease(BOOTSTRAP_MANIFEST[super::super::INITD_LEASE_INDEX])];
        core[0].pid = 41;
        core[0].state = ROOTD_LEASE_STATE_RUNNING;
        let updates = UpdateBook::new();
        let mut watch = Watch::new();
        watch.install(41, 1, &core, &[], &updates);
        watch.publish(&core, &[], &updates);
        assert!(watch.0.is_some(), "equal snapshot must not call the notify syscall");
        core[0].pid = 42;
        watch.publish(&core, &[], &updates);
        assert!(watch.0.is_none(), "the old subscriber is no longer current");
    }
}
