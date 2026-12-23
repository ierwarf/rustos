//! Two independent bootstrap services may prepare suspended images together.
//! Only initd's supervisor publishes PIDs, reports leases or activates them.
use super::{endpoint_admission_may_overlap, live_loader_endpoint, spawn_exec, StartupLaunchEntry};
use std::{ffi::CString, thread, time::Instant};

pub(super) fn independent(first: &StartupLaunchEntry, next: &StartupLaunchEntry) -> bool {
    first.package_id != next.package_id
        && first.exec != next.exec
        && endpoint_admission_may_overlap(&first.exec)
        && endpoint_admission_may_overlap(&next.exec)
        && !first.runtime_deps.contains(&next.package_id)
        && !next.runtime_deps.contains(&first.package_id)
}

type SpawnResult<'a> = (&'a StartupLaunchEntry, Result<i32, i32>);

pub(super) fn launch<'a>(
    first: &'a StartupLaunchEntry,
    partner: Option<&'a StartupLaunchEntry>,
    env: &[CString],
    deadline: Option<Instant>,
) -> Vec<SpawnResult<'a>> {
    // Resolve once before issuing any grant. Never retry a submitted launch
    // against another loader generation, even if its sibling succeeded.
    let endpoint = live_loader_endpoint();
    run(first, partner, |entry| {
        spawn_exec(endpoint?, &entry.exec, env, deadline)
    })
}

fn run<'a>(
    first: &'a StartupLaunchEntry,
    partner: Option<&'a StartupLaunchEntry>,
    spawn: impl Fn(&StartupLaunchEntry) -> Result<i32, i32> + Sync,
) -> Vec<SpawnResult<'a>> {
    let Some(next) = partner else {
        return vec![(first, spawn(first))];
    };
    thread::scope(|scope| {
        let worker = thread::Builder::new()
            .name("init-prepare".into())
            .spawn_scoped(scope, || spawn(next));
        let primary = spawn(first);
        let secondary = match worker {
            Ok(handle) => handle.join().expect("bootstrap loader worker panicked"),
            // No thread started and no operation was submitted. This is the
            // only point where we can safely execute the second job inline.
            Err(_) => spawn(next),
        };
        vec![(first, primary), (next, secondary)]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DEVMGRD_EXEC_PATH, NETD_EXEC_PATH, RUNTIMED_EXEC_PATH};

    fn entry(exec: &str) -> StartupLaunchEntry {
        StartupLaunchEntry {
            package_id: exec.into(),
            exec: exec.into(),
            runtime_deps: vec![],
            restart: true,
        }
    }

    #[test]
    fn never_pairs_consumers_duplicates_or_dependencies() {
        let first = entry(NETD_EXEC_PATH);
        let mut second = entry(DEVMGRD_EXEC_PATH);
        assert!(independent(&first, &second));
        assert!(!independent(&first, &first));
        assert!(!independent(&first, &entry(RUNTIMED_EXEC_PATH)));
        second.runtime_deps.push(first.package_id.clone());
        assert!(!independent(&first, &second));
        assert!(!independent(&second, &first));
    }

    #[test]
    fn sibling_success_survives_first_error_in_registry_order() {
        let first = entry(NETD_EXEC_PATH);
        let second = entry(DEVMGRD_EXEC_PATH);
        let (tx, rx) = std::sync::mpsc::channel();
        let rx = std::sync::Mutex::new(rx);
        let results = run(&first, Some(&second), |item| {
            if item == &first {
                rx.lock()
                    .unwrap()
                    .recv_timeout(std::time::Duration::from_secs(2))
                    .unwrap();
                Err(libc::EAGAIN)
            } else {
                tx.send(()).unwrap();
                Ok(42)
            }
        });
        assert_eq!(results, [(&first, Err(libc::EAGAIN)), (&second, Ok(42))]);
    }
}
