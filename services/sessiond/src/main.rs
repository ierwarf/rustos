use std::collections::{BTreeMap, BTreeSet};
use std::thread;
use std::time::{Duration, Instant};

use runtime_control::protocol::{DESKTOP_FILE_ID_CAPACITY, RUNTIME_WATCH_MAX_WAIT_MS};
use runtime_control::{
    decode_c_string, load_autostart_program_entries, load_runtime_launch_program_entries,
    load_startup_entries, DesktopProgramEntry,
    MutationOutcome, RuntimeClient, RuntimeRunningProgram, RuntimeTransaction, StartupMode, DEFAULT_APPLICATIONS_DIR,
    DEFAULT_AUTOSTART_DIR, DEFAULT_RUNTIME_LAUNCH_REGISTRY_PATH, RUNNING_PROGRAMS_DIGEST_UNKNOWN,
};
/// Floor of one watch park. A pending launch's settle and start-timeout
/// deadlines shorten the park (see `watch_wait`); this floor only keeps an
/// already-due deadline from turning the loop into a zero-wait spin. It is a
/// deadline bound, not a polling cadence: the program start/exit edge itself
/// wakes the watch.
// timing(park): bound immediate re-arms without delaying a running-set edge.
const WATCH_WAIT_FLOOR: Duration = Duration::from_millis(8);
/// Longest an idle session asks runtimed to hold the reply while the running
/// set is unchanged.
///
/// An idle session has one question - "did a program start or exit" - and used
/// to ask it on a timer, which meant a full `snapshot_running_programs` round
/// trip per interval for the life of the session to be told "no" almost every
/// time. Runtimed now answers that question on the edge, so this is only how
/// often the watch re-arms while genuinely nothing happens, and a `restart`
/// entry whose service dies is noticed in one broker pass instead of within a
/// polling interval.
const IDLE_WATCH_WAIT: Duration = Duration::from_millis(RUNTIME_WATCH_MAX_WAIT_MS as u64);
const LAUNCH_SETTLE_DELAY: Duration = Duration::from_millis(40);
const LAUNCH_START_TIMEOUT: Duration = Duration::from_secs(20);
const RETRY_BACKOFF: Duration = Duration::from_millis(200);
/// Launch requests per once-only app before sessiond stops asking. A request
/// that was accepted but never produced a running program is not a launch.
const MAX_LAUNCH_ATTEMPTS: u32 = 3;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct LaunchEntry {
    package_id: String,
    desktop_file_id: String,
    runtime_deps: Vec<String>,
    restart: bool,
}

#[derive(Clone, Debug)]
struct PendingRpc {
    entry: LaunchEntry,
    transaction: RuntimeTransaction,
    transport_retry_at: Option<Instant>,
}

impl PendingRpc {
    fn watch(&self, runtime: &RuntimeClient) -> MutationOutcome {
        runtime.watch_transaction(&self.transaction)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RpcDecision {
    Committed,
    Rejected(i32),
    Query,
    Unknown(i32),
}

/// Retry delay after the `rejections`-th consecutive refusal of one desktop
/// id: doubles from `RETRY_BACKOFF` up to 64x so a permanently refused entry is
/// not re-submitted and re-logged five times a second for the whole session.
fn rejection_delay(rejections: u32) -> Duration {
    RETRY_BACKOFF * (1_u32 << rejections.saturating_sub(1).min(6))
}

fn may_auto_launch(entry: &LaunchEntry, abandoned_packages: &BTreeSet<String>) -> bool {
    !abandoned_packages.contains(entry.package_id.as_str())
}

fn rpc_decision(outcome: MutationOutcome) -> RpcDecision {
    match outcome {
        MutationOutcome::Committed => RpcDecision::Committed,
        MutationOutcome::Rejected(err) => RpcDecision::Rejected(err),
        MutationOutcome::Pending | MutationOutcome::Transport(_) => RpcDecision::Query,
        MutationOutcome::Unknown(err) => RpcDecision::Unknown(err),
    }
}

#[derive(Clone, Debug)]
struct PendingLaunch {
    desktop_file_id: String,
    package_id: String,
    restart: bool,
    requested_at: Instant,
    /// The program was observed running at least once. If it then vanishes
    /// before settling it exited early; waiting out the launch timeout would
    /// only delay the retry by 20 s.
    first_seen_running: Option<Instant>,
}

impl PendingLaunch {
    fn observe_running(&mut self, now: Instant) -> bool {
        let first_seen = *self.first_seen_running.get_or_insert(now);
        now.saturating_duration_since(first_seen) >= LAUNCH_SETTLE_DELAY
    }
}

#[derive(Default)]
struct RunningMembership {
    wire_ids: Vec<[u8; DESKTOP_FILE_ID_CAPACITY]>,
    desktop_ids: BTreeSet<String>,
    packages: BTreeSet<String>,
}

impl RunningMembership {
    fn refresh(
        &mut self,
        running: &[RuntimeRunningProgram],
        package_by_desktop_id: &BTreeMap<String, String>,
    ) {
        // A watch timeout or launch-settling poll usually returns the same
        // identities. Compare exact bytes instead of decoding/reallocating
        // both String sets or trusting a potentially colliding digest.
        if self.wire_ids.iter().eq(running.iter().map(|program| &program.desktop_file_id)) {
            return;
        }
        self.wire_ids.clear();
        self.wire_ids.extend(running.iter().map(|program| program.desktop_file_id));
        self.desktop_ids.clear();
        self.desktop_ids.extend(
            self.wire_ids.iter().map(|id| decode_c_string(id)),
        );
        self.packages.clear();
        self.packages.extend(self.desktop_ids.iter().map(|desktop_id| {
            package_by_desktop_id
                .get(desktop_id)
                .cloned()
                .unwrap_or_else(|| package_id_from_desktop_id(desktop_id))
        }));
    }
}

fn main() {
    // The packaged binary remains a compatibility client for entries from a
    // legacy view absent from the signed runtime automatic catalog. It does
    // not register SESSIOND; runtimed owns that endpoint and its policy.
    let registry = match load_runtime_launch_program_entries(DEFAULT_RUNTIME_LAUNCH_REGISTRY_PATH) {
        Ok(registry) => registry,
        Err(error) => {
            observability_client::error!("sessiond", service, "cannot establish automatic launch custody: {error}");
            std::process::exit(1);
        }
    };
    let mut launch_entries = load_launch_entries();
    // Include owned entries for cross-catalog package dependency resolution,
    // even though this client must not issue their launches.
    let package_by_desktop_id = launch_entries
        .iter()
        .map(|entry| (entry.desktop_file_id.clone(), entry.package_id.clone()))
        .chain(registry.iter().map(|entry| (entry.desktop_file_id.clone(), entry.package_id.clone())))
        .collect::<BTreeMap<_, _>>();
    retain_legacy_launch_entries(&mut launch_entries, &registry);
    if launch_entries.is_empty() {
        return;
    }

    let runtime = match RuntimeClient::open_default() {
        Ok(client) => client,
        Err(err) => {
            observability_client::error!(
                "sessiond",
                service,
                "failed to open runtime device: errno={}",
                err
            );
            return;
        }
    };
    observability_client::info!(
        "sessiond",
        service,
        "loaded {} desktop/session entries",
        launch_entries.len()
    );
    // Packages that were observed running and settled; dependency authority.
    let mut launched_once_packages = BTreeSet::new();
    let mut launch_attempts = BTreeMap::<String, u32>::new();
    let mut abandoned_packages = BTreeSet::<String>::new();
    let mut pending_launch = None::<PendingLaunch>;
    let mut pending_rpc = None::<PendingRpc>;
    let mut retry_after = BTreeMap::<String, Instant>::new();
    // Consecutive early exits per desktop id; widens the retry delay so a
    // crash-looping `restart` service is not relaunched every 200 ms.
    let mut early_exits = BTreeMap::<String, u32>::new();
    // Consecutive refused or unpreparable launch submissions per desktop id.
    let mut rejections = BTreeMap::<String, u32>::new();
    let mut observed_digest = RUNNING_PROGRAMS_DIGEST_UNKNOWN;
    let mut running_membership = RunningMembership::default();

    loop {
        if let Some(mut pending) = pending_rpc.take() {
            if let Some(retry_at) = pending.transport_retry_at {
                // timing(backoff): only failed transport or watch admission
                // sleeps here; a healthy pending outcome is held by runtimed.
                thread::sleep(retry_at.saturating_duration_since(Instant::now()));
            }
            let outcome = pending.watch(&runtime);
            match rpc_decision(outcome) {
                RpcDecision::Committed => {
                    if !pending.entry.restart {
                        *launch_attempts
                            .entry(pending.entry.package_id.clone())
                            .or_insert(0) += 1;
                    }
                    retry_after.remove(pending.entry.desktop_file_id.as_str());
                    rejections.remove(pending.entry.desktop_file_id.as_str());
                    pending_launch = Some(PendingLaunch {
                        desktop_file_id: pending.entry.desktop_file_id,
                        package_id: pending.entry.package_id,
                        restart: pending.entry.restart,
                        requested_at: Instant::now(),
                        first_seen_running: None,
                    });
                }
                RpcDecision::Rejected(err) => {
                    observability_client::error!(
                        "sessiond",
                        service,
                        "launch {} rejected: errno={err}",
                        pending.entry.desktop_file_id
                    );
                    let count = rejections
                        .entry(pending.entry.desktop_file_id.clone())
                        .or_insert(0);
                    *count = count.saturating_add(1);
                    retry_after.insert(
                        pending.entry.desktop_file_id,
                        Instant::now() + rejection_delay(*count),
                    );
                }
                RpcDecision::Query => {
                    pending.transport_retry_at = matches!(outcome, MutationOutcome::Transport(_))
                        .then(|| Instant::now() + RETRY_BACKOFF);
                    pending_rpc = Some(pending);
                }
                RpcDecision::Unknown(err) => {
                    observability_client::error!(
                        "sessiond",
                        service,
                        "launch {} outcome unknown: errno={err}; automatic launch disabled",
                        pending.entry.desktop_file_id
                    );
                    abandoned_packages.insert(pending.entry.package_id);
                }
            }
            continue;
        }
        let observed = observe_running_programs(
            &runtime,
            pending_launch.as_ref(),
            &mut observed_digest,
            &retry_after,
        );
        let running = match observed {
            Ok(running) => running,
            Err(err) => {
                observability_client::error!(
                    "sessiond",
                    service,
                    "snapshot running failed: errno={}",
                    err
                );
                // A failing runtime channel must not turn into an error-log
                // spin, pending launch or not.
                // timing(backoff): fixed failure backoff of the runtime channel.
                thread::sleep(RETRY_BACKOFF);
                continue;
            }
        };

        running_membership.refresh(&running, &package_by_desktop_id);

        if let Some(pending) = pending_launch.as_mut() {
            if running_membership.desktop_ids.contains(pending.desktop_file_id.as_str()) {
                let settled = pending.observe_running(Instant::now());
                retry_after.remove(pending.desktop_file_id.as_str());
                if settled {
                    observability_client::info!(
                        "sessiond",
                        service,
                        "launch settled for {}",
                        pending.desktop_file_id
                    );
                    if !pending.restart {
                        launched_once_packages.insert(pending.package_id.clone());
                    }
                    launch_attempts.remove(pending.package_id.as_str());
                    early_exits.remove(pending.desktop_file_id.as_str());
                    pending_launch = None;
                }
                continue;
            }

            let exited_early = pending.first_seen_running.is_some();
            if !exited_early && pending.requested_at.elapsed() < LAUNCH_START_TIMEOUT {
                // The next pass parks in the runtimed watch until the program
                // starts (edge) or the start timeout is due (deadline).
                continue;
            }

            if exited_early {
                observability_client::warn!(
                    "sessiond",
                    service,
                    "{} exited before its launch settled",
                    pending.desktop_file_id
                );
            } else {
                observability_client::warn!(
                    "sessiond",
                    service,
                    "launch timed out waiting for {}",
                    pending.desktop_file_id
                );
            }
            if !exited_early {
                // A committed launch absent from a bounded snapshot is not
                // proof that no child exists. Never auto-create another one.
                abandoned_packages.insert(pending.package_id.clone());
                pending_launch = None;
                continue;
            }
            let retry_delay = if exited_early {
                let exits = early_exits
                    .entry(pending.desktop_file_id.clone())
                    .or_insert(0);
                *exits = exits.saturating_add(1);
                RETRY_BACKOFF * (1_u32 << (*exits - 1).min(6))
            } else {
                RETRY_BACKOFF
            };
            retry_after.insert(
                pending.desktop_file_id.clone(),
                Instant::now() + retry_delay,
            );
            if !pending.restart
                && launch_attempts
                    .get(pending.package_id.as_str())
                    .is_some_and(|attempts| *attempts >= MAX_LAUNCH_ATTEMPTS)
            {
                // Dependents must not treat a program that never ran as
                // launched, so this is not recorded in `launched_once_packages`.
                observability_client::error!(
                    "sessiond",
                    service,
                    "giving up on {} after {} launch attempts",
                    pending.desktop_file_id,
                    MAX_LAUNCH_ATTEMPTS
                );
                abandoned_packages.insert(pending.package_id.clone());
            }
            pending_launch = None;
        }

        let now = Instant::now();
        retry_after.retain(|_, deadline| now < *deadline);
        for entry in &launch_entries {
            if !may_auto_launch(entry, &abandoned_packages) {
                continue;
            }
            if !runtime_deps_satisfied(
                &entry.runtime_deps,
                &running_membership.packages,
                &launched_once_packages,
            ) {
                continue;
            }
            if retry_after.contains_key(entry.desktop_file_id.as_str()) {
                continue;
            }
            if entry.restart {
                if running_membership.packages.contains(entry.package_id.as_str()) {
                    continue;
                }
                observability_client::info!(
                    "sessiond",
                    service,
                    "ensuring desktop service {}",
                    entry.desktop_file_id
                );
            } else if launched_once_packages.contains(entry.package_id.as_str())
                || abandoned_packages.contains(entry.package_id.as_str())
            {
                continue;
            } else {
                observability_client::info!(
                    "sessiond",
                    service,
                    "launching desktop app {}",
                    entry.desktop_file_id
                );
            }

            let transaction = match runtime.launch_transaction(entry.desktop_file_id.as_str()) {
                Ok(transaction) => transaction,
                Err(err) => {
                    observability_client::error!(
                        "sessiond",
                        service,
                        "launch {} could not be prepared: errno={err}",
                        entry.desktop_file_id
                    );
                    let count = rejections.entry(entry.desktop_file_id.clone()).or_insert(0);
                    *count = count.saturating_add(1);
                    retry_after.insert(
                        entry.desktop_file_id.clone(),
                        Instant::now() + rejection_delay(*count),
                    );
                    continue;
                }
            };
            let outcome = runtime.submit_transaction(&transaction);
            match rpc_decision(outcome) {
                RpcDecision::Committed => {
                    if !entry.restart {
                        *launch_attempts.entry(entry.package_id.clone()).or_insert(0) += 1;
                    }
                    retry_after.remove(entry.desktop_file_id.as_str());
                    rejections.remove(entry.desktop_file_id.as_str());
                    observability_client::info!(
                        "sessiond",
                        service,
                        "launch committed for {}",
                        entry.desktop_file_id
                    );
                    pending_launch = Some(PendingLaunch {
                        desktop_file_id: entry.desktop_file_id.clone(),
                        package_id: entry.package_id.clone(),
                        restart: entry.restart,
                        requested_at: Instant::now(),
                        first_seen_running: None,
                    });
                    break;
                }
                RpcDecision::Rejected(err) => {
                    let count = rejections.entry(entry.desktop_file_id.clone()).or_insert(0);
                    *count = count.saturating_add(1);
                    retry_after.insert(
                        entry.desktop_file_id.clone(),
                        Instant::now() + rejection_delay(*count),
                    );
                    observability_client::error!(
                        "sessiond",
                        service,
                        "launch {} rejected: errno={err}",
                        entry.desktop_file_id
                    );
                }
                RpcDecision::Query => {
                    pending_rpc = Some(PendingRpc {
                        entry: entry.clone(),
                        transaction,
                        transport_retry_at: matches!(outcome, MutationOutcome::Transport(_))
                            .then(|| Instant::now() + RETRY_BACKOFF),
                    });
                    break;
                }
                RpcDecision::Unknown(err) => {
                    observability_client::error!(
                        "sessiond",
                        service,
                        "launch {} outcome unknown: errno={err}; automatic launch disabled",
                        entry.desktop_file_id
                    );
                    abandoned_packages.insert(entry.package_id.clone());
                }
            }
        }
        // No sleep: every pass parks inside the runtimed watch at the top, on
        // the program start/exit edge or the nearest launch deadline.
    }
}

/// Observe the running set: park on runtimed's change edge, bounded by the
/// soonest deadline this loop owns (see `watch_wait`).
///
/// A pending launch used to take an immediate snapshot every 8 ms to judge its
/// settle and start-timeout deadlines. The watch carries the same digest across
/// passes and returns at once when the set already differs, so a start or exit
/// edge wakes the loop and the deadlines bound the park; nothing is polled.
fn observe_running_programs(
    runtime: &RuntimeClient,
    pending: Option<&PendingLaunch>,
    observed_digest: &mut u64,
    retry_after: &BTreeMap<String, Instant>,
) -> Result<Vec<runtime_control::RuntimeRunningProgram>, i32> {
    let (running, digest) =
        runtime.watch_running_programs(*observed_digest, watch_wait(pending, retry_after))?;
    *observed_digest = digest;
    Ok(running)
}

/// The longest this pass may park: the soonest of the pending launch's own
/// deadline (settle once first seen running, start timeout before that) and
/// every launch retry, never longer than the idle watch and never zero.
fn watch_wait(pending: Option<&PendingLaunch>, retry_after: &BTreeMap<String, Instant>) -> Duration {
    let now = Instant::now();
    let launch_deadline = pending.map(|pending| match pending.first_seen_running {
        Some(first_seen) => first_seen + LAUNCH_SETTLE_DELAY,
        None => pending.requested_at + LAUNCH_START_TIMEOUT,
    });
    retry_after
        .values()
        .copied()
        // A retry can stay due while a dependency blocks it. An owned launch
        // deadline may instead have expired since the previous observation;
        // give it the shortest bounded watch, not another idle interval.
        .filter(|deadline| *deadline > now)
        .chain(launch_deadline)
        .map(|deadline| deadline.saturating_duration_since(now))
        .min()
        .unwrap_or(IDLE_WATCH_WAIT)
        .clamp(WATCH_WAIT_FLOOR, IDLE_WATCH_WAIT)
}

fn retain_legacy_launch_entries(
    entries: &mut Vec<LaunchEntry>,
    signed: &[DesktopProgramEntry],
) {
    let mut desktop_ids = BTreeSet::new();
    let mut packages = BTreeSet::new();
    for entry in signed.iter().filter(|entry| entry.runtime_owns_automatic_launch()) {
        desktop_ids.insert(entry.desktop_file_id.as_str());
        packages.insert(entry.package_id.as_str());
    }
    entries.retain(|entry| !desktop_ids.contains(entry.desktop_file_id.as_str())
        && !packages.contains(entry.package_id.as_str()));
}

fn load_launch_entries() -> Vec<LaunchEntry> {
    let mut entries = BTreeSet::new();

    for entry in load_startup_registry_desktop_entries() {
        entries.insert(entry);
    }
    for entry in load_autostart_entries() {
        entries.insert(entry);
    }

    let mut launch_entries = entries.into_iter().collect::<Vec<_>>();
    launch_entries.sort_by(|lhs, rhs| {
        rhs.restart
            .cmp(&lhs.restart)
            .then_with(|| lhs.desktop_file_id.cmp(&rhs.desktop_file_id))
    });
    launch_entries
}

fn load_startup_registry_desktop_entries() -> Vec<LaunchEntry> {
    let Ok(entries) = load_startup_entries(DEFAULT_APPLICATIONS_DIR) else {
        observability_client::warn!(
            "sessiond",
            service,
            "application desktop dir unavailable: {DEFAULT_APPLICATIONS_DIR}"
        );
        return Vec::new();
    };

    entries
        .into_iter()
        .filter(|entry| entry.mode == StartupMode::Desktop)
        .map(|entry| LaunchEntry {
            restart: entry.exec.starts_with("services/"),
            package_id: entry.package_id,
            desktop_file_id: entry.desktop_file_id,
            runtime_deps: entry.runtime_deps,
        })
        .collect()
}

fn load_autostart_entries() -> Vec<LaunchEntry> {
    let Ok(entries) = load_autostart_program_entries(DEFAULT_AUTOSTART_DIR) else {
        observability_client::warn!(
            "sessiond",
            service,
            "autostart directory unavailable: {DEFAULT_AUTOSTART_DIR}"
        );
        return Vec::new();
    };
    entries.into_iter().map(desktop_launch_entry).collect()
}

fn desktop_launch_entry(entry: DesktopProgramEntry) -> LaunchEntry {
    LaunchEntry {
        restart: entry.exec.starts_with("services/"),
        package_id: entry.package_id,
        desktop_file_id: entry.desktop_file_id,
        runtime_deps: entry.runtime_deps,
    }
}

fn runtime_deps_satisfied(
    deps: &[String],
    running_packages: &BTreeSet<String>,
    launched_once_packages: &BTreeSet<String>,
) -> bool {
    deps.iter()
        .all(|dep| running_packages.contains(dep) || launched_once_packages.contains(dep))
}

fn package_id_from_desktop_id(desktop_id: &str) -> String {
    desktop_id
        .strip_suffix(".desktop")
        .unwrap_or(desktop_id)
        .to_string()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};

    #[test]
    fn only_legacy_automatic_ids_and_packages_not_owned_by_runtime_are_left() {
        use super::{retain_legacy_launch_entries, LaunchEntry, StartupMode};
        let signed = |desktop_id: &str, package: &str, startup, autostart_enabled, hidden| {
            runtime_control::DesktopProgramEntry {
                desktop_file_id: desktop_id.into(), package_id: package.into(),
                display_name: desktop_id.into(), exec: "apps/test/test.elf".into(),
                startup, autostart_enabled, hidden, terminal: false, weight_micros: 100,
                logical_admin: false, console_hosted: false, args: Vec::new(), env: Vec::new(),
                runtime_deps: Vec::new(), no_display: false, application_request: Default::default(),
            }
        };
        let legacy = |desktop_id: &str, package: &str| LaunchEntry {
            desktop_file_id: desktop_id.into(), package_id: package.into(),
            runtime_deps: Vec::new(), restart: false,
        };
        let mut entries = vec![
            legacy("shared.desktop", "other"),
            legacy("alias.desktop", "shared"),
            legacy("only-legacy.desktop", "legacy"),
            legacy("hidden.desktop", "hidden"),
        ];
        retain_legacy_launch_entries(&mut entries, &[
            signed("shared.desktop", "shared", StartupMode::Desktop, false, false),
            signed("hidden.desktop", "hidden", StartupMode::None, true, true),
        ]);
        assert_eq!(entries.iter().map(|e| e.desktop_file_id.as_str()).collect::<Vec<_>>(),
                   vec!["only-legacy.desktop", "hidden.desktop"]);
    }

    #[test]
    fn running_membership_reuses_unchanged_ids_and_refreshes_real_membership() {
        use super::{RunningMembership, RuntimeRunningProgram};
        let mut app = RuntimeRunningProgram::default();
        app.desktop_file_id[..11].copy_from_slice(b"app.desktop");
        let mut helper = RuntimeRunningProgram::default();
        helper.desktop_file_id[..14].copy_from_slice(b"helper.desktop");
        let packages = BTreeMap::from([("app.desktop".to_string(), "package.app".to_string())]);
        let mut membership = RunningMembership::default();
        membership.refresh(&[app, helper], &packages);
        assert!(membership.packages.contains("package.app"));
        assert!(membership.packages.contains("helper"));
        let id_ptr = membership.desktop_ids.get("app.desktop").unwrap().as_ptr();
        app.pid = 999;
        app.display_name[0] = b'A';
        membership.refresh(&[app, helper], &packages);
        assert_eq!(membership.desktop_ids.get("app.desktop").unwrap().as_ptr(), id_ptr);
        membership.refresh(&[helper, helper], &packages);
        assert_eq!(membership.desktop_ids.len(), 1);
        assert_eq!(membership.packages.len(), 1);
        assert!(!membership.packages.contains("package.app"));
        membership.refresh(&[], &packages);
        assert!(membership.desktop_ids.is_empty());
        assert!(membership.packages.is_empty());
    }

    use super::{
        may_auto_launch, rpc_decision, watch_wait, LaunchEntry, PendingLaunch, PendingRpc,
        RpcDecision, IDLE_WATCH_WAIT, LAUNCH_SETTLE_DELAY, LAUNCH_START_TIMEOUT, WATCH_WAIT_FLOOR,
    };
    use runtime_control::MutationOutcome;

    #[test]
    fn uncertain_startup_launch_is_held_and_never_automatically_recreated() {
        let entry = LaunchEntry {
            package_id: "app".into(),
            desktop_file_id: "app.desktop".into(),
            runtime_deps: Vec::new(),
            restart: true,
        };
        let mut abandoned = std::collections::BTreeSet::new();
        assert_eq!(
            rpc_decision(MutationOutcome::Transport(5)),
            RpcDecision::Query
        );
        assert_eq!(rpc_decision(MutationOutcome::Pending), RpcDecision::Query);
        if let RpcDecision::Unknown(_) = rpc_decision(MutationOutcome::Unknown(116)) {
            abandoned.insert(entry.package_id.clone());
        }
        for _ in 0..5 {
            assert!(!may_auto_launch(&entry, &abandoned));
        }
        assert_eq!(
            rpc_decision(MutationOutcome::Committed),
            RpcDecision::Committed
        );
        assert_eq!(
            rpc_decision(MutationOutcome::Rejected(22)),
            RpcDecision::Rejected(22)
        );
    }

    #[test]
    fn pending_rpc_queries_the_same_identity_until_restart_is_unknown() {
        use runtime_control::protocol::{
            RuntimeRequest, RuntimeResponse, PROTOCOL_VERSION, REQUEST_FLAG_QUERY,
        };
        use runtime_control::RuntimeClient;
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;

        let path = std::env::temp_dir().join(format!("sessiond-rpc-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let client = RuntimeClient::open(path.to_str().unwrap()).unwrap();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for status in [-115, -114, -116] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = RuntimeRequest::default();
                let bytes = unsafe {
                    std::slice::from_raw_parts_mut(
                        (&mut request as *mut RuntimeRequest).cast::<u8>(),
                        std::mem::size_of::<RuntimeRequest>(),
                    )
                };
                stream.read_exact(bytes).unwrap();
                requests.push(request);
                let response = RuntimeResponse {
                    version: PROTOCOL_VERSION,
                    op: if status == -116 { 0 } else { request.op },
                    status,
                    count: 0,
                };
                let bytes = unsafe {
                    std::slice::from_raw_parts(
                        (&response as *const RuntimeResponse).cast::<u8>(),
                        std::mem::size_of::<RuntimeResponse>(),
                    )
                };
                stream.write_all(bytes).unwrap();
            }
            std::fs::remove_file(path).unwrap();
            requests
        });
        let entry = LaunchEntry {
            package_id: "app".into(),
            desktop_file_id: "app.desktop".into(),
            runtime_deps: Vec::new(),
            restart: true,
        };
        let pending = PendingRpc {
            transaction: client.launch_transaction(&entry.desktop_file_id).unwrap(),
            entry: entry.clone(),
            transport_retry_at: None,
        };
        assert_eq!(rpc_decision(pending.watch(&client)), RpcDecision::Query);
        assert_eq!(rpc_decision(pending.watch(&client)), RpcDecision::Query);
        assert_eq!(rpc_decision(pending.watch(&client)), RpcDecision::Unknown(116));
        let mut abandoned = std::collections::BTreeSet::new();
        abandoned.insert(pending.entry.package_id);
        assert!(!may_auto_launch(&entry, &abandoned));
        let requests = server.join().unwrap();
        for request in &requests {
            assert_eq!(request.flags, REQUEST_FLAG_QUERY);
            assert_eq!(request.transaction_id_hi, requests[0].transaction_id_hi);
            assert_eq!(request.transaction_id_lo, requests[0].transaction_id_lo);
            assert_eq!(
                request.transaction_deadline_ns,
                requests[0].transaction_deadline_ns
            );
        }
    }

    #[test]
    fn rejection_backoff_doubles_and_saturates() {
        use super::{rejection_delay, RETRY_BACKOFF};
        assert_eq!(rejection_delay(0), RETRY_BACKOFF);
        assert_eq!(rejection_delay(1), RETRY_BACKOFF);
        assert_eq!(rejection_delay(2), RETRY_BACKOFF * 2);
        assert_eq!(rejection_delay(7), RETRY_BACKOFF * 64);
        assert_eq!(rejection_delay(u32::MAX), RETRY_BACKOFF * 64);
    }

    #[test]
    fn delayed_first_observation_does_not_settle_a_new_process() {
        let requested_at = Instant::now();
        let mut pending = PendingLaunch {
            desktop_file_id: String::from("app.desktop"),
            package_id: String::from("app"),
            restart: false,
            requested_at,
            first_seen_running: None,
        };
        let first_seen = requested_at + Duration::from_secs(1);
        assert!(!pending.observe_running(first_seen));
        assert!(
            !pending.observe_running(first_seen + LAUNCH_SETTLE_DELAY - Duration::from_millis(1))
        );
        assert!(pending.observe_running(first_seen + LAUNCH_SETTLE_DELAY));
    }

    #[test]
    fn an_idle_session_parks_without_slowing_launch_settling() {
        // The idle wait has to be a real park, or the round trip it was
        // meant to remove is still being paid on a timer.
        assert!(IDLE_WATCH_WAIT >= WATCH_WAIT_FLOOR * 8);
        assert_eq!(watch_wait(None, &BTreeMap::new()), IDLE_WATCH_WAIT);
    }

    #[test]
    fn a_pending_retry_shortens_the_park_without_ever_reaching_zero() {
        let now = Instant::now();
        let mut retry_after = BTreeMap::new();
        retry_after.insert(
            String::from("late.desktop"),
            now + Duration::from_millis(120),
        );
        let wait = watch_wait(None, &retry_after);
        assert!(wait <= Duration::from_millis(120));
        assert!(wait >= WATCH_WAIT_FLOOR);

        // An entry whose deadline has already passed had its attempt in the
        // pass that just ran. It must not collapse the next park to nothing.
        let mut stale = BTreeMap::new();
        stale.insert(String::from("stuck.desktop"), now - Duration::from_secs(1));
        assert_eq!(watch_wait(None, &stale), IDLE_WATCH_WAIT);
    }

    #[test]
    fn a_pending_launch_parks_until_its_own_deadline_not_on_a_timer() {
        let mut pending = PendingLaunch {
            desktop_file_id: "app.desktop".into(),
            package_id: "app".into(),
            restart: false,
            requested_at: Instant::now(),
            first_seen_running: None,
        };
        // Before the program runs: the start timeout bounds the park, and the
        // runtimed edge (not this wait) is what ends it early.
        assert_eq!(watch_wait(Some(&pending), &BTreeMap::new()), IDLE_WATCH_WAIT.min(LAUNCH_START_TIMEOUT));
        // Once seen running: the settle deadline bounds it.
        pending.first_seen_running = Some(Instant::now());
        let wait = watch_wait(Some(&pending), &BTreeMap::new());
        assert!(wait <= LAUNCH_SETTLE_DELAY && wait >= WATCH_WAIT_FLOOR);
        // Landing just after expiry must not add an entire idle watch.
        pending.first_seen_running = Some(Instant::now() - Duration::from_secs(1));
        assert_eq!(watch_wait(Some(&pending), &BTreeMap::new()), WATCH_WAIT_FLOOR);
    }
}
