//! Owner: uiserver private acceptance-observability policy.
//! Boundary: exact xtask registry contract to a local atomic profiler flag.
//! Lifecycle: initialize from env; one watcher waits (at most 30 seconds) for
//! vfsd's boot-volume ready snapshot, then reads the prewritten registry files
//! once and stops. The files exist in the private disk before boot, so the only
//! edge is the volume becoming readable; a fresh read follows that edge.
//! Concurrency: one demoted watcher publishes with Release; hot paths use Acquire.
//! Failure: malformed, absent, or unreadable contracts leave profiling disabled.
//! Forbidden: timer polling of the registry, partial token acceptance,
//! duplicate announcements, caching a negative read taken before the volume is
//! ready.
//! Evidence: focused parser test plus the AcceptanceProfilePublication model.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use runtime_control::read_bounded_config_snapshot;

use crate::boot_volume::{self, Attempt, ReadFailure};
use crate::sys::{diag_line, running_on_rustos, spawn_ui_thread, UiThreadRole};

static ENABLED: AtomicBool = AtomicBool::new(false);
static INPUT_COMPLETION: AtomicBool = AtomicBool::new(false);
static ANNOUNCED: AtomicBool = AtomicBool::new(false);
static INITIALIZED: OnceLock<()> = OnceLock::new();

const CONTRACT_PATH: &str = "/system/registry/system/kvm-acceptance-v1.env";
const CONTRACT_MAX_BYTES: usize = 256;
const SELECTOR_PATH: &str = "/system/registry/system/ipcbench-probe-v1.env";
const WATCH_LIMIT: Duration = Duration::from_secs(30);

pub(crate) fn enabled() -> bool {
    INITIALIZED.get_or_init(|| {
        let enabled = match std::env::var("RUSTOS_UI_PROFILE") {
            Ok(value) => matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"),
            Err(_) => false,
        };
        ENABLED.store(enabled, Ordering::Release);
    });
    ENABLED.load(Ordering::Acquire)
}

pub(crate) fn input_completion_enabled() -> bool {
    INPUT_COMPLETION.load(Ordering::Acquire)
}

fn exact_input_completion_contract(contents: &str) -> bool {
    contents == "contract=rustos-ipcbench-probe-v1\nprobe=core_gui\n"
}

fn publish_input_completion_selector() {
    let enabled = read_bounded_config_snapshot(SELECTOR_PATH, CONTRACT_MAX_BYTES)
        .ok()
        .is_some_and(|contents| exact_input_completion_contract(&contents));
    INPUT_COMPLETION.store(enabled, Ordering::Release);
}

pub(crate) fn announce_if_enabled() {
    if enabled()
        && ANNOUNCED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        diag_line("uiserver: acceptance profile enabled");
    }
}

/// What the private acceptance contract asks of uiserver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AcceptanceRequest {
    ui_profile: bool,
    ui_pixel_probe: bool,
}

/// Exact parse of `kvm-acceptance-v1.env`: the same key set `runtimed` accepts
/// (`ui_profile`, `network_exercise`, optional `google_ping` and
/// `ui_pixel_probe`), each at most once, nothing else.
fn parse_contract(contents: &str) -> Option<AcceptanceRequest> {
    let mut contract = false;
    let mut ui_profile = None;
    let mut network_exercise = None;
    let mut google_ping = None;
    let mut ui_pixel_probe = None;
    for line in contents.lines() {
        match line {
            "contract=rustos-kvm-acceptance-v1" if !contract => contract = true,
            "ui_profile=0" if ui_profile.is_none() => ui_profile = Some(false),
            "ui_profile=1" if ui_profile.is_none() => ui_profile = Some(true),
            "network_exercise=0" if network_exercise.is_none() => network_exercise = Some(false),
            "network_exercise=1" if network_exercise.is_none() => network_exercise = Some(true),
            "google_ping=0" | "google_ping=1" if google_ping.is_none() => google_ping = Some(()),
            "ui_pixel_probe=0" if ui_pixel_probe.is_none() => ui_pixel_probe = Some(false),
            "ui_pixel_probe=1" if ui_pixel_probe.is_none() => ui_pixel_probe = Some(true),
            _ => return None,
        }
    }
    if !contract || network_exercise.is_none() {
        return None;
    }
    Some(AcceptanceRequest {
        ui_profile: ui_profile?,
        ui_pixel_probe: ui_pixel_probe.unwrap_or(false),
    })
}

/// Bootstrap starts uiserver before the boot volume is readable. Nothing is
/// read until vfsd reports the volume ready; the read then happens once, fresh,
/// and only a volume replacement under that read earns another. Render/profile
/// hot paths stay a single atomic load and never see an early negative result.
///
/// Must run after uiserver owns its service endpoint: vfsd admits readiness
/// subscribers by service ownership.
pub(crate) fn start_late_watcher() {
    if !running_on_rustos() {
        return;
    }
    let profile_from_env = enabled();
    let spawned = spawn_ui_thread(UiThreadRole::Background, "ui-acceptance-watch", move || {
        let mut watch = match boot_volume::open() {
            Ok(watch) => watch,
            Err(errno) => {
                diag_line(format!("uiserver: acceptance watch unavailable errno={errno}"));
                return;
            }
        };
        match watch_once(&mut watch, profile_from_env) {
            Ok(Some(request)) => apply(request),
            // Read, but the file is absent or says nothing for uiserver.
            Ok(None) => {}
            Err(reason) => {
                diag_line(format!("uiserver: acceptance contract watch ended: {reason}"));
            }
        }
    });
    if spawned.is_err() {
        diag_line("uiserver: acceptance watcher thread failed to start");
    }
}

fn apply(request: AcceptanceRequest) {
    if request.ui_pixel_probe {
        crate::pixel_probe::enable();
    }
    if request.ui_profile {
        publish_input_completion_selector();
        ENABLED.store(true, Ordering::Release);
        announce_if_enabled();
    }
}

/// One read of what the private registry asks for, after the volume is ready.
/// With the profile already on from the environment only the benchmark
/// selector matters, and it is published after the edge instead of before it.
fn watch_once<S: rustos_svc_runtime::mount_ready::Source>(
    watch: &mut rustos_svc_runtime::mount_ready::Watch<S>,
    profile_from_env: bool,
) -> Result<Option<AcceptanceRequest>, String> {
    if profile_from_env {
        boot_volume::read_when_ready(watch, WATCH_LIMIT, || {
            publish_input_completion_selector();
            Attempt::Done(())
        })
        .map_err(|failure| failure.message().to_string())?;
        return Ok(None);
    }
    boot_volume::read_when_ready(watch, WATCH_LIMIT, || {
        match read_bounded_config_snapshot(CONTRACT_PATH, CONTRACT_MAX_BYTES) {
            Ok(contents) => Attempt::Done(
                parse_contract(&contents).filter(|r| r.ui_profile || r.ui_pixel_probe),
            ),
            Err(error) => Attempt::Unreadable(format!("cannot read {CONTRACT_PATH}: {error}")),
        }
    })
    // An absent contract on a ready volume is the ordinary non-acceptance boot.
    .or_else(|failure| match failure {
        ReadFailure::Unreadable(_) => Ok(None),
        other => Err(other),
    })
    .map_err(|failure| failure.message().to_string())
}

#[cfg(test)]
mod tests {
    use super::{exact_input_completion_contract, parse_contract, AcceptanceRequest};

    #[test]
    fn the_acceptance_watch_has_no_timer_and_reads_only_after_the_ready_edge() {
        let source = include_str!("acceptance_profile.rs");
        let production = source.split("#[cfg(test)]").next().unwrap();
        for forbidden in ["thread::sleep", "WATCH_INTERVAL", "sleep_millis"] {
            assert!(!production.contains(forbidden), "{forbidden} reintroduces the registry poll");
        }
        // Both registry reads sit inside a `read_when_ready` attempt, never at
        // watcher start where an early negative would be cached.
        let start = production.split("pub(crate) fn start_late_watcher").nth(1).unwrap();
        assert!(!start.split("fn apply").next().unwrap().contains("publish_input_completion_selector()"));
        assert!(production.matches("read_when_ready").count() >= 2);
    }

    #[test]
    fn input_completion_requires_the_exact_private_benchmark_selector() {
        assert!(exact_input_completion_contract(
            "contract=rustos-ipcbench-probe-v1\nprobe=core_gui\n"
        ));
        assert!(!exact_input_completion_contract(
            "contract=rustos-ipcbench-probe-v1\nprobe=core_gui\nextra=1\n"
        ));
        assert!(!exact_input_completion_contract(
            "contract=rustos-ipcbench-probe-v1\nprobe=core_state\n"
        ));
    }

    #[test]
    fn late_acceptance_contract_requires_the_exact_complete_key_set() {
        let profile = parse_contract(
            "contract=rustos-kvm-acceptance-v1\nui_profile=1\nnetwork_exercise=0\n",
        );
        assert_eq!(profile, Some(AcceptanceRequest { ui_profile: true, ui_pixel_probe: false }));
        // Every key the xtask writer emits, in its order.
        let full = parse_contract(
            "contract=rustos-kvm-acceptance-v1\nui_profile=0\nnetwork_exercise=0\ngoogle_ping=0\nui_pixel_probe=1\n",
        );
        assert_eq!(full, Some(AcceptanceRequest { ui_profile: false, ui_pixel_probe: true }));
        assert!(parse_contract("contract=rustos-kvm-acceptance-v1\nui_profile=1\n").is_none());
        assert!(parse_contract(
            "contract=rustos-kvm-acceptance-v1\nui_profile=1\nnetwork_exercise=0\nui_profile=1\n"
        )
        .is_none());
        assert!(parse_contract(
            "contract=rustos-kvm-acceptance-v1\nui_profile=1\nnetwork_exercise=0\nui_pixel_probe=yes\n"
        )
        .is_none());
        assert!(parse_contract(
            "contract=rustos-kvm-acceptance-v1\nui_profile=1\nnetwork_exercise=0\nextra=1\n"
        )
        .is_none());
    }
}
