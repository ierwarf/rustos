//! Artifact lifetimes: what may be deleted without anyone asking, and when.
//!
//! `clean --stale` only helps if somebody remembers to run it, and the trees it
//! cleans were the ones nobody remembered to clean: parallel lanes each own a
//! `target/<lane>`, ad-hoc runs leave `build/<name>.XXXXXX` behind, and every
//! KVM or bench run copies a 1.4G disk image. So every artifact under
//! `build/` and `target/` has a class, and a pass at the end of each
//! artifact-producing xtask command enforces the class instead of leaving it to
//! memory.
//!
//! Classes
//! - Evidence and Product entries are never touched here. Evidence (formal
//!   logs, seals, `verify` records) is the only record of a run and is small;
//!   Products (`image/`, `artifacts/`, `runtime-libs/`, ...) are what later
//!   commands consume, and the sealing code names them by path.
//! - Everything else is reclaimable: lane targets (`target/<lane>`), cargo
//!   incremental sessions, containers of independent runs (`build/kvm`,
//!   `build/bench-core`, `build/net-speed-bench`), formal tool scratch, and any
//!   top-level name this table does not know. Unknown names are reclaimable on
//!   purpose: the leaks were exactly the names nobody had registered.
//!
//! Safety, in the order it is checked for each entry
//! - Entries under `MIN_ENTRY_BYTES` are never reclaimed. Evidence is tiny by
//!   construction, so the floor also guards a mis-classified record.
//! - An entry is "last used" at the newest mtime anywhere under it, not at its
//!   own directory mtime, which only moves when a direct child is added.
//! - Any process with a cwd, executable, or open file under the entry (cargo
//!   holds `.cargo-lock` for a whole build, QEMU holds its disk image) keeps it.
//! - The pressure pass spares recent work: a day for the budget pass, half an
//!   hour when free space is short, so a lane a sibling session started a
//!   minute ago is not mistaken for residue.
//!
//! Two passes: age (`ttl`), then pressure (reclaimable total above the budget,
//! or free space under the floor) evicting oldest first.

use fs_err as fs;
use std::collections::{BTreeMap, HashSet};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use walkdir::WalkDir;

use super::clean::{FORMAL_MUTATION_SHARD_DIR, FORMAL_SCRATCH, artifact_dirs, human_bytes};
use crate::Result;
use crate::config::Config;
use crate::util::{remove_dir_if_exists, remove_file_if_exists};

const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const GIB: u64 = 1 << 30;

/// Smaller entries are never reclaimed; see the module comment.
const MIN_ENTRY_BYTES: u64 = 64 << 20;

/// Top-level `build/` records that are never removed automatically.
const BUILD_EVIDENCE: &[&str] = &["formal", "ring3-evidence", "verify"];

/// Top-level `build/` outputs later commands consume. Deleting one costs a
/// rebuild and may break a sealed path, so they stay until `clean` is asked.
const BUILD_PRODUCT: &[&str] = &[
    "artifacts",
    "image",
    "profiles",
    "rustos-system.img",
    "rustos-esp.img",
    "runtime-libs",
    "external-apps",
    "wine",
    "early-system",
    "dev-grub-gpg",
    "dev-grub.pub",
    "dev-storage-epoch-ed25519.key",
    "bench-linux",
];

/// `build/` directories that hold independent runs, so each child ages alone.
const BUILD_CONTAINERS: &[(&str, ChildRule)] = &[
    ("kvm", ChildRule::KvmRunFiles),
    ("bench-core", ChildRule::All),
    ("net-speed-bench", ChildRule::All),
];

/// Triple directories and profiles under `target/` that are the shared build
/// cache. Any other directory there is a lane's private tree.
const TARGET_PRIMARY: &[&str] = &[
    "debug",
    "profiles",
    "release",
    "x86_64-unknown-none",
    "x86_64-unknown-linux-gnu",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChildRule {
    All,
    /// `build/kvm` also holds `smp-evidence`, `runtime-traces` and the
    /// debugcon history that seals read; only disk images and run scratch are
    /// reclaimable there.
    KvmRunFiles,
}

impl ChildRule {
    fn admits(self, name: &str) -> bool {
        match self {
            Self::All => true,
            Self::KvmRunFiles => {
                [".img", ".pmem", ".ivshmem", ".raw", ".qcow2"]
                    .iter()
                    .any(|suffix| name.ends_with(suffix))
                    || ["vfs-persist.", "perf-", "failure-snapshot-"]
                        .iter()
                        .any(|prefix| name.starts_with(prefix))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Scratch,
    Lane,
    Incremental,
}

#[derive(Clone, Debug)]
struct Candidate {
    path: PathBuf,
    kind: Kind,
    bytes: u64,
    newest: SystemTime,
    /// Incremental sessions of one crate share a group; the newest few survive
    /// the age pass because they are the warm ones.
    group: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reason {
    Ttl,
    Budget,
    Free,
}

impl Reason {
    fn label(self) -> &'static str {
        match self {
            Self::Ttl => "ttl",
            Self::Budget => "budget",
            Self::Free => "free-space",
        }
    }
}

#[derive(Clone, Debug)]
struct Policy {
    scratch_ttl: Duration,
    lane_ttl: Duration,
    incremental_ttl: Duration,
    incremental_keep: usize,
    min_entry_bytes: u64,
    /// Shortest idle time the budget pass may evict. Mere over-budget is not an
    /// emergency, so work touched today is left alone.
    budget_grace: Duration,
    /// Same for the free-space pass, which is an emergency: only a lane that a
    /// sibling session started in the last minutes is spared.
    free_grace: Duration,
    /// Ceiling for all reclaimable bytes left after the age pass.
    budget_bytes: u64,
    /// Free space the filesystem should keep.
    free_floor_bytes: u64,
    /// The end-of-command pass runs at most this often while space is fine.
    throttle: Duration,
}

impl Policy {
    /// Defaults, adjustable for one invocation with
    /// `RUSTOS_RECLAIM_TTL_DAYS`, `RUSTOS_RECLAIM_BUDGET_GB` and
    /// `RUSTOS_RECLAIM_FREE_FLOOR_GB`.
    fn from_env() -> Self {
        let number = |name: &str| {
            std::env::var(name)
                .ok()
                .and_then(|value| value.trim().parse::<u64>().ok())
        };
        let ttl_days = number("RUSTOS_RECLAIM_TTL_DAYS");
        let days = |default: u64| DAY * u32::try_from(ttl_days.unwrap_or(default)).unwrap_or(2);
        Self {
            scratch_ttl: days(2),
            lane_ttl: days(3),
            incremental_ttl: days(2),
            incremental_keep: 3,
            min_entry_bytes: MIN_ENTRY_BYTES,
            budget_grace: DAY,
            free_grace: Duration::from_secs(30 * 60),
            budget_bytes: number("RUSTOS_RECLAIM_BUDGET_GB").unwrap_or(40) * GIB,
            free_floor_bytes: number("RUSTOS_RECLAIM_FREE_FLOOR_GB").unwrap_or(30) * GIB,
            throttle: Duration::from_secs(15 * 60),
        }
    }

    fn ttl(&self, kind: Kind) -> Duration {
        match kind {
            Kind::Scratch => self.scratch_ttl,
            Kind::Lane => self.lane_ttl,
            Kind::Incremental => self.incremental_ttl,
        }
    }
}

/// Bytes allocated and the newest mtime under `path`. Allocated blocks, not
/// apparent length: the disk images are sparse.
fn measure(path: &Path) -> Result<(u64, SystemTime)> {
    let mut bytes = 0_u64;
    let mut newest = UNIX_EPOCH;
    for entry in WalkDir::new(path).follow_links(false) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error)
                if error
                    .io_error()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound) =>
            {
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error)
                if error
                    .io_error()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound) =>
            {
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        bytes += metadata.blocks() * 512;
        newest = newest.max(metadata.modified()?);
    }
    Ok((bytes, newest))
}

fn candidate(path: PathBuf, kind: Kind, group: Option<String>) -> Result<Candidate> {
    let (bytes, newest) = measure(&path)?;
    Ok(Candidate {
        path,
        kind,
        bytes,
        newest,
        group,
    })
}

fn file_name(path: &Path) -> Option<&str> {
    path.file_name().and_then(|name| name.to_str())
}

/// Every reclaimable entry the tree currently holds.
fn scan(config: &Config) -> Result<Vec<Candidate>> {
    let mut found = Vec::new();

    if config.build_dir.is_dir() {
        for entry in fs::read_dir(&config.build_dir)? {
            let path = entry?.path();
            let Some(name) = file_name(&path) else {
                continue;
            };
            if name.starts_with('.')
                || BUILD_EVIDENCE.contains(&name)
                || BUILD_PRODUCT.contains(&name)
            {
                continue;
            }
            if let Some((_, rule)) = BUILD_CONTAINERS.iter().find(|(known, _)| *known == name) {
                if !path.is_dir() {
                    continue;
                }
                for child in fs::read_dir(&path)? {
                    let child = child?.path();
                    if file_name(&child).is_some_and(|child_name| rule.admits(child_name)) {
                        found.push(candidate(child, Kind::Scratch, None)?);
                    }
                }
                continue;
            }
            found.push(candidate(path, Kind::Scratch, None)?);
        }
    }

    if config.cargo_target_dir.is_dir() {
        let mut primary: Vec<&str> = TARGET_PRIMARY.to_vec();
        primary.push(config.kernel_target.as_str());
        for entry in fs::read_dir(&config.cargo_target_dir)? {
            let path = entry?.path();
            let Some(name) = file_name(&path) else {
                continue;
            };
            if !path.is_dir() {
                continue;
            }
            if primary.contains(&name) {
                let mut dirs = Vec::new();
                artifact_dirs(&path, &mut dirs)?;
                for dir in dirs
                    .into_iter()
                    .filter(|dir| file_name(dir) == Some("incremental"))
                {
                    for session in fs::read_dir(&dir)? {
                        let session = session?.path();
                        // `<crate>-<fingerprint hash>`: sessions of one crate
                        // are the alternatives for that crate's builds.
                        let group = file_name(&session)
                            .and_then(|session| session.rsplit_once('-'))
                            .map(|(krate, _)| format!("{}:{krate}", dir.display()));
                        found.push(candidate(session, Kind::Incremental, group)?);
                    }
                }
            } else {
                found.push(candidate(path, Kind::Lane, None)?);
            }
        }
    }

    // Formal tool scratch lives in the source tree; `clean --scratch` already
    // names it. Its evidence stays under `build/formal`.
    for relative in FORMAL_SCRATCH {
        let path = config.root_dir.join(relative);
        if path.is_dir() {
            found.push(candidate(path, Kind::Scratch, None)?);
        }
    }
    let shards = config.root_dir.join(FORMAL_MUTATION_SHARD_DIR);
    if shards.is_dir() {
        for entry in fs::read_dir(&shards)? {
            let path = entry?.path();
            let is_shard_target = path.is_dir()
                && file_name(&path)
                    .is_some_and(|name| name == "target" || name.starts_with("target-"));
            if is_shard_target {
                found.push(candidate(path, Kind::Scratch, None)?);
            }
        }
    }

    Ok(found)
}

/// Paths some process is using right now: working directory, executable and
/// every open file descriptor. Resolved by the kernel, so symlinked build
/// directories compare correctly against canonical candidates.
fn open_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return paths;
    };
    for process in processes.flatten() {
        let is_pid = process
            .file_name()
            .to_str()
            .is_some_and(|name| name.bytes().all(|byte| byte.is_ascii_digit()));
        if !is_pid {
            continue;
        }
        let base = process.path();
        for link in ["cwd", "exe"] {
            if let Ok(target) = std::fs::read_link(base.join(link)) {
                paths.push(target);
            }
        }
        if let Ok(descriptors) = std::fs::read_dir(base.join("fd")) {
            for descriptor in descriptors.flatten() {
                if let Ok(target) = std::fs::read_link(descriptor.path())
                    && target.is_absolute()
                {
                    paths.push(target);
                }
            }
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

fn is_in_use(open: &[PathBuf], path: &Path) -> bool {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    open.iter().any(|open| open.starts_with(&resolved))
}

/// Choose what to remove: `(index into candidates, reason)`.
///
/// `free_bytes` is the free space before anything is removed; `in_use` is asked
/// only about entries that would otherwise be removed.
fn select(
    candidates: &[Candidate],
    policy: &Policy,
    now: SystemTime,
    free_bytes: u64,
    in_use: &dyn Fn(&Path) -> bool,
) -> Vec<(usize, Reason)> {
    let age = |candidate: &Candidate| {
        now.duration_since(candidate.newest)
            .unwrap_or(Duration::ZERO)
    };

    // The newest few incremental sessions of each crate are the warm ones.
    let mut by_group: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (index, candidate) in candidates.iter().enumerate() {
        if let Some(group) = candidate.group.as_deref() {
            by_group.entry(group).or_default().push(index);
        }
    }
    let mut warm: HashSet<usize> = HashSet::new();
    for indices in by_group.values_mut() {
        indices.sort_by_key(|&index| std::cmp::Reverse(candidates[index].newest));
        warm.extend(indices.iter().take(policy.incremental_keep));
    }

    let mut selected: Vec<(usize, Reason)> = Vec::new();
    let mut taken: HashSet<usize> = HashSet::new();
    let mut freed = 0_u64;

    for (index, candidate) in candidates.iter().enumerate() {
        if candidate.bytes < policy.min_entry_bytes
            || warm.contains(&index)
            || age(candidate) < policy.ttl(candidate.kind)
            || in_use(&candidate.path)
        {
            continue;
        }
        selected.push((index, Reason::Ttl));
        taken.insert(index);
        freed += candidate.bytes;
    }

    let remaining: u64 = candidates
        .iter()
        .enumerate()
        .filter(|(index, _)| !taken.contains(index))
        .map(|(_, candidate)| candidate.bytes)
        .sum();
    let over_budget = remaining.saturating_sub(policy.budget_bytes);
    let under_floor = policy
        .free_floor_bytes
        .saturating_sub(free_bytes.saturating_add(freed));
    let need = over_budget.max(under_floor);
    if need == 0 {
        return selected;
    }
    let reason = if under_floor >= over_budget {
        Reason::Free
    } else {
        Reason::Budget
    };
    let grace = match reason {
        Reason::Free => policy.free_grace,
        _ => policy.budget_grace,
    };

    let mut oldest_first: Vec<usize> = (0..candidates.len())
        .filter(|index| !taken.contains(index) && !warm.contains(index))
        .collect();
    oldest_first.sort_by_key(|&index| candidates[index].newest);
    let mut relieved = 0_u64;
    for index in oldest_first {
        if relieved >= need {
            break;
        }
        let candidate = &candidates[index];
        if candidate.bytes < policy.min_entry_bytes
            || age(candidate) < grace
            || in_use(&candidate.path)
        {
            continue;
        }
        selected.push((index, reason));
        relieved += candidate.bytes;
    }
    selected
}

fn free_bytes(path: &Path) -> Result<u64> {
    let probe = if path.exists() {
        path.to_path_buf()
    } else {
        PathBuf::from("/")
    };
    let c_path = CString::new(probe.as_os_str().as_bytes())?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `c_path` is NUL-terminated and `stat` is a valid out-pointer.
    if unsafe { libc::statvfs(c_path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: statvfs succeeded and initialized the struct.
    let stat = unsafe { stat.assume_init() };
    Ok(stat.f_bavail * stat.f_frsize)
}

struct Outcome {
    removed: usize,
    reclaimed: u64,
    failures: usize,
}

fn apply(
    config: &Config,
    candidates: &[Candidate],
    selected: &[(usize, Reason)],
    now: SystemTime,
    dry_run: bool,
) -> Outcome {
    let mut outcome = Outcome {
        removed: 0,
        reclaimed: 0,
        failures: 0,
    };
    for &(index, reason) in selected {
        let candidate = &candidates[index];
        let shown = candidate
            .path
            .strip_prefix(&config.root_dir)
            .unwrap_or(&candidate.path);
        let idle_days = now
            .duration_since(candidate.newest)
            .unwrap_or(Duration::ZERO)
            .as_secs()
            / DAY.as_secs();
        let removal = if dry_run {
            Ok(())
        } else if candidate.path.is_dir() {
            remove_dir_if_exists(&candidate.path)
        } else {
            remove_file_if_exists(&candidate.path)
        };
        match removal {
            Ok(()) => {
                outcome.removed += 1;
                outcome.reclaimed += candidate.bytes;
                println!(
                    "reclaim: {} {} {} idle={idle_days}d reason={}",
                    if dry_run { "would-remove" } else { "removed" },
                    shown.display(),
                    human_bytes(candidate.bytes),
                    reason.label(),
                );
            }
            Err(error) => {
                outcome.failures += 1;
                eprintln!(
                    "xtask: reclaim: could not remove {}: {error:#}",
                    shown.display()
                );
            }
        }
    }
    outcome
}

/// One reclaim pass. Returns the bytes removed (or that would be).
fn pass(config: &Config, policy: &Policy, label: &str, dry_run: bool) -> Result<u64> {
    let free_before = free_bytes(&config.build_dir)?;
    let candidates = scan(config)?;
    let open = open_paths();
    let now = SystemTime::now();
    let selected = select(&candidates, policy, now, free_before, &|path| {
        is_in_use(&open, path)
    });
    let outcome = apply(config, &candidates, &selected, now, dry_run);

    let reclaimable: u64 = candidates.iter().map(|candidate| candidate.bytes).sum();
    let free_after = if dry_run {
        free_before
    } else {
        free_bytes(&config.build_dir).unwrap_or(free_before)
    };
    println!(
        "reclaim: pass={label} removed={} reclaimed={} reclaimable_before={} free={} \
         budget={} free_floor={} dry_run={dry_run}",
        outcome.removed,
        human_bytes(outcome.reclaimed),
        human_bytes(reclaimable),
        human_bytes(free_after),
        human_bytes(policy.budget_bytes),
        human_bytes(policy.free_floor_bytes),
    );
    if !dry_run && free_after < policy.free_floor_bytes {
        // Everything left is evidence, a product, in use, or too new. The
        // caller has to free space; do not pretend the pass fixed it.
        eprintln!(
            "xtask: reclaim: only {} free, below the {} floor, and nothing else is \
             reclaimable; run `cargo xtask clean --auto --dry-run` and `cargo xtask clean --stale 1`",
            human_bytes(free_after),
            human_bytes(policy.free_floor_bytes),
        );
    }
    if outcome.failures > 0 {
        eprintln!(
            "xtask: reclaim: {} entries could not be removed",
            outcome.failures
        );
    }
    Ok(outcome.reclaimed)
}

/// Hold the pass lock, or `None` when another xtask is already reclaiming.
fn acquire_lock(config: &Config) -> Result<Option<std::fs::File>> {
    fs::create_dir_all(&config.build_dir)?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(config.build_dir.join(".reclaim.lock"))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => Err(error.into()),
    }
}

fn disabled() -> bool {
    std::env::var("RUSTOS_AUTO_RECLAIM").is_ok_and(|value| value == "0")
}

fn stamp_path(config: &Config) -> PathBuf {
    config.build_dir.join(".reclaim-stamp")
}

fn recently_ran(config: &Config, policy: &Policy) -> bool {
    std::fs::metadata(stamp_path(config))
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
        .is_some_and(|elapsed| elapsed < policy.throttle)
}

/// Never fails the command that triggered it, but never hides a failure
/// either: whatever goes wrong is printed.
fn guarded(config: &Config, label: &str, only_if_low_on_space: bool) {
    if disabled() {
        return;
    }
    let policy = Policy::from_env();
    let run = || -> Result<()> {
        let low_on_space = free_bytes(&config.build_dir)? < policy.free_floor_bytes;
        if !low_on_space && (only_if_low_on_space || recently_ran(config, &policy)) {
            return Ok(());
        }
        let Some(_lock) = acquire_lock(config)? else {
            println!("reclaim: pass={label} skipped, another xtask is reclaiming");
            return Ok(());
        };
        pass(config, &policy, label, false)?;
        fs::write(stamp_path(config), b"")?;
        Ok(())
    };
    if let Err(error) = run() {
        eprintln!("xtask: reclaim pass={label} skipped: {error:#}");
    }
}

/// Before an artifact-producing command: only when the disk is already low,
/// so a KVM run is not started with no room for its image.
pub(crate) fn auto_before(config: &Config) {
    guarded(config, "before", true);
}

/// After an artifact-producing command, at most once per throttle window
/// unless space is low.
pub(crate) fn auto_after(config: &Config) {
    guarded(config, "after", false);
}

/// `clean --auto`: the same pass, run now and without the throttle.
pub(super) fn run_explicit(config: &Config, dry_run: bool) -> Result<u64> {
    let policy = Policy::from_env();
    let _lock = if dry_run {
        None
    } else {
        match acquire_lock(config)? {
            Some(lock) => Some(lock),
            None => anyhow::bail!("another xtask is reclaiming; try again when it finishes"),
        }
    };
    pass(config, &policy, "explicit", dry_run)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn policy() -> Policy {
        Policy {
            scratch_ttl: 2 * DAY,
            lane_ttl: 3 * DAY,
            incremental_ttl: 2 * DAY,
            incremental_keep: 2,
            min_entry_bytes: 1000,
            budget_grace: Duration::from_secs(60),
            free_grace: Duration::from_secs(60),
            budget_bytes: u64::MAX,
            free_floor_bytes: 0,
            throttle: Duration::from_secs(60),
        }
    }

    fn candidate(name: &str, kind: Kind, bytes: u64, idle: Duration, now: SystemTime) -> Candidate {
        Candidate {
            path: PathBuf::from(name),
            kind,
            bytes,
            newest: now - idle,
            group: None,
        }
    }

    fn never(_: &Path) -> bool {
        false
    }

    #[test]
    fn age_pass_removes_only_stale_entries_above_the_size_floor() {
        let now = SystemTime::now();
        let candidates = vec![
            candidate("stale-big", Kind::Scratch, 5000, 3 * DAY, now),
            candidate("fresh-big", Kind::Scratch, 5000, DAY, now),
            candidate("stale-small", Kind::Scratch, 10, 30 * DAY, now),
            candidate("lane-2d", Kind::Lane, 5000, 2 * DAY, now),
            candidate("lane-4d", Kind::Lane, 5000, 4 * DAY, now),
        ];
        let picked = select(&candidates, &policy(), now, u64::MAX, &never);
        let names: Vec<_> = picked
            .iter()
            .map(|(index, reason)| (candidates[*index].path.to_str().unwrap(), *reason))
            .collect();
        assert_eq!(
            names,
            [("stale-big", Reason::Ttl), ("lane-4d", Reason::Ttl)]
        );
    }

    #[test]
    fn in_use_entries_survive_both_passes() {
        let now = SystemTime::now();
        let candidates = vec![
            candidate("busy", Kind::Lane, 5000, 10 * DAY, now),
            candidate("idle", Kind::Lane, 5000, 10 * DAY, now),
        ];
        let mut tight = policy();
        tight.budget_bytes = 0;
        let busy = |path: &Path| path == Path::new("busy");
        let picked = select(&candidates, &tight, now, u64::MAX, &busy);
        assert_eq!(picked.len(), 1);
        assert_eq!(candidates[picked[0].0].path, Path::new("idle"));
    }

    #[test]
    fn newest_incremental_sessions_per_crate_stay_warm() {
        let now = SystemTime::now();
        let mut candidates = Vec::new();
        for (index, days) in [3, 4, 5, 6].into_iter().enumerate() {
            let mut entry = candidate(
                &format!("kernel_ps-{index}"),
                Kind::Incremental,
                5000,
                days * DAY,
                now,
            );
            entry.group = Some("incremental:kernel_ps".into());
            candidates.push(entry);
        }
        let mut other = candidate("lone-0", Kind::Incremental, 5000, 9 * DAY, now);
        other.group = Some("incremental:lone".into());
        candidates.push(other);

        let picked = select(&candidates, &policy(), now, u64::MAX, &never);
        let removed: HashSet<_> = picked
            .iter()
            .map(|(index, _)| candidates[*index].path.to_str().unwrap())
            .collect();
        // keep=2: the two newest kernel_ps sessions stay; the lone crate's only
        // session is its own newest and stays however old it is.
        assert_eq!(removed, HashSet::from(["kernel_ps-2", "kernel_ps-3"]));
    }

    #[test]
    fn budget_pass_evicts_oldest_first_and_respects_grace() {
        let now = SystemTime::now();
        let candidates = vec![
            candidate("newest", Kind::Lane, 4000, Duration::from_secs(3600), now),
            candidate(
                "middle",
                Kind::Lane,
                4000,
                2 * Duration::from_secs(3600),
                now,
            ),
            candidate(
                "oldest",
                Kind::Lane,
                4000,
                3 * Duration::from_secs(3600),
                now,
            ),
            candidate("too-new", Kind::Lane, 4000, Duration::from_secs(5), now),
        ];
        let mut tight = policy();
        tight.budget_bytes = 8000; // 16000 reclaimable: two entries must go.
        let picked = select(&candidates, &tight, now, u64::MAX, &never);
        let names: Vec<_> = picked
            .iter()
            .map(|(index, reason)| (candidates[*index].path.to_str().unwrap(), *reason))
            .collect();
        assert_eq!(
            names,
            [("oldest", Reason::Budget), ("middle", Reason::Budget)]
        );
    }

    #[test]
    fn over_budget_alone_spares_work_touched_within_the_budget_grace() {
        let now = SystemTime::now();
        let candidates = vec![
            candidate("today-a", Kind::Lane, 4000, Duration::from_secs(3600), now),
            candidate("today-b", Kind::Lane, 4000, Duration::from_secs(7200), now),
        ];
        let mut tight = policy();
        tight.budget_bytes = 0;
        tight.budget_grace = DAY;
        assert!(select(&candidates, &tight, now, u64::MAX, &never).is_empty());

        // The same entries go once free space, not the budget, is the problem.
        tight.free_floor_bytes = 10_000;
        assert_eq!(select(&candidates, &tight, now, 0, &never).len(), 2);
    }

    #[test]
    fn free_space_floor_drives_eviction_when_the_budget_is_met() {
        let now = SystemTime::now();
        let candidates = vec![
            candidate("a", Kind::Lane, 4000, 2 * Duration::from_secs(3600), now),
            candidate("b", Kind::Lane, 4000, 3 * Duration::from_secs(3600), now),
        ];
        let mut low = policy();
        low.free_floor_bytes = 10_000;
        let picked = select(&candidates, &low, now, 6_000, &never);
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].1, Reason::Free);
        assert_eq!(candidates[picked[0].0].path, Path::new("b"));
    }

    #[test]
    fn kvm_children_rule_keeps_seal_evidence() {
        let rule = ChildRule::KvmRunFiles;
        assert!(rule.admits("chrome-runtime-1.img"));
        assert!(rule.admits("vfs-persist.EDkefm"));
        assert!(rule.admits("failure-snapshot-3.log"));
        assert!(!rule.admits("smp-evidence"));
        assert!(!rule.admits("runtime-traces"));
        assert!(!rule.admits("debugcon-history"));
        assert!(!rule.admits("rustos-debugcon.log"));
    }

    fn write_sized(path: &Path, bytes: usize, age: Duration) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, vec![7_u8; bytes]).unwrap();
        let when = SystemTime::now() - age;
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(when)
            .unwrap();
        // Creating the file just touched every directory above it; an entry's
        // last use is the newest mtime anywhere under it, so age them too.
        for ancestor in path.ancestors().skip(1) {
            if matches!(file_name(ancestor), Some("build" | "target")) {
                break;
            }
            std::fs::File::open(ancestor)
                .unwrap()
                .set_modified(when)
                .unwrap();
        }
    }

    fn tree_config(root: &Path) -> Config {
        let mut config = Config::from_env().unwrap();
        config.root_dir = root.to_path_buf();
        config.build_dir = root.join("build");
        config.cargo_target_dir = root.join("target");
        std::fs::create_dir_all(&config.build_dir).unwrap();
        std::fs::create_dir_all(&config.cargo_target_dir).unwrap();
        config
    }

    #[test]
    fn scan_classifies_the_tree_and_never_offers_evidence_or_products() {
        let root = tempfile::tempdir().unwrap();
        let config = tree_config(root.path());
        let old = 10 * DAY;
        write_sized(
            &root.path().join("build/formal/seal/summary.json"),
            8192,
            old,
        );
        write_sized(&root.path().join("build/image/kernel.elf"), 8192, old);
        write_sized(&root.path().join("build/rustos-system.img"), 8192, old);
        write_sized(
            &root.path().join("build/chrome-gp.AbCdEf/stage/a"),
            8192,
            old,
        );
        write_sized(&root.path().join("build/kvm/run-1.img"), 8192, old);
        write_sized(&root.path().join("build/kvm/smp-evidence/seal"), 8192, old);
        write_sized(
            &root.path().join("build/net-speed-bench/sustained/x"),
            8192,
            old,
        );
        write_sized(&root.path().join("target/agent-mm2/debug/a"), 8192, old);
        write_sized(
            &root.path().join("target/debug/incremental/foo-1/s-1/a"),
            8192,
            old,
        );
        write_sized(
            &root.path().join("target/debug/deps/libfoo.rlib"),
            8192,
            old,
        );

        let found = scan(&config).unwrap();
        let mut names: Vec<_> = found
            .iter()
            .map(|candidate| {
                candidate
                    .path
                    .strip_prefix(root.path())
                    .unwrap()
                    .display()
                    .to_string()
            })
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "build/chrome-gp.AbCdEf",
                "build/kvm/run-1.img",
                "build/net-speed-bench/sustained",
                "target/agent-mm2",
                "target/debug/incremental/foo-1",
            ]
        );
    }

    #[test]
    fn explicit_pass_removes_stale_scratch_and_dry_run_removes_nothing() {
        let root = tempfile::tempdir().unwrap();
        let config = tree_config(root.path());
        write_sized(
            &root.path().join("build/chrome-gp.AbCdEf/stage/a"),
            8192,
            10 * DAY,
        );
        write_sized(&root.path().join("build/rustos-system.img"), 8192, 10 * DAY);
        write_sized(
            &root.path().join("target/agent-new/debug/a"),
            8192,
            Duration::ZERO,
        );

        let mut tiny = policy();
        tiny.min_entry_bytes = 1;
        assert!(pass(&config, &tiny, "test", true).unwrap() > 0);
        assert!(root.path().join("build/chrome-gp.AbCdEf").exists());

        assert!(pass(&config, &tiny, "test", false).unwrap() > 0);
        assert!(!root.path().join("build/chrome-gp.AbCdEf").exists());
        assert!(root.path().join("build/rustos-system.img").exists());
        assert!(root.path().join("target/agent-new").exists());
    }

    #[test]
    fn a_process_holding_a_file_open_marks_its_directory_in_use() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("lane");
        std::fs::create_dir_all(&dir).unwrap();
        let held = std::fs::File::create(dir.join("disk.img")).unwrap();
        let open = open_paths();
        assert!(is_in_use(&open, &dir));
        drop(held);
        assert!(!is_in_use(&open_paths(), &dir));
    }
}
