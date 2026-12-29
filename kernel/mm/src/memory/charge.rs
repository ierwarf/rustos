//! Hierarchical resident-page charge groups.
//!
//! - **Owner:** `kernel-mm`. The frame-descriptor ledger charges and uncharges
//!   exactly where it changes a bound root's data-leaf count, so a group's usage
//!   is by construction the sum of the counts of the roots bound to it and to its
//!   descendants. `kernel-ps` maps each job to one group and sets limits.
//! - **Boundary:** a group is a small index. A root is bound to at most one group
//!   for its life; binding catches up the pages the root already holds.
//! - **Lifecycle:** groups are created with the job that owns them and stay
//!   valid after it dies until their usage drains to zero, which the job layer
//!   waits for before reusing the slot.
//! - **Concurrency:** lock-free. Claims reserve usage before publication and
//!   cancellation refunds it. The hierarchy is charged speculatively with
//!   rollback on refusal; usage includes in-flight claims.
//! - **Failure:** admission false refuses the allocation like a watermark
//!   denial. Overflow refuses speculative charges.
//! - **Forbidden:** allocating, taking a lock, or sleeping; charging a root that
//!   is not bound; unbinding a root that still owns data leaves.
//! - **Evidence:** `memory-charge-conservation`, ledger unit tests.
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use nucleus_core::util::lockdep::{MAX_TRACKED_CPUS, current_cpu_index};

/// Charge groups. Equal to the job slab size; `kernel-ps` asserts the equality.
pub const CHARGE_GROUPS: usize = 256;
/// No limit on a group.
pub const UNLIMITED: u64 = u64::MAX;
const NO_PARENT: u32 = u32::MAX;
/// Deepest chain a walk follows; bounds every operation even on corruption.
const MAX_DEPTH: usize = 9;
/// Per-CPU pre-charged stock size for an unlimited group chain (2 MiB).
const STOCK_BATCH: u64 = 512;
/// Per-CPU pre-charged stock size for a bounded group chain when far from its
/// finite limit and high watermark (256 KiB, matching `frame_cache` / `memfd`).
const BOUNDED_STOCK_BATCH: u64 = 64;
const STOCK_HIGH: u64 = STOCK_BATCH * 2;
const STOCK_COUNT_BITS: u32 = 20;
const STOCK_COUNT_MASK: u64 = (1_u64 << STOCK_COUNT_BITS) - 1;
const STOCK_GROUP_BITS: u32 = 12;
const STOCK_GROUP_MASK: u64 = (1_u64 << STOCK_GROUP_BITS) - 1;
const STOCK_GROUP_SHIFT: u32 = STOCK_COUNT_BITS;
const STOCK_GEN_SHIFT: u32 = STOCK_COUNT_BITS + STOCK_GROUP_BITS;

const _: () = assert!(CHARGE_GROUPS < (1_usize << STOCK_GROUP_BITS));
const _: () = assert!(STOCK_HIGH <= STOCK_COUNT_MASK);

#[inline]
const fn pack_stock(epoch: u32, group_index: usize, count: u64) -> u64 {
    ((epoch as u64) << STOCK_GEN_SHIFT)
        | (((group_index + 1) as u64) << STOCK_GROUP_SHIFT)
        | count
}

#[inline]
const fn unpack_stock(raw: u64) -> Option<(u32, usize, u64)> {
    if raw == 0 {
        return None;
    }
    let group_plus_one = ((raw >> STOCK_GROUP_SHIFT) & STOCK_GROUP_MASK) as usize;
    if group_plus_one == 0 {
        return None;
    }
    Some((
        (raw >> STOCK_GEN_SHIFT) as u32,
        group_plus_one - 1,
        raw & STOCK_COUNT_MASK,
    ))
}

#[repr(C, align(64))]
struct ConfigGen(AtomicU64);

/// Monotonic generation bumped whenever any group gains a finite limit or high
/// watermark, or is re-initialized (parent change). Kept cache-line isolated so
/// it stays Shared in L1 across all CPUs during steady-state charging.
static STOCK_CONFIG_GEN: ConfigGen = ConfigGen(AtomicU64::new(0));

#[inline]
fn current_stock_gen() -> Option<u32> {
    let epoch = STOCK_CONFIG_GEN.0.load(Ordering::Acquire);
    (epoch <= u32::MAX as u64).then_some(epoch as u32)
}

#[repr(C, align(64))]
struct LeafStock {
    /// Packed `[gen:32 | (group + 1):12 | count:20]`. Pre-charged pages are
    /// already included in `GROUPS[group].usage` and every ancestor up to root.
    packed: AtomicU64,
}

impl LeafStock {
    const fn new() -> Self {
        Self {
            packed: AtomicU64::new(0),
        }
    }
}

static LEAF_STOCK: [LeafStock; MAX_TRACKED_CPUS] =
    [const { LeafStock::new() }; MAX_TRACKED_CPUS];

#[inline]
fn leaf_stock_slot() -> &'static AtomicU64 {
    &LEAF_STOCK[current_cpu_index() % MAX_TRACKED_CPUS].packed
}

fn group_has_ancestor(mut cursor: usize, target: usize) -> bool {
    for _ in 0..MAX_DEPTH {
        if cursor == target {
            return true;
        }
        let Some(current) = group(cursor) else {
            return false;
        };
        let parent = current.config.parent.load(Ordering::Relaxed);
        if parent == NO_PARENT {
            return false;
        }
        cursor = parent as usize;
    }
    false
}

fn leaf_stock_total_for(target: usize) -> u64 {
    LEAF_STOCK
        .iter()
        .filter_map(|slot| unpack_stock(slot.packed.load(Ordering::Acquire)))
        .filter(|&(_, group_index, _)| group_has_ancestor(group_index, target))
        .fold(0_u64, |acc, (_, _, count)| acc.saturating_add(count))
}

fn uncharge_chain_raw(index: usize, pages: u64) {
    let mut cursor = index;
    for _ in 0..MAX_DEPTH {
        let Some(cell) = group(cursor) else {
            return;
        };
        // Checked update: an over-return leaves the counter untouched rather
        // than wrapped, so a caller that survives the panic (host tests, a
        // contained fault) never sees a huge usage that blocks admission.
        let updated = cell
            .usage
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |usage| {
                usage.checked_sub(pages)
            });
        assert!(updated.is_ok(), "charge group usage underflow");
        let parent = cell.config.parent.load(Ordering::Relaxed);
        if parent == NO_PARENT {
            return;
        }
        cursor = parent as usize;
    }
}

#[repr(C, align(64))]
struct DrainState {
    active: AtomicU64,
    seq: AtomicU64,
}

/// Brackets every stock refund/spill/drain so `usage()` never under-reports
/// across a concurrent `stock -> GROUPS[].usage` subtraction (critical for
/// `jobs.rs` slot reuse). Untouched on `LEAF_STOCK` hit paths.
static STOCK_DRAIN: DrainState = DrainState {
    active: AtomicU64::new(0),
    seq: AtomicU64::new(0),
};

struct DrainGuard;

impl DrainGuard {
    #[inline]
    fn enter() -> Self {
        // ORDERING: SeqCst prevents reordering the following `usage` subtraction
        // ahead of the `active` advertisement observed by `usage()`.
        STOCK_DRAIN.active.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for DrainGuard {
    #[inline]
    fn drop(&mut self) {
        // ORDERING: Release publishes completed `usage` refunds before clearing `active`.
        STOCK_DRAIN.seq.fetch_add(1, Ordering::Release);
        STOCK_DRAIN.active.fetch_sub(1, Ordering::Release);
    }
}

fn refund_raw_stock(raw: u64) {
    if let Some((_, group_index, count)) = unpack_stock(raw)
        && count != 0
    {
        let _drain = DrainGuard::enter();
        uncharge_chain_raw(group_index, count);
    }
}

fn refund_chain(chain: &[&'static Group], pages: u64) {
    let _drain = DrainGuard::enter();
    for cell in chain {
        let updated = cell
            .usage
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |usage| {
                usage.checked_sub(pages)
            });
        assert!(updated.is_ok(), "charge stock underflow");
    }
}

fn drain_leaf_stock_for_ancestor(target: usize) -> u64 {
    let _drain = DrainGuard::enter();
    let mut reclaimed = 0_u64;
    for slot in &LEAF_STOCK {
        let cur = slot.packed.load(Ordering::Acquire);
        let Some((_, group_index, count)) = unpack_stock(cur) else {
            continue;
        };
        if !group_has_ancestor(group_index, target) {
            continue;
        }
        if slot
            .packed
            .compare_exchange(cur, 0, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            uncharge_chain_raw(group_index, count);
            reclaimed = reclaimed.saturating_add(count);
        }
    }
    reclaimed
}

fn drain_all_leaf_stock() {
    let _drain = DrainGuard::enter();
    for slot in &LEAF_STOCK {
        // ORDERING: AcqRel extracts unused pre-charged stock before returning it.
        let raw = slot.packed.swap(0, Ordering::AcqRel);
        if raw != 0
            && let Some((_, group_index, count)) = unpack_stock(raw)
            && count != 0
        {
            uncharge_chain_raw(group_index, count);
        }
    }
}

fn bump_config_gen_and_drain() {
    // ORDERING: SeqCst orders the config change and generation bump before any
    // concurrent fast-path `try_charge` post-CAS `SeqCst` recheck.
    STOCK_CONFIG_GEN.0.fetch_add(1, Ordering::SeqCst);
    drain_all_leaf_stock();
}

/// Read-mostly configuration kept on its own cache line so hot `usage`
/// mutations do not bounce `limit`/`high`/`min`/`parent` across CPUs.
#[repr(C, align(64))]
struct GroupConfig {
    limit: AtomicU64,
    high: AtomicU64,
    min: AtomicU64,
    parent: AtomicU32,
}

impl GroupConfig {
    const fn new() -> Self {
        Self {
            limit: AtomicU64::new(UNLIMITED),
            high: AtomicU64::new(UNLIMITED),
            min: AtomicU64::new(0),
            parent: AtomicU32::new(NO_PARENT),
        }
    }
}

#[repr(C, align(64))]
struct Group {
    usage: AtomicU64,
    retainers: AtomicU64,
    high_events: AtomicU64,
    max_events: AtomicU64,
    config: GroupConfig,
}

impl Group {
    const fn new() -> Self {
        Self {
            usage: AtomicU64::new(0),
            retainers: AtomicU64::new(0),
            high_events: AtomicU64::new(0),
            max_events: AtomicU64::new(0),
            config: GroupConfig::new(),
        }
    }
}

/// Pins a charge group slot against reuse while an independent kernel object
/// (such as a `MemfdObject` or `PipeShared`) may later charge or refund it.
pub fn retain(index: usize) {
    if let Some(cell) = group(index) {
        cell.retainers.fetch_add(1, Ordering::Relaxed);
    }
}

/// Releases one object-level retain on a charge group slot. Must be called
/// after all page charges owned by that object have already been uncharged.
pub fn release(index: usize) {
    let Some(cell) = group(index) else { return };
    let previous = cell.retainers.fetch_sub(1, Ordering::AcqRel);
    assert!(previous != 0, "charge group {index} retainer underflow");
}

/// Active object-level retains preventing slot reuse even when `usage == 0`.
pub fn retainers(index: usize) -> u64 {
    group(index).map_or(0, |cell| cell.retainers.load(Ordering::Acquire))
}

static GROUPS: [Group; CHARGE_GROUPS] = [const { Group::new() }; CHARGE_GROUPS];

fn group(index: usize) -> Option<&'static Group> {
    GROUPS.get(index)
}

/// Visits `index` and each ancestor, root last, at most `MAX_DEPTH` groups.
fn walk(index: usize, mut visit: impl FnMut(&'static Group) -> bool) -> bool {
    let mut cursor = index;
    for _ in 0..MAX_DEPTH {
        let Some(current) = group(cursor) else {
            return true;
        };
        if !visit(current) {
            return false;
        }
        let parent = current.config.parent.load(Ordering::Relaxed);
        if parent == NO_PARENT {
            return true;
        }
        cursor = parent as usize;
    }
    true
}

/// Makes `index` a fresh group below `parent` with no limit. Its usage is left
/// alone: pages of a previous tenant may still be draining.
pub fn init_group(index: usize, parent: Option<usize>) {
    let Some(cell) = group(index) else { return };
    // Drain any stock cached under the previous parent before rewriting it,
    // then bump and drain once more so no concurrent refill keeps old state.
    bump_config_gen_and_drain();
    cell.config.limit.store(UNLIMITED, Ordering::SeqCst);
    cell.config.high.store(UNLIMITED, Ordering::SeqCst);
    cell.config.min.store(0, Ordering::Relaxed);
    cell.high_events.store(0, Ordering::Relaxed);
    cell.max_events.store(0, Ordering::Relaxed);
    cell.config.parent
        .store(parent.map_or(NO_PARENT, |p| p as u32), Ordering::Release);
    bump_config_gen_and_drain();
}

/// Sets the group's own limit in pages (`UNLIMITED` for none). Lowering it
/// below usage evicts nothing; it only stops admission.
pub fn set_limit(index: usize, pages: u64) {
    if let Some(cell) = group(index) {
        cell.config.limit.store(pages, Ordering::SeqCst);
        if pages != UNLIMITED {
            bump_config_gen_and_drain();
        }
    }
}

pub fn limit(index: usize) -> u64 {
    group(index).map_or(UNLIMITED, |cell| cell.config.limit.load(Ordering::Relaxed))
}

/// The tightest limit on the chain from `index` to the root.
pub fn effective_limit(index: usize) -> u64 {
    let mut effective = UNLIMITED;
    walk(index, |cell| {
        effective = effective.min(cell.config.limit.load(Ordering::Relaxed));
        true
    });
    effective
}

/// Slow-path job memory QoS policy. A high crossing emits an event without
/// refusing page faults or scheduling a worker in ring0.
pub fn set_qos(index: usize, high: u64, min: u64) {
    if let Some(cell) = group(index) {
        cell.config.high.store(high, Ordering::SeqCst);
        cell.config.min.store(min, Ordering::Relaxed);
        if high != UNLIMITED {
            bump_config_gen_and_drain();
        }
    }
}

pub fn high(index: usize) -> u64 {
    group(index).map_or(UNLIMITED, |cell| cell.config.high.load(Ordering::Relaxed))
}

pub fn minimum(index: usize) -> u64 {
    group(index).map_or(0, |cell| cell.config.min.load(Ordering::Relaxed))
}

pub fn effective_high(index: usize) -> u64 {
    let mut effective = UNLIMITED;
    walk(index, |cell| {
        effective = effective.min(cell.config.high.load(Ordering::Relaxed));
        true
    });
    effective
}

pub fn high_events(index: usize) -> u64 {
    group(index).map_or(0, |cell| cell.high_events.load(Ordering::Relaxed))
}

pub fn max_events(index: usize) -> u64 {
    group(index).map_or(0, |cell| cell.max_events.load(Ordering::Relaxed))
}

/// Pages charged to this group and every descendant.
pub fn usage(index: usize) -> u64 {
    let Some(cell) = group(index) else {
        return 0;
    };
    loop {
        let seq_before = STOCK_DRAIN.seq.load(Ordering::Acquire);
        if STOCK_DRAIN.active.load(Ordering::SeqCst) != 0 {
            core::hint::spin_loop();
            continue;
        }
        // Read per-CPU stock before `usage` so a concurrent refill never dips
        // the observed total; `STOCK_DRAIN` rejects any concurrent spill/drain
        // that could subtract stock from `GROUPS[].usage` between the two loads.
        let stock = leaf_stock_total_for(index);
        let total = cell.usage.load(Ordering::Acquire);
        core::sync::atomic::fence(Ordering::SeqCst);
        if STOCK_DRAIN.active.load(Ordering::Acquire) == 0
            && STOCK_DRAIN.seq.load(Ordering::Acquire) == seq_before
        {
            return total.saturating_sub(stock);
        }
        core::hint::spin_loop();
    }
}

/// Whether `pages` more would fit under every limit on the chain right now.
/// Advisory: concurrent admissions can each pass before any is charged.
pub fn would_admit(index: usize, pages: u64) -> bool {
    // Fast path: pages already covered by this CPU's current-generation leaf
    // stock are already admitted and accounted on `index` and every ancestor.
    if let Some(current_epoch) = current_stock_gen()
        && let Some((epoch, group_index, count)) =
            unpack_stock(leaf_stock_slot().load(Ordering::Acquire))
        && epoch == current_epoch
        && group_index == index
        && count >= pages
    {
        return true;
    }
    let mut cursor = index;
    for _ in 0..MAX_DEPTH {
        let Some(current) = group(cursor) else {
            return true;
        };
        let limit = current.config.limit.load(Ordering::Relaxed);
        // Fast path: `usage` includes unused stock, so when `usage + pages <= limit`
        // we admit without scanning all `MAX_TRACKED_CPUS` stock shards. Only near
        // a finite limit do we subtract cached stock so we never falsely refuse.
        let used = current.usage.load(Ordering::Relaxed);
        let fits = used
            .checked_add(pages)
            .is_some_and(|total| limit == UNLIMITED || total <= limit);
        if !fits {
            let exact = if limit == UNLIMITED { used } else { usage(cursor) };
            if !exact
                .checked_add(pages)
                .is_some_and(|total| limit == UNLIMITED || total <= limit)
            {
                return false;
            }
        }
        let parent = current.config.parent.load(Ordering::Relaxed);
        if parent == NO_PARENT {
            return true;
        }
        cursor = parent as usize;
    }
    true
}

/// Fast path: satisfy `pages` from this CPU's pre-charged stock if it matches
/// `(current_gen, index)` and `STOCK_CONFIG_GEN` stays unchanged past the CAS.
#[inline]
fn try_consume_leaf_stock(index: usize, pages: u64) -> bool {
    if pages > STOCK_BATCH || index >= CHARGE_GROUPS {
        return false;
    }
    let Some(epoch) = current_stock_gen() else {
        return false;
    };
    let slot = leaf_stock_slot();
    let Some((rg, ri, rc)) = unpack_stock(slot.load(Ordering::Relaxed)) else {
        return false;
    };
    if rg != epoch || ri != index || rc < pages {
        return false;
    }
    let taken = slot
        .fetch_update(Ordering::SeqCst, Ordering::Relaxed, |raw| {
            let (cur_gen, cur_group, cur_count) = unpack_stock(raw)?;
            if cur_gen != epoch || cur_group != index || cur_count < pages {
                return None;
            }
            let remaining = cur_count - pages;
            Some(if remaining == 0 {
                0
            } else {
                pack_stock(epoch, index, remaining)
            })
        })
        .is_ok();
    if !taken {
        return false;
    }
    // ORDERING: SeqCst recheck pairs with `bump_config_gen_and_drain`. If a
    // limit/high/parent update raced concurrently, refund and use the slow path.
    if STOCK_CONFIG_GEN.0.load(Ordering::SeqCst) != epoch as u64 {
        uncharge_chain_raw(index, pages);
        return false;
    }
    true
}

/// Attempts to charge and refill stock for a group chain.
/// Unlimited chains batch `STOCK_BATCH` (512 pages); bounded chains batch
/// `BOUNDED_STOCK_BATCH` (64 pages) only while every node stays strictly
/// below its finite limit and (if not yet crossed) its high watermark.
/// Returns `Some(true)` on success or `None` to fall back to exact charging.
fn try_refill_stock_chain(index: usize, pages: u64) -> Option<bool> {
    if pages >= STOCK_BATCH || index >= CHARGE_GROUPS {
        return None;
    }
    let epoch = current_stock_gen()?;
    let mut chain: [&'static Group; MAX_DEPTH] = [&GROUPS[0]; MAX_DEPTH];
    let mut depth = 0_usize;
    let mut cursor = index;
    let mut all_unbounded = true;
    let can_batch_bounded = pages < BOUNDED_STOCK_BATCH;
    for _ in 0..MAX_DEPTH {
        let cell = group(cursor)?;
        let limit = cell.config.limit.load(Ordering::Acquire);
        let high = cell.config.high.load(Ordering::Acquire);
        if limit != UNLIMITED || high != UNLIMITED {
            all_unbounded = false;
            if can_batch_bounded {
                let cur = cell.usage.load(Ordering::Relaxed);
                let fits_limit = limit == UNLIMITED
                    || cur
                        .checked_add(BOUNDED_STOCK_BATCH)
                        .is_some_and(|total| total <= limit);
                let fits_high = high == UNLIMITED
                    || cur > high
                    || cur
                        .checked_add(BOUNDED_STOCK_BATCH)
                        .is_some_and(|total| total <= high);
                if !fits_limit || !fits_high {
                    return None;
                }
            } else {
                return None;
            }
        }
        chain[depth] = cell;
        depth += 1;
        let parent = cell.config.parent.load(Ordering::Relaxed);
        if parent == NO_PARENT {
            break;
        }
        cursor = parent as usize;
    }
    let reserve = if all_unbounded {
        STOCK_BATCH
    } else if can_batch_bounded {
        BOUNDED_STOCK_BATCH
    } else {
        return None;
    };
    let chain = &chain[..depth];
    for (i, cell) in chain.iter().enumerate() {
        let charged = if all_unbounded {
            let prev = cell.usage.fetch_add(reserve, Ordering::Relaxed);
            if prev.checked_add(reserve).is_some() {
                Ok(prev)
            } else {
                cell.usage.fetch_sub(reserve, Ordering::Relaxed);
                Err(())
            }
        } else {
            let limit = cell.config.limit.load(Ordering::Acquire);
            let high = cell.config.high.load(Ordering::Acquire);
            cell.usage
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |usage| {
                    let total = usage.checked_add(reserve)?;
                    if limit != UNLIMITED && total > limit {
                        return None;
                    }
                    if high != UNLIMITED && usage <= high && total > high {
                        return None;
                    }
                    Some(total)
                })
                .map_err(|_| ())
        };
        if charged.is_err() {
            refund_chain(&chain[..i], reserve);
            return None;
        }
    }
    let extra = reserve - pages;
    if STOCK_CONFIG_GEN.0.load(Ordering::SeqCst) != epoch as u64 {
        refund_chain(chain, extra);
        return Some(true);
    }
    let slot = leaf_stock_slot();
    let cur = slot.load(Ordering::Acquire);
    let stored = if let Some((rg, ri, rc)) = unpack_stock(cur)
        && rg == epoch
        && ri == index
        && rc.checked_add(extra).is_some_and(|n| n <= STOCK_HIGH)
    {
        slot.compare_exchange(
            cur,
            pack_stock(epoch, index, rc + extra),
            Ordering::AcqRel,
            Ordering::Relaxed,
        )
        .is_ok()
    } else {
        false
    };
    if !stored {
        let prev = slot.swap(pack_stock(epoch, index, extra), Ordering::AcqRel);
        if prev != 0 {
            refund_raw_stock(prev);
        }
    }
    // Close race where `bump_config_gen_and_drain` ran right before our install.
    if STOCK_CONFIG_GEN.0.load(Ordering::SeqCst) != epoch as u64 {
        let stale = slot.swap(0, Ordering::AcqRel);
        if stale != 0 {
            refund_raw_stock(stale);
        }
    }
    Some(true)
}

/// Atomically reserve pages on the whole hierarchy, rolling back on refusal.
pub fn try_charge(index: usize, pages: u64) -> bool {
    if pages == 0 {
        return true;
    }
    if try_consume_leaf_stock(index, pages) {
        return true;
    }
    if let Some(ok) = try_refill_stock_chain(index, pages) {
        return ok;
    }
    let mut drained_for_retry = false;
    loop {
        let mut visited: [Option<&'static Group>; MAX_DEPTH] = [None; MAX_DEPTH];
        let mut count = 0;
        let mut cursor = index;
        let mut retry = false;
        for _ in 0..MAX_DEPTH {
            let Some(cell) = group(cursor) else {
                return true;
            };
            let limit = cell.config.limit.load(Ordering::Acquire);
            let high = cell.config.high.load(Ordering::Acquire);
            let old = if limit == UNLIMITED {
                let prev = cell.usage.fetch_add(pages, Ordering::Relaxed);
                if prev.checked_add(pages).is_none() {
                    cell.usage.fetch_sub(pages, Ordering::Relaxed);
                    cell.max_events.fetch_add(1, Ordering::Relaxed);
                    for v in visited[..count].iter().flatten() {
                        v.usage.fetch_sub(pages, Ordering::Relaxed);
                    }
                    return false;
                }
                prev
            } else {
                let charged = cell
                    .usage
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |usage| {
                        let total = usage.checked_add(pages)?;
                        (total <= limit).then_some(total)
                    });
                let Ok(prev) = charged else {
                    for v in visited[..count].iter().flatten() {
                        v.usage.fetch_sub(pages, Ordering::Relaxed);
                    }
                    if !drained_for_retry && drain_leaf_stock_for_ancestor(cursor) != 0 {
                        drained_for_retry = true;
                        retry = true;
                        break;
                    }
                    cell.max_events.fetch_add(1, Ordering::Relaxed);
                    return false;
                };
                prev
            };
            if high != UNLIMITED && old <= high && old.saturating_add(pages) > high {
                cell.high_events.fetch_add(1, Ordering::Relaxed);
            }
            visited[count] = Some(cell);
            count += 1;
            let parent = cell.config.parent.load(Ordering::Relaxed);
            if parent == NO_PARENT {
                return true;
            }
            cursor = parent as usize;
        }
        if !retry {
            return true;
        }
    }
}

/// Charges `pages` to the group and every ancestor.
pub fn charge(index: usize, pages: u64) {
    if pages == 0 {
        return;
    }
    if try_consume_leaf_stock(index, pages) {
        return;
    }
    if try_refill_stock_chain(index, pages) == Some(true) {
        return;
    }
    let mut cursor = index;
    for _ in 0..MAX_DEPTH {
        let Some(cell) = group(cursor) else {
            return;
        };
        let high = cell.config.high.load(Ordering::Acquire);
        let old = cell.usage.fetch_add(pages, Ordering::Relaxed);
        if old.checked_add(pages).is_none() {
            cell.usage.fetch_sub(pages, Ordering::Relaxed);
            panic!("charge group {index} usage overflow (pages={pages})");
        }
        if high != UNLIMITED && old <= high && old.saturating_add(pages) > high {
            cell.high_events.fetch_add(1, Ordering::Relaxed);
        }
        let parent = cell.config.parent.load(Ordering::Relaxed);
        if parent == NO_PARENT {
            return;
        }
        cursor = parent as usize;
    }
}

/// Returns `pages` to the group and every ancestor.
pub fn uncharge(index: usize, pages: u64) {
    if pages == 0 {
        return;
    }
    if pages <= STOCK_BATCH
        && index < CHARGE_GROUPS
        && let Some(epoch) = current_stock_gen()
    {
        let slot = leaf_stock_slot();
        let cur = slot.load(Ordering::Relaxed);
        if let Some((rg, ri, rc)) = unpack_stock(cur)
            && rg == epoch
            && ri == index
        {
            if let Some(next) = rc.checked_add(pages)
                && next <= STOCK_HIGH
                && slot
                    .compare_exchange(
                        cur,
                        pack_stock(epoch, index, next),
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    )
                    .is_ok()
            {
                return;
            }
            if rc.checked_add(pages).is_none_or(|next| next > STOCK_HIGH) {
                let _drain = DrainGuard::enter();
                if slot
                    .compare_exchange(cur, 0, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
                {
                    let total_return = rc.checked_add(pages).expect("charge stock spill overflow");
                    uncharge_chain_raw(index, total_return);
                    return;
                }
            }
        }
    }
    uncharge_chain_raw(index, pages);
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    // The groups are process-wide statics, so each test takes its own indices.

    #[test]
    fn charges_and_returns_propagate_to_every_ancestor() {
        init_group(40, None);
        init_group(41, Some(40));
        init_group(42, Some(41));
        charge(42, 5);
        assert_eq!((usage(42), usage(41), usage(40)), (5, 5, 5));
        charge(41, 2);
        assert_eq!((usage(42), usage(41), usage(40)), (5, 7, 7));
        uncharge(42, 5);
        uncharge(41, 2);
        assert_eq!((usage(42), usage(41), usage(40)), (0, 0, 0));
    }

    #[test]
    fn admission_checks_every_limit_on_the_chain() {
        init_group(43, None);
        init_group(44, Some(43));
        set_limit(43, 10);
        set_limit(44, 100);
        assert_eq!(effective_limit(44), 10);
        assert!(would_admit(44, 10));
        assert!(!would_admit(44, 11), "the parent's limit binds the child");
        charge(44, 7);
        assert!(would_admit(44, 3));
        assert!(!would_admit(44, 4));
        uncharge(44, 7);
        set_limit(43, UNLIMITED);
        assert!(would_admit(44, 100));
        assert!(!would_admit(44, 101), "the child's own limit still binds");
        // Exercise the exact fallback when cached leaf stock inflates `current.usage`.
        set_limit(43, 100);
        assert!(try_charge(44, 1));
        assert_eq!(usage(44), 1);
        assert!(would_admit(44, 99));
        assert!(!would_admit(44, 100));
        uncharge(44, 1);
        drain_all_leaf_stock();
        set_limit(43, UNLIMITED);
        set_limit(44, UNLIMITED);
    }

    #[test]
    fn lowering_a_limit_below_usage_evicts_nobody_and_only_stops_admission() {
        init_group(45, None);
        charge(45, 8);
        set_limit(45, 3);
        assert_eq!(usage(45), 8);
        assert!(!would_admit(45, 1));
        uncharge(45, 6);
        assert!(would_admit(45, 1));
        uncharge(45, 2);
    }

    #[test]
    fn a_reinitialised_group_drops_its_limit_but_keeps_draining_usage() {
        init_group(46, None);
        set_limit(46, 4);
        charge(46, 3);
        init_group(46, None);
        assert_eq!(limit(46), UNLIMITED);
        assert_eq!(
            usage(46),
            3,
            "pages of the previous tenant still count until freed"
        );
        uncharge(46, 3);
    }

    #[test]
    #[should_panic(expected = "underflow")]
    fn returning_more_than_was_charged_is_a_hard_failure() {
        init_group(47, None);
        uncharge(47, 1);
    }

    #[test]
    fn admission_rejects_usage_overflow_even_without_a_limit() {
        init_group(48, None);
        charge(48, u64::MAX);
        assert!(!would_admit(48, 1));
        let result = std::panic::catch_unwind(|| charge(48, 1));
        assert!(result.is_err());
        assert_eq!(usage(48), u64::MAX);
        uncharge(48, u64::MAX);
    }

    #[test]
    fn out_of_range_groups_are_inert() {
        assert!(would_admit(CHARGE_GROUPS, u64::MAX));
        charge(CHARGE_GROUPS + 5, 1);
        assert_eq!(usage(CHARGE_GROUPS), 0);
    }

    #[test]
    fn retain_and_release_track_outstanding_retainers() {
        init_group(49, None);
        assert_eq!(retainers(49), 0);
        retain(49);
        retain(49);
        assert_eq!(retainers(49), 2);
        release(49);
        assert_eq!(retainers(49), 1);
        release(49);
        assert_eq!(retainers(49), 0);
    }

    #[test]
    fn root_job_stock_tracks_exact_usage_across_spill_and_limit_change() {
        init_group(0, None);
        assert_eq!(usage(0), 0);
        assert!(try_charge(0, 1));
        assert_eq!(usage(0), 1);
        // Repeat enough charges and frees to cross ROOT_STOCK_HIGH and spill.
        for _ in 0..1200 {
            assert!(try_charge(0, 1));
        }
        assert_eq!(usage(0), 1201);
        for _ in 0..1200 {
            uncharge(0, 1);
        }
        assert_eq!(usage(0), 1);
        // Switching root to a finite limit drains stock and stays exact.
        set_limit(0, 2);
        assert_eq!(usage(0), 1);
        assert!(try_charge(0, 1));
        assert!(!try_charge(0, 1));
        uncharge(0, 2);
        assert_eq!(usage(0), 0);
        set_limit(0, UNLIMITED);
    }

    #[test]
    fn child_group_leaf_stock_tracks_exact_usage_across_spill_and_parent_limit_change() {
        init_group(50, None);
        init_group(51, Some(50));
        init_group(52, Some(51));
        assert_eq!((usage(52), usage(51), usage(50)), (0, 0, 0));
        for _ in 0..1200 {
            assert!(try_charge(52, 1));
        }
        assert_eq!((usage(52), usage(51), usage(50)), (1200, 1200, 1200));
        for _ in 0..1199 {
            uncharge(52, 1);
        }
        assert_eq!((usage(52), usage(51), usage(50)), (1, 1, 1));
        // Applying a finite limit on an ancestor drains descendant stock immediately.
        set_limit(50, 2);
        assert_eq!((usage(52), usage(51), usage(50)), (1, 1, 1));
        assert!(try_charge(52, 1));
        assert!(!try_charge(52, 1));
        assert_eq!((usage(52), usage(51), usage(50)), (2, 2, 2));
        uncharge(52, 2);
        assert_eq!((usage(52), usage(51), usage(50)), (0, 0, 0));
        set_limit(50, UNLIMITED);
    }

    #[test]
    fn bounded_child_group_batches_below_high_and_limit_without_false_refusal() {
        init_group(53, None);
        init_group(54, Some(53));
        set_limit(54, 300);
        set_qos(54, 200, 0);
        for _ in 0..200 {
            assert!(try_charge(54, 1));
        }
        assert_eq!(usage(54), 200);
        assert_eq!(high_events(54), 0);
        assert!(try_charge(54, 1));
        assert_eq!(high_events(54), 1);
        for _ in 201..300 {
            assert!(try_charge(54, 1));
        }
        assert_eq!(usage(54), 300);
        assert!(!try_charge(54, 1));
        assert_eq!(max_events(54), 1);
        assert!(would_admit(54, 0));
        assert!(!would_admit(54, 1));
        for _ in 0..300 {
            uncharge(54, 1);
        }
        assert_eq!((usage(54), usage(53)), (0, 0));
        set_qos(54, UNLIMITED, 0);
        set_limit(54, UNLIMITED);
    }
}

#[cfg(test)]
mod admission_wiring_tests {
    //! Source witnesses: the allocation sites have no host fake, so these pin
    //! the order that makes a job limit effective without leaking a frame.

    #[test]
    fn every_root_claiming_site_asks_admission_before_it_claims_or_allocates() {
        let mapping = alloc::format!(
            "{}\n{}",
            include_str!("address_space/pager_fault_mapping.rs"),
            include_str!("address_space/pager_fault_mapping/cow.rs"),
        );
        // Formatting is not admission authority. Preserve exact arguments but
        // ignore line wrapping and an optional trailing call comma.
        let compact: alloc::string::String =
            mapping.chars().filter(|c| !c.is_whitespace()).collect();
        let mapping = compact.replace(",)", ")");
        for (claim, what) in [
            (
                "phys::claim_data_leaf(root_phys,virtual_address,frame_phys)",
                "current-root first touch",
            ),
        ] {
            let at = mapping
                .find(claim)
                .unwrap_or_else(|| panic!("{what} claim moved"));
            let admit = mapping[..at]
                .rfind("phys::root_admits(root_phys,1)")
                .unwrap_or_else(|| panic!("{what} has no admission before its claim"));
            assert!(
                at - admit < 400,
                "{what}: admission must sit right before the claim"
            );
        }
        let other = mapping
            .split_once("pubfnmap_prepared_pager_fault_frame_at(")
            .unwrap()
            .1;
        // The VMA extent is checked before anything is admitted or claimed, so
        // an out-of-extent request can neither charge nor leak a frame claim.
        assert!(
            other.find("extent.end().as_u64()").unwrap()
                < other.find("phys::root_admits(root_phys,1)").unwrap()
        );
        assert!(
            other.find("phys::root_admits(root_phys,1)").unwrap()
                < other
                    .find("phys::claim_data_leaf(root_phys,virtual_address,frame_phys)")
                    .unwrap()
        );
        let eager = include_str!("address_space.rs");
        let batch = eager
            .find("phys::alloc_frames_batch_user(&mut frame_buffer[..want])")
            .unwrap();
        let admit = eager[..batch]
            .rfind("phys::root_admits(self.pml4_frame_phys, want as u64)")
            .unwrap();
        assert!(
            batch - admit < 600,
            "the batch is admitted before frames are drawn"
        );
    }

    #[test]
    fn a_refusal_is_an_out_of_frames_error_so_callers_unwind_like_a_watermark_denial() {
        let mapping = alloc::format!(
            "{}\n{}",
            include_str!("address_space/pager_fault_mapping.rs"),
            include_str!("address_space/pager_fault_mapping/cow.rs"),
        );
        let sites: alloc::vec::Vec<_> = mapping
            .match_indices("if !phys::root_admits(root_phys, 1) {")
            .collect();
        assert_eq!(
            sites.len(),
            4,
            "first touch, prepared frame, shared alias, and cached-file COW fast path"
        );
        for (at, _) in sites {
            let body = &mapping[at..at + 140];
            assert!(
                body.contains("return Err(AddressSpaceError::OutOfFrames);"),
                "a limit refusal must read as out of frames, not as a bad frame"
            );
        }
        let eager = include_str!("address_space.rs");
        let at = eager
            .find("phys::root_admits(self.pml4_frame_phys, want as u64)")
            .unwrap();
        assert!(eager[at..at + 300].contains("return Err(AddressSpaceError::OutOfFrames);"));
    }
}

#[cfg(test)]
mod reservation_concurrency_tests {
    extern crate std;
    use super::*;
    use std::{
        sync::{Arc, Barrier},
        thread,
    };

    #[test]
    fn concurrent_reservations_obey_shared_and_ancestor_limits_and_refund() {
        for (parent, first, second) in [(200, 201, 202), (203, 204, 204)] {
            init_group(parent, None);
            init_group(first, Some(parent));
            if second != first {
                init_group(second, Some(parent));
            }
            set_limit(parent, 1);
            let entered = Arc::new(Barrier::new(3));
            let release = Arc::new(Barrier::new(3));
            let mut tasks = std::vec::Vec::new();
            for index in [first, second] {
                let entered = entered.clone();
                let release = release.clone();
                tasks.push(thread::spawn(move || {
                    let admitted = try_charge(index, 1);
                    entered.wait();
                    release.wait();
                    if admitted {
                        uncharge(index, 1);
                    }
                    admitted
                }));
            }
            entered.wait();
            assert_eq!(usage(parent), 1);
            release.wait();
            let winners = tasks
                .into_iter()
                .map(|t| t.join().unwrap())
                .filter(|won| *won)
                .count();
            assert_eq!(winners, 1);
            assert_eq!(usage(parent), 0);
            assert_eq!(usage(first), 0);
            assert_eq!(usage(second), 0);
        }
    }
}
