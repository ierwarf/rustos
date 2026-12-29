//! Kernel-local epoll open-description identity, descriptor ownership, and
//! interest/report/reverse-index registry.
//!
//! - **Owner:** `kernel-ps` owns fd-table reference lifetime and the epoll
//!   interest/report/reverse-index registry; provider services own per-object
//!   readiness generations.
//! - **Boundary:** Tokens are kernel-minted; only published descriptors count.
//! - **Lifecycle:** Create with one ref and one registry slot; dup/fork/transfer
//!   retain; final close reaches zero once and retires the registry slot.
//! - **Concurrency:** Transient `Arc` snapshots never affect descriptor refs;
//!   atomic retain rejects zero and release panics on ownership underflow.
//!   `EPOLL_REGISTRY` is protected by `LockClass::KernelEpollRegistry` and is
//!   never acquired while holding `LocalFdObject` or `ProcessState`, nor held
//!   across `wake_local_fd_object` or provider IPC.
//! - **Failure:** Provider delay cannot fail ordinary descriptor duplication;
//!   object and per-epoll interest caps fail explicitly with `EpollError::Capacity`.
//! - **Accounting:** each instance owns a `PageLease` on the creating Job's charge
//!   group: 1 object page plus 1 page per 16 interests, resized on ctl ADD/DEL and
//!   purge, refunded when `retire` drops the instance. An optional additional
//!   page per 32 notified interests covers their preallocated queue and stamps;
//!   failure to reserve that optimization storage retains baseline scanning.
//!   Base charge refusal is `Capacity` (ENOSPC on ADD, EMFILE on create).
//! - **Forbidden:** No vfsd call per epoll op, zero resurrection, or token aliasing.
//! - **Evidence:** `userspace-wait-set`, requirements REQ-VFS-016/017.
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::user::local_wait::{LocalDescription, LocalReleaseEffects, LocalWake};
use crate::user::page_lease::PageLease;
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use rustos_user_abi::linux as linux_abi;
use rustos_user_abi::performance::{WAITSET_MAX_EPOLL_OBJECTS, WAITSET_MAX_GLOBAL_INTERESTS};
use rustos_user_abi::syscall::{WAITSET_MAX_INTERESTS, WAITSET_PROVIDER_KERNEL};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum EpollError {
    Busy,
    Capacity,
    Exists,
    InvalidArgument,
    NotFound,
}

/// Identity of one registered epoll interest. Excludes `provider_epoch` so a
/// provider restart updates the epoch on `EPOLL_CTL_MOD` without duplicating
/// registration identity.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct EpollInterestKey {
    pub target_fd: u64,
    pub provider: u16,
    pub object_id: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpollInterestRecord {
    pub key: EpollInterestKey,
    pub provider_epoch: u64,
    pub events: u32,
    pub data: u64,
}

/// Volatile report state for edge-triggered (`EPOLLET`) and one-shot
/// (`EPOLLONESHOT`) interests.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EpollReportState {
    /// Provider generation of the last report this interest consumed.
    pub edge_generation: u64,
    /// A one-shot interest already reported; `EPOLL_CTL_MOD` re-arms it.
    pub disabled: bool,
}

/// Linux `epoll_ctl` accepts any mask except that `EPOLLEXCLUSIVE` may only be
/// combined with `EPOLLEXCLUSIVE_OK_BITS`.
pub const fn epoll_event_mask_valid(events: u32) -> bool {
    events & linux_abi::EPOLLEXCLUSIVE == 0 || events & !linux_abi::EPOLLEXCLUSIVE_OK_BITS == 0
}

/// Interests billed per resident page (map node + report slot + reverse-index
/// entry are about 250 bytes, so 16 fit in 4 KiB).
const EPOLL_INTERESTS_PER_PAGE: usize = 16;

/// Pages an instance with `interests` registered interests occupies: one for
/// the object plus the interest sets.
fn epoll_pages(interests: usize) -> u64 {
    1 + interests.div_ceil(EPOLL_INTERESTS_PER_PAGE) as u64
}

/// Sample a possible LT event after releasing the epoll registry lock. A
/// delayed negative sample may only clear the exact publication it observed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpollReadyProbe {
    pub record: EpollInterestRecord,
    stamp: u64,
}

#[derive(Debug)]
pub enum EpollProbeBatch {
    Empty,
    One(EpollReadyProbe),
    Many(Vec<EpollReadyProbe>),
}

#[derive(Debug)]
pub struct EpollReadySnapshot {
    pub generation: u64,
    pub probes: EpollProbeBatch,
}

/// Charge additional reverse-wake candidate storage separately. Only admitted
/// local read interests pay; producer notifications never allocate queue storage.
const EPOLL_NOTIFIED_PER_PAGE: usize = 32;

fn epoll_charged_pages(interests: usize, notified: usize) -> u64 {
    epoll_pages(interests) + notified.div_ceil(EPOLL_NOTIFIED_PER_PAGE) as u64
}

#[derive(Debug, Default)]
struct NotifiedInterests {
    /// A zero stamp denotes a dormant registration. Each positive stamp
    /// appears exactly once in the candidate FIFO.
    stamps: BTreeMap<EpollInterestKey, u64>,
    candidates: VecDeque<EpollInterestKey>,
    next_stamp: u64,
    exhausted: bool,
}

impl NotifiedInterests {
    /// Reserve before modifying the interest table. Later wake publication has
    /// capacity for every admitted interest, even if all become ready at once.
    fn reserve_one(&mut self) -> bool {
        let capacity = (self.stamps.len() + 1).next_multiple_of(EPOLL_NOTIFIED_PER_PAGE);
        self.candidates.try_reserve_exact(capacity - self.candidates.len()).is_ok()
    }

    fn insert(&mut self, key: EpollInterestKey) {
        assert!(self.stamps.insert(key, 0).is_none());
        self.notify(key);
    }

    fn remove(&mut self, key: EpollInterestKey) {
        let Some(stamp) = self.stamps.remove(&key) else { return; };
        if stamp != 0 {
            self.candidates.retain(|candidate| *candidate != key);
        }
        // Refund the extra pages only after queue capacity has been reduced
        // to the new charged band. Avoid reallocating for every close.
        let capacity = self.stamps.len().div_ceil(EPOLL_NOTIFIED_PER_PAGE)
            * EPOLL_NOTIFIED_PER_PAGE;
        if self.candidates.capacity() > capacity {
            self.candidates.shrink_to(capacity);
        }
    }

    fn notify(&mut self, key: EpollInterestKey) {
        if self.exhausted { return; }
        let Some(stamp) = self.stamps.get_mut(&key) else { return; };
        let Some(next) = self.next_stamp.checked_add(1) else {
            // Never allow a version to alias an old in-flight observation.
            self.exhausted = true;
            return;
        };
        self.next_stamp = next;
        if *stamp == 0 {
            assert!(self.candidates.len() < self.candidates.capacity());
            self.candidates.push_back(key);
        }
        *stamp = next;
    }

    fn snapshot_into(
        &mut self,
        interests: &BTreeMap<EpollInterestKey, EpollInterestRecord>,
        buf: &mut Vec<EpollReadyProbe>,
    ) -> Result<Option<EpollProbeBatch>, usize> {
        if self.exhausted || self.stamps.len() != interests.len() {
            return Ok(None);
        }
        let lookup = |key: &EpollInterestKey| EpollReadyProbe {
            record: interests[key],
            stamp: self.stamps[key],
        };
        let count = self.candidates.len();
        if count > 1 && buf.capacity() < count {
            return Err(count);
        }
        Ok(Some(match count {
            0 => EpollProbeBatch::Empty,
            1 => EpollProbeBatch::One(lookup(&self.candidates[0])),
            _ => {
                buf.clear();
                for key in &self.candidates {
                    buf.push(lookup(key));
                }
                // Keep persistent LT entries fair when the ABI output fills.
                self.candidates.rotate_left(1);
                EpollProbeBatch::Many(core::mem::take(buf))
            }
        }))
    }

    #[cfg(test)]
    fn snapshot(
        &mut self,
        interests: &BTreeMap<EpollInterestKey, EpollInterestRecord>,
    ) -> Option<EpollProbeBatch> {
        let mut buf = Vec::with_capacity(self.candidates.len());
        self.snapshot_into(interests, &mut buf).ok().flatten()
    }

    fn clear_stale(&mut self, negative: &[EpollReadyProbe]) {
        let mut removed = false;
        for probe in negative {
            if let Some(stamp) = self.stamps.get_mut(&probe.record.key)
                && *stamp == probe.stamp
            {
                *stamp = 0;
                removed = true;
            }
        }
        if removed {
            self.candidates.retain(|key| self.stamps[key] != 0);
        }
    }
}

#[derive(Debug)]
struct EpollInstance {
    /// Object and interest-set pages billed to the creating Job; refunded
    /// exactly once when the instance is retired (the lease drops with it).
    lease: PageLease,
    interests: BTreeMap<EpollInterestKey, EpollInterestRecord>,
    /// Entries exist only for interests that reported; removing or modifying
    /// an interest removes its entry, so this map never outgrows `interests`.
    report: BTreeMap<EpollInterestKey, EpollReportState>,
    notified: NotifiedInterests,
    cursor: usize,
    generation: u64,
}

impl EpollInstance {
    /// Notifying a registration is an optimization, not new authority or a
    /// reason to fail a previously affordable ADD/MOD. The base interest is
    /// already funded before charging and reserving the optional FIFO state.
    fn try_subscribe(&mut self, key: EpollInterestKey, interest_count: usize) {
        if self.notified.exhausted { return; }
        let notified = self.notified.stamps.len();
        let extra = epoll_charged_pages(interest_count, notified + 1);
        if !self.lease.resize(extra) { return; }
        if !self.notified.reserve_one() {
            assert!(self.lease.resize(epoll_charged_pages(interest_count, notified)));
            return;
        }
        self.notified.insert(key);
    }
}

/// Kernel-local registry of all live epoll instances, their interests, report
/// state, and `(provider, object_id)` reverse purge index.
#[derive(Debug, Default)]
pub struct EpollRegistry {
    epolls: BTreeMap<u64, EpollInstance>,
    object_interests: BTreeMap<(u16, u64), BTreeSet<(u64, EpollInterestKey)>>,
}

impl EpollRegistry {
    pub const fn new() -> Self {
        Self {
            epolls: BTreeMap::new(),
            object_interests: BTreeMap::new(),
        }
    }

    fn object_key(key: EpollInterestKey) -> (u16, u64) {
        (key.provider, key.object_id)
    }

    fn insert_object_interest(&mut self, token: u64, key: EpollInterestKey) {
        let members = self
            .object_interests
            .entry(Self::object_key(key))
            .or_default();
        let inserted = members.insert((token, key));
        assert!(inserted, "epoll reverse index duplicated a live interest");
        assert!(
            members.len() <= WAITSET_MAX_GLOBAL_INTERESTS,
            "epoll reverse index exceeded global interest capacity"
        );
    }

    fn remove_object_interest(
        &mut self,
        token: u64,
        key: EpollInterestKey,
    ) -> Option<BTreeSet<(u64, EpollInterestKey)>> {
        let object = Self::object_key(key);
        let remove_bucket = {
            let Some(members) = self.object_interests.get_mut(&object) else {
                panic!(
                    "user::epoll: reverse index lacks live object {:?} (epoll_token={token})",
                    object
                );
            };
            assert!(
                members.remove(&(token, key)),
                "epoll reverse index lacks a live interest"
            );
            members.is_empty()
        };
        if remove_bucket {
            self.object_interests.remove(&object)
        } else {
            None
        }
    }

    /// Registers a new instance billed to `charge_group` (`None` bills
    /// nothing); a refused charge is `Capacity` and changes nothing.
    pub fn create(&mut self, token: u64, charge_group: Option<usize>) -> Result<u64, EpollError> {
        if token == 0 || self.epolls.contains_key(&token) {
            return Err(EpollError::Exists);
        }
        if self.epolls.len() >= WAITSET_MAX_EPOLL_OBJECTS {
            return Err(EpollError::Capacity);
        }
        let lease = PageLease::acquire(charge_group, epoll_pages(0)).ok_or(EpollError::Capacity)?;
        self.epolls.insert(
            token,
            EpollInstance {
                lease,
                interests: BTreeMap::new(),
                report: BTreeMap::new(),
                notified: NotifiedInterests::default(),
                cursor: 0,
                generation: 1,
            },
        );
        Ok(1)
    }

    pub fn ctl(
        &mut self,
        token: u64,
        op: u64,
        record: EpollInterestRecord,
    ) -> Result<u64, EpollError> {
        self.ctl_with_notifications(token, op, record, false)
    }

    pub fn ctl_with_notifications(
        &mut self,
        token: u64,
        op: u64,
        record: EpollInterestRecord,
        notified: bool,
    ) -> Result<u64, EpollError> {
        self.ctl_with_notifications_detached(token, op, record, notified).0
    }

    fn ctl_with_notifications_detached(
        &mut self,
        token: u64,
        op: u64,
        record: EpollInterestRecord,
        notified: bool,
    ) -> (
        Result<u64, EpollError>,
        Option<VecDeque<EpollInterestKey>>,
        Option<BTreeSet<(u64, EpollInterestKey)>>,
    ) {
        debug_assert!(!notified || record.key.provider == WAITSET_PROVIDER_KERNEL);
        let mut dropped_candidates = None;
        let mut dropped_members = None;
        let result = match op {
            linux_abi::EPOLL_CTL_ADD => (|| {
                let epoll = self.epolls.get_mut(&token).ok_or(EpollError::NotFound)?;
                if !epoll_event_mask_valid(record.events) {
                    return Err(EpollError::InvalidArgument);
                }
                if epoll.interests.contains_key(&record.key) {
                    return Err(EpollError::Exists);
                }
                if epoll.interests.len() >= WAITSET_MAX_INTERESTS {
                    return Err(EpollError::Capacity);
                }
                let count = epoll.interests.len() + 1;
                if !epoll.lease.resize(epoll_charged_pages(count, epoll.notified.stamps.len())) {
                    if epoll.notified.stamps.is_empty() {
                        return Err(EpollError::Capacity);
                    }
                    // Growing by one interest needs at most one page. The
                    // optional FIFO owns at least that much. Detach its buffer
                    // to drop outside the registry spinlock; ADD advances generation.
                    let old = &mut epoll.notified;
                    dropped_candidates = Some(core::mem::take(&mut old.candidates));
                    old.stamps.clear();
                    assert!(epoll.lease.resize(epoll_pages(count)));
                }
                if notified {
                    epoll.try_subscribe(record.key, count);
                }
                epoll.interests.insert(record.key, record);
                epoll.generation = epoll.generation.saturating_add(1);
                let generation = epoll.generation;
                self.insert_object_interest(token, record.key);
                Ok(generation)
            })(),
            linux_abi::EPOLL_CTL_MOD => (|| {
                let epoll = self.epolls.get_mut(&token).ok_or(EpollError::NotFound)?;
                let Some(existing) = epoll.interests.get(&record.key) else {
                    return Err(EpollError::NotFound);
                };
                // Linux: an interest added with EPOLLEXCLUSIVE can never be
                // modified, and EPOLLEXCLUSIVE can never be introduced by a
                // modification.
                if existing.events & linux_abi::EPOLLEXCLUSIVE != 0
                    || record.events & linux_abi::EPOLLEXCLUSIVE != 0
                    || !epoll_event_mask_valid(record.events)
                {
                    return Err(EpollError::InvalidArgument);
                }
                let previously_notified = epoll.notified.stamps.contains_key(&record.key);
                if notified && !previously_notified {
                    epoll.try_subscribe(record.key, epoll.interests.len());
                } else if notified {
                    epoll.notified.notify(record.key);
                } else if previously_notified {
                    epoll.notified.remove(record.key);
                    assert!(epoll.lease.resize(epoll_charged_pages(
                        epoll.interests.len(), epoll.notified.stamps.len(),
                    )));
                }
                // Modification re-arms: clear one-shot and edge history so the
                // current readiness is reported again.
                epoll.report.remove(&record.key);
                epoll.interests.insert(record.key, record);
                epoll.generation = epoll.generation.saturating_add(1);
                Ok(epoll.generation)
            })(),
            linux_abi::EPOLL_CTL_DEL => (|| {
                let epoll = self.epolls.get_mut(&token).ok_or(EpollError::NotFound)?;
                let interest = epoll
                    .interests
                    .remove(&record.key)
                    .ok_or(EpollError::NotFound)?;
                epoll.report.remove(&record.key);
                epoll.notified.remove(record.key);
                let shrunk = epoll.lease.resize(epoll_charged_pages(
                    epoll.interests.len(), epoll.notified.stamps.len(),
                ));
                debug_assert!(shrunk, "shrinking a lease never fails");
                if epoll.interests.is_empty() {
                    epoll.cursor = 0;
                } else {
                    epoll.cursor %= epoll.interests.len();
                }
                epoll.generation = epoll.generation.saturating_add(1);
                let generation = epoll.generation;
                dropped_members = self.remove_object_interest(token, interest.key);
                Ok(generation)
            })(),
            _ => Err(EpollError::InvalidArgument),
        };
        (result, dropped_candidates, dropped_members)
    }

    /// Only reverse-index members of this exact local object are dirtied. No
    /// provider lock or user memory is touched under the epoll registry lock.
    pub fn notify_local_object(&mut self, object_id: u64) {
        if let Some(members) = self.object_interests.get(&(WAITSET_PROVIDER_KERNEL, object_id)) {
            for &(token, key) in members {
                let Some(epoll) = self.epolls.get_mut(&token) else {
                    panic!(
                        "user::epoll: reverse index for object {object_id} references missing epoll token {token}"
                    );
                };
                epoll.notified.notify(key);
            }
        }
    }

    fn ready_snapshot_into(
        &mut self,
        token: u64,
        buf: &mut Vec<EpollReadyProbe>,
    ) -> Result<Result<Option<EpollReadySnapshot>, usize>, EpollError> {
        let epoll = self.epolls.get_mut(&token).ok_or(EpollError::NotFound)?;
        match epoll.notified.snapshot_into(&epoll.interests, buf) {
            Ok(Some(probes)) => Ok(Ok(Some(EpollReadySnapshot {
                generation: epoll.generation,
                probes,
            }))),
            Ok(None) => Ok(Ok(None)),
            Err(needed) => Ok(Err(needed)),
        }
    }

    #[cfg(test)]
    pub fn ready_snapshot(
        &mut self,
        token: u64,
    ) -> Result<Option<EpollReadySnapshot>, EpollError> {
        let epoll = self.epolls.get_mut(&token).ok_or(EpollError::NotFound)?;
        Ok(epoll.notified.snapshot(&epoll.interests).map(|probes| EpollReadySnapshot {
            generation: epoll.generation,
            probes,
        }))
    }

    pub fn validate_ready_snapshot(
        &mut self,
        token: u64,
        generation: u64,
        negative: &[EpollReadyProbe],
    ) -> Result<bool, EpollError> {
        let epoll = self.epolls.get_mut(&token).ok_or(EpollError::NotFound)?;
        if epoll.generation != generation || epoll.notified.exhausted {
            return Ok(false);
        }
        epoll.notified.clear_stale(negative);
        Ok(true)
    }

    fn snapshot_into(
        &mut self,
        token: u64,
        maxevents: usize,
        entries: &mut Vec<(EpollInterestRecord, EpollReportState)>,
    ) -> Result<Result<u64, usize>, EpollError> {
        let epoll = self.epolls.get_mut(&token).ok_or(EpollError::NotFound)?;
        let count = epoll.interests.len();
        let needed = count.min(maxevents);
        if entries.capacity() < needed {
            return Ok(Err(needed));
        }
        entries.clear();
        let start = epoll.cursor.min(count.saturating_sub(1));
        let notified = &mut epoll.notified;
        let shared = !notified.exhausted && notified.stamps.len() == count
            && !notified.candidates.is_empty();
        // A blocking scan still needs dormant entries for arm/recheck, but
        // must consume the same LT rotation as a timeout-zero scan.
        if shared {
            for key in notified.candidates.iter().take(maxevents) {
                entries.push((epoll.interests[key], epoll.report.get(key).copied().unwrap_or_default()));
            }
            if maxevents != 0 {
                notified.candidates.rotate_left(1);
            }
        }
        for interest in epoll.interests.values().skip(start)
            .chain(epoll.interests.values().take(start))
            .filter(|interest| !shared || notified.stamps[&interest.key] == 0)
            .take(maxevents - entries.len())
        {
            let report = epoll.report.get(&interest.key).copied().unwrap_or_default();
            entries.push((*interest, report));
        }
        if count != 0 {
            epoll.cursor = (start + 1) % count;
        }
        Ok(Ok(epoll.generation))
    }

    #[cfg(test)]
    pub fn snapshot(
        &mut self,
        token: u64,
        maxevents: usize,
    ) -> Result<(u64, Vec<(EpollInterestRecord, EpollReportState)>), EpollError> {
        let mut entries = Vec::with_capacity(maxevents.min(WAITSET_MAX_INTERESTS));
        loop {
            match self.snapshot_into(token, maxevents, &mut entries)? {
                Ok(generation) => return Ok((generation, entries)),
                Err(needed) => entries.reserve(needed - entries.len()),
            }
        }
    }

    /// Consumes one report for an edge-triggered or one-shot interest.
    ///
    /// Returns `true` only for the single caller that owns the report: a
    /// disabled one-shot interest, a stale generation (the edge was already
    /// reported), or a vanished interest returns `false`. Level-triggered
    /// interests always return `true` and keep no state.
    pub fn claim(
        &mut self,
        token: u64,
        key: EpollInterestKey,
        generation: u64,
        snapshot_generation: u64,
    ) -> Result<bool, EpollError> {
        let epoll = self.epolls.get_mut(&token).ok_or(EpollError::NotFound)?;
        // MOD rebinds the same interest identity. A report scanned before
        // that mutation cannot disable or watermark the replacement.
        if epoll.generation != snapshot_generation {
            return Ok(false);
        }
        let Some(interest) = epoll.interests.get(&key) else {
            return Ok(false);
        };
        let edge = interest.events & linux_abi::EPOLLET != 0;
        let oneshot = interest.events & linux_abi::EPOLLONESHOT != 0;
        if !edge && !oneshot {
            return Ok(true);
        }
        let state = epoll.report.entry(key).or_default();
        if state.disabled || (edge && generation <= state.edge_generation) {
            return Ok(false);
        }
        state.edge_generation = state.edge_generation.max(generation);
        state.disabled = oneshot;
        Ok(true)
    }

    /// Detaches an epoll instance from `EPOLL_REGISTRY` and returns it alongside
    /// the next generation so the caller drops `EpollInstance` (and its
    /// `BTreeMap`s / `PageLease`) AFTER releasing the raw spinlock.
    fn detach_for_retire(&mut self, token: u64) -> Option<(u64, EpollInstance)> {
        let epoll = self.epolls.remove(&token)?;
        for interest in epoll.interests.values() {
            self.remove_object_interest(token, interest.key);
        }
        let next_gen = epoll.generation.saturating_add(1);
        Some((next_gen, epoll))
    }

    #[cfg(test)]
    pub fn retire(&mut self, token: u64) -> Option<u64> {
        self.detach_for_retire(token).map(|(next_gen, _)| next_gen)
    }

    /// Removes exactly one provider object from every live epoll instance via
    /// the reverse index into caller-preallocated `wakes`, returning
    /// `Ok(removed_members)` or `Err(needed_wakes_cap)` so neither allocation
    /// nor deallocation occurs under `EPOLL_REGISTRY.lock()`.
    fn purge_object_into(
        &mut self,
        provider: u16,
        object_id: u64,
        wakes: &mut Vec<(u64, u64)>,
    ) -> Result<Option<BTreeSet<(u64, EpollInterestKey)>>, usize> {
        let Some(members_ref) = self.object_interests.get(&(provider, object_id)) else {
            return Ok(None);
        };
        let member_count = members_ref.len();
        assert!(
            member_count <= WAITSET_MAX_GLOBAL_INTERESTS,
            "epoll purge exceeded global interest capacity"
        );
        if wakes.capacity() < member_count {
            return Err(member_count);
        }
        let Some(members) = self.object_interests.remove(&(provider, object_id)) else {
            return Ok(None);
        };
        wakes.clear();
        for &(epoll_token, key) in &members {
            let Some(epoll) = self.epolls.get_mut(&epoll_token) else {
                panic!(
                    "user::epoll: reverse index references retired epoll token {epoll_token}"
                );
            };
            assert!(
                epoll.interests.remove(&key).is_some(),
                "epoll reverse index references a missing interest"
            );
            epoll.report.remove(&key);
            epoll.notified.remove(key);
            let shrunk = epoll.lease.resize(epoll_charged_pages(
                epoll.interests.len(), epoll.notified.stamps.len(),
            ));
            debug_assert!(shrunk, "shrinking a lease never fails");
            if epoll.interests.is_empty() {
                epoll.cursor = 0;
            } else {
                epoll.cursor %= epoll.interests.len();
            }
            epoll.generation = epoll.generation.saturating_add(1);
            let new_generation = epoll.generation;
            // `BTreeSet<(u64, EpollInterestKey)>` orders by `epoll_token` first,
            // so collapse multiple purged fds on the same epoll into one wake.
            if let Some(last) = wakes.last_mut()
                && last.0 == epoll_token
            {
                last.1 = new_generation;
            } else {
                wakes.push((epoll_token, new_generation));
            }
        }
        Ok(Some(members))
    }

    #[cfg(test)]
    pub fn purge_object(&mut self, provider: u16, object_id: u64) -> Vec<(u64, u64)> {
        let mut wakes = Vec::new();
        loop {
            match self.purge_object_into(provider, object_id, &mut wakes) {
                Ok(_members) => return wakes,
                Err(needed) => wakes.reserve(needed - wakes.len()),
            }
        }
    }
}

static EPOLL_REGISTRY: TrackedSpinLock<EpollRegistry, { LockClass::KernelEpollRegistry as u8 }> =
    TrackedSpinLock::new(EpollRegistry::new());

pub fn epoll_create(token: u64, charge_group: Option<usize>) -> Result<u64, EpollError> {
    EPOLL_REGISTRY.lock().create(token, charge_group)
}

pub fn epoll_ctl(
    token: u64,
    op: u64,
    record: EpollInterestRecord,
) -> Result<u64, EpollError> {
    epoll_ctl_with_notifications(token, op, record, false)
}

pub fn epoll_ctl_with_notifications(
    token: u64,
    op: u64,
    record: EpollInterestRecord,
    notified: bool,
) -> Result<u64, EpollError> {
    let (res, dropped_candidates, dropped_members) =
        EPOLL_REGISTRY.lock().ctl_with_notifications_detached(token, op, record, notified);
    drop(dropped_candidates);
    drop(dropped_members);
    res
}

pub fn epoll_notify_local_object(object_id: u64) {
    EPOLL_REGISTRY.lock().notify_local_object(object_id);
}

pub fn epoll_ready_snapshot(token: u64) -> Result<Option<EpollReadySnapshot>, EpollError> {
    let mut buf = Vec::new();
    loop {
        let step = EPOLL_REGISTRY.lock().ready_snapshot_into(token, &mut buf)?;
        match step {
            Ok(snapshot) => return Ok(snapshot),
            Err(needed) => buf.reserve(needed - buf.len()),
        }
    }
}

pub fn epoll_validate_ready_snapshot(
    token: u64,
    generation: u64,
    negative: &[EpollReadyProbe],
) -> Result<bool, EpollError> {
    EPOLL_REGISTRY.lock().validate_ready_snapshot(token, generation, negative)
}

pub fn epoll_snapshot(
    token: u64,
    maxevents: usize,
) -> Result<(u64, Vec<(EpollInterestRecord, EpollReportState)>), EpollError> {
    let mut entries = Vec::with_capacity(maxevents.min(64));
    loop {
        let step = EPOLL_REGISTRY.lock().snapshot_into(token, maxevents, &mut entries)?;
        match step {
            Ok(generation) => return Ok((generation, entries)),
            Err(needed) => entries.reserve(needed - entries.len()),
        }
    }
}

pub fn epoll_claim(
    token: u64,
    key: EpollInterestKey,
    generation: u64,
    snapshot_generation: u64,
) -> Result<bool, EpollError> {
    EPOLL_REGISTRY.lock().claim(token, key, generation, snapshot_generation)
}

pub fn epoll_retire(token: u64) -> Option<u64> {
    let detached = EPOLL_REGISTRY.lock().detach_for_retire(token);
    let (next_gen, epoll) = detached?;
    drop(epoll);
    Some(next_gen)
}

pub fn epoll_purge_object(provider: u16, object_id: u64) -> Vec<(u64, u64)> {
    let mut wakes = Vec::with_capacity(8);
    loop {
        let step = EPOLL_REGISTRY.lock().purge_object_into(provider, object_id, &mut wakes);
        match step {
            Ok(members) => {
                drop(members);
                return wakes;
            }
            Err(needed) => wakes.reserve(needed - wakes.len()),
        }
    }
}

#[derive(Debug)]
struct EpollOpenDescription {
    description: LocalDescription,
    /// True only for instances installed in `EPOLL_REGISTRY` by
    /// [`EpollHandle::create`]. Synthetic/test handles from `new()` or
    /// `from_token()` do not own a global registry slot.
    registered: bool,
}

impl Drop for EpollOpenDescription {
    /// Safety net for an [`EpollHandle::create`] instance whose last strong
    /// reference vanished without a final descriptor release. Retires the
    /// `EPOLL_REGISTRY` slot and refunds its `PageLease` when no spin lock is
    /// held; wakes cannot be published from drop glue, so normal paths must
    /// call [`EpollHandle::release_descriptor_reference_effects`] or
    /// [`EpollHandle::release_descriptor_reference`] first.
    fn drop(&mut self) {
        if self.registered
            && !self.description.is_closed()
            && nucleus_core::util::lockdep::held_spin_lock_depth() == 0
        {
            let _ = epoll_retire(self.description.token());
        }
    }
}

#[derive(Debug, Clone)]
pub struct EpollHandle {
    description: Arc<EpollOpenDescription>,
}

impl EpollHandle {
    pub fn new() -> Self {
        let mut bytes = [0_u8; 8];
        nucleus_core::util::random::Random::new().fill_bytes(&mut bytes);
        Self::from_token(u64::from_le_bytes(bytes).max(1))
    }

    /// Allocates a unique kernel-provider token and registers a new epoll
    /// instance in `EPOLL_REGISTRY`.
    pub fn create(charge_group: Option<usize>) -> Result<Self, EpollError> {
        let token = crate::user::local_wait::allocate_token().ok_or(EpollError::Capacity)?;
        epoll_create(token, charge_group)?;
        Ok(Self {
            description: Arc::new(EpollOpenDescription {
                description: LocalDescription::new(token, false),
                registered: true,
            }),
        })
    }

    /// Wraps an unowned or test token without registering it in
    /// `EPOLL_REGISTRY`; dropping it never retires a global registry slot.
    pub fn from_token(token: u64) -> Self {
        assert!(token != 0, "epoll open-description token must be nonzero");
        Self {
            description: Arc::new(EpollOpenDescription {
                description: LocalDescription::new(token, false),
                registered: false,
            }),
        }
    }

    pub fn token_id(&self) -> u64 {
        self.description.description.token()
    }

    pub fn mark_epoll_registered(&self) {
        self.description.description.mark_epoll_registered();
    }

    pub fn epoll_registered(&self) -> bool {
        self.description.description.epoll_registered()
    }

    /// Pins one live fd-table reference.
    ///
    /// `Arc` clones are transient kernel snapshots and deliberately do not
    /// affect this count. Only a descriptor-table publication may call this.
    pub fn try_acquire_descriptor_reference(&self) -> bool {
        self.description.description.try_acquire()
    }

    /// Drops one published fd-table reference and reports final retirement.
    ///
    /// A zero-to-live transition would resurrect a retired epoll instance,
    /// so underflow and resurrection are hard invariants.
    pub fn release_descriptor_reference(&self) -> bool {
        self.description.description.release()
    }

    /// Drops one published fd-table reference, retiring `EPOLL_REGISTRY` on
    /// the unique `1 -> 0` transition for [`Self::create`] instances and
    /// returning the wake/purge effects to run outside all locks.
    pub fn release_descriptor_reference_effects(&self) -> LocalReleaseEffects {
        if !self.description.description.release() {
            return LocalReleaseEffects::StillOpen;
        }
        let token = self.token_id();
        let wake = self
            .description
            .registered
            .then(|| epoll_retire(token))
            .flatten()
            .map(|generation| LocalWake { token, generation });
        let epoll_purge = self
            .description
            .description
            .epoll_registered()
            .then_some((WAITSET_PROVIDER_KERNEL, token));
        LocalReleaseEffects::Final {
            wake,
            epoll_purge,
            drained: Vec::new(),
        }
    }

    pub fn is_last_reference(&self) -> bool {
        self.description.description.is_closed()
    }
}

impl PartialEq for EpollHandle {
    fn eq(&self, other: &Self) -> bool {
        self.token_id() == other.token_id()
    }
}

impl Eq for EpollHandle {}

impl Default for EpollHandle {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        EpollError, EpollHandle, EpollInterestKey, EpollInterestRecord, EpollProbeBatch,
        EpollReadyProbe, EpollRegistry, EpollReportState, epoll_ctl, epoll_retire, epoll_snapshot,
    };
    use alloc::vec::Vec;
    use rustos_user_abi::linux as linux_abi;
    use rustos_user_abi::performance::WAITSET_MAX_EPOLL_OBJECTS;
    use rustos_user_abi::syscall::{WAITSET_MAX_INTERESTS, WAITSET_PROVIDER_KERNEL};

    fn record(
        target_fd: u64,
        provider: u16,
        object_id: u64,
        provider_epoch: u64,
        events: u32,
        data: u64,
    ) -> EpollInterestRecord {
        EpollInterestRecord {
            key: EpollInterestKey {
                target_fd,
                provider,
                object_id,
            },
            provider_epoch,
            events,
            data,
        }
    }

    #[test]
    fn descriptor_references_are_explicit_and_transient_clones_do_not_count() {
        let epoll = EpollHandle::new();
        let snapshot = epoll.clone();
        assert!(epoll.try_acquire_descriptor_reference());
        assert!(!snapshot.release_descriptor_reference());
        assert!(epoll.release_descriptor_reference());
        assert!(epoll.is_last_reference());
        assert!(!snapshot.try_acquire_descriptor_reference());
    }

    #[test]
    fn epoll_object_cap_boundary_rejects_overflow_and_recovers_after_retire() {
        let mut reg = EpollRegistry::new();
        for i in 1..=(WAITSET_MAX_EPOLL_OBJECTS as u64) {
            assert_eq!(reg.create(i, None), Ok(1));
        }
        assert_eq!(
            reg.create(WAITSET_MAX_EPOLL_OBJECTS as u64 + 1, None),
            Err(EpollError::Capacity)
        );
        assert_eq!(reg.create(0, None), Err(EpollError::Exists));
        assert_eq!(reg.create(1, None), Err(EpollError::Exists));

        assert_eq!(reg.retire(1), Some(2));
        assert_eq!(reg.retire(1), None);
        assert_eq!(reg.create(WAITSET_MAX_EPOLL_OBJECTS as u64 + 1, None), Ok(1));
    }

    #[test]
    fn epoll_interest_cap_boundary_rejects_overflow_and_recovers_after_del() {
        let mut reg = EpollRegistry::new();
        assert_eq!(reg.create(10, None), Ok(1));
        for i in 0..(WAITSET_MAX_INTERESTS as u64) {
            let rec = record(i, 1, 100 + i, 1, linux_abi::EPOLLIN, i);
            assert!(reg.ctl(10, linux_abi::EPOLL_CTL_ADD, rec).is_ok());
        }
        let extra = record(
            WAITSET_MAX_INTERESTS as u64,
            1,
            100 + WAITSET_MAX_INTERESTS as u64,
            1,
            linux_abi::EPOLLIN,
            999,
        );
        assert_eq!(
            reg.ctl(10, linux_abi::EPOLL_CTL_ADD, extra),
            Err(EpollError::Capacity)
        );
        // Deleting one frees a slot.
        let first = record(0, 1, 100, 1, linux_abi::EPOLLIN, 0);
        assert!(reg.ctl(10, linux_abi::EPOLL_CTL_DEL, first).is_ok());
        assert!(reg.ctl(10, linux_abi::EPOLL_CTL_ADD, extra).is_ok());
    }

    #[test]
    fn snapshot_rotates_round_robin_cursor_across_calls() {
        let mut reg = EpollRegistry::new();
        assert_eq!(reg.create(20, None), Ok(1));
        for fd in [1_u64, 2, 3] {
            let rec = record(fd, 2, 10 + fd, 1, linux_abi::EPOLLIN, fd * 10);
            assert!(reg.ctl(20, linux_abi::EPOLL_CTL_ADD, rec).is_ok());
        }
        let (_, s1) = reg.snapshot(20, 3).unwrap();
        let (_, s2) = reg.snapshot(20, 3).unwrap();
        let (_, s3) = reg.snapshot(20, 3).unwrap();
        let (_, s4) = reg.snapshot(20, 3).unwrap();
        let fds = |s: &[(EpollInterestRecord, EpollReportState)]| -> alloc::vec::Vec<u64> {
            s.iter().map(|(r, _)| r.key.target_fd).collect()
        };
        assert_eq!(fds(&s1), alloc::vec![1, 2, 3]);
        assert_eq!(fds(&s2), alloc::vec![2, 3, 1]);
        assert_eq!(fds(&s3), alloc::vec![3, 1, 2]);
        assert_eq!(fds(&s4), alloc::vec![1, 2, 3]);
    }

    #[test]
    fn provider_restart_epoch_update_replaces_without_duplicating_identity() {
        let mut reg = EpollRegistry::new();
        assert_eq!(reg.create(30, None), Ok(1));
        let initial = record(5, 2, 77, 1, linux_abi::EPOLLIN | linux_abi::EPOLLET, 111);
        assert_eq!(reg.ctl(30, linux_abi::EPOLL_CTL_ADD, initial), Ok(2));

        // Duplicate ADD with a newer provider epoch must still fail with Exists.
        let dup_new_epoch = record(5, 2, 77, 2, linux_abi::EPOLLIN | linux_abi::EPOLLET, 222);
        assert_eq!(
            reg.ctl(30, linux_abi::EPOLL_CTL_ADD, dup_new_epoch),
            Err(EpollError::Exists)
        );

        // Claim an edge at generation 4, then MOD with new epoch 2: must update
        // epoch in place and clear edge report state without duplicating.
        assert_eq!(reg.claim(30, initial.key, 4, 2), Ok(true));
        assert_eq!(reg.claim(30, initial.key, u64::MAX, 2), Ok(true));
        assert_eq!(reg.claim(30, initial.key, u64::MAX, 2), Ok(false));
        assert_eq!(reg.ctl(30, linux_abi::EPOLL_CTL_MOD, dup_new_epoch), Ok(3));
        assert_eq!(reg.claim(30, initial.key, u64::MAX, 2), Ok(false));
        let (gen_after, entries) = reg.snapshot(30, 8).unwrap();
        assert_eq!(gen_after, 3);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.provider_epoch, 2);
        assert_eq!(entries[0].0.data, 222);
        assert_eq!(entries[0].1, EpollReportState::default());
    }

    #[test]
    fn reverse_index_purge_removes_exact_object_and_bumps_affected_generations() {
        let mut reg = EpollRegistry::new();
        assert_eq!(reg.create(40, None), Ok(1));
        assert_eq!(reg.create(41, None), Ok(1));
        assert_eq!(reg.create(42, None), Ok(1));

        // Epoll 40 watches (provider=2, obj=99) on two duped fds plus obj=100.
        let r1 = record(3, 2, 99, 1, linux_abi::EPOLLIN, 1);
        let r2 = record(4, 2, 99, 1, linux_abi::EPOLLOUT, 2);
        let r3 = record(5, 2, 100, 1, linux_abi::EPOLLIN, 3);
        // Epoll 41 watches (provider=2, obj=99).
        let r4 = record(6, 2, 99, 1, linux_abi::EPOLLIN, 4);
        // Epoll 42 watches (provider=3, obj=99) — different provider, must survive!
        let r5 = record(7, 3, 99, 1, linux_abi::EPOLLIN, 5);

        assert!(reg.ctl(40, linux_abi::EPOLL_CTL_ADD, r1).is_ok());
        assert!(reg.ctl(40, linux_abi::EPOLL_CTL_ADD, r2).is_ok());
        assert!(reg.ctl(40, linux_abi::EPOLL_CTL_ADD, r3).is_ok());
        assert!(reg.ctl(41, linux_abi::EPOLL_CTL_ADD, r4).is_ok());
        assert!(reg.ctl(42, linux_abi::EPOLL_CTL_ADD, r5).is_ok());

        let wakes = reg.purge_object(2, 99);
        // Epoll 40 had gen 4 before purge -> 2 removed -> gen 6 (collapsed to 1 wake).
        // Epoll 41 had gen 2 before purge -> 1 removed -> gen 3.
        // Epoll 42 unaffected.
        assert_eq!(wakes, alloc::vec![(40, 6), (41, 3)]);
        assert_eq!(reg.purge_object(2, 99), alloc::vec![]);

        let (_, e40) = reg.snapshot(40, 8).unwrap();
        assert_eq!(e40.len(), 1);
        assert_eq!(e40[0].0.key, r3.key);

        let (_, e41) = reg.snapshot(41, 8).unwrap();
        assert!(e41.is_empty());

        let (g42, e42) = reg.snapshot(42, 8).unwrap();
        assert_eq!(g42, 2);
        assert_eq!(e42.len(), 1);
        assert_eq!(e42[0].0.key, r5.key);
    }

    #[test]
    fn claim_enforces_epollet_and_epolloneshot_and_mod_rearms() {
        let mut reg = EpollRegistry::new();
        assert_eq!(reg.create(50, None), Ok(1));

        let et = record(1, 2, 10, 1, linux_abi::EPOLLIN | linux_abi::EPOLLET, 1);
        let oneshot = record(2, 2, 11, 1, linux_abi::EPOLLIN | linux_abi::EPOLLONESHOT, 2);
        let level = record(3, 2, 12, 1, linux_abi::EPOLLIN, 3);
        let exclusive = record(
            4,
            2,
            13,
            1,
            linux_abi::EPOLLIN | linux_abi::EPOLLEXCLUSIVE,
            4,
        );

        assert!(reg.ctl(50, linux_abi::EPOLL_CTL_ADD, et).is_ok());
        assert!(reg.ctl(50, linux_abi::EPOLL_CTL_ADD, oneshot).is_ok());
        assert!(reg.ctl(50, linux_abi::EPOLL_CTL_ADD, level).is_ok());
        assert!(reg.ctl(50, linux_abi::EPOLL_CTL_ADD, exclusive).is_ok());

        // EPOLLEXCLUSIVE cannot be modified.
        assert_eq!(
            reg.ctl(50, linux_abi::EPOLL_CTL_MOD, exclusive),
            Err(EpollError::InvalidArgument)
        );

        // Edge-triggered: generation 5 wins once; stale or equal gen fails; newer gen wins.
        assert_eq!(reg.claim(50, et.key, 5, 5), Ok(true));
        assert_eq!(reg.claim(50, et.key, 5, 5), Ok(false));
        assert_eq!(reg.claim(50, et.key, 4, 5), Ok(false));
        assert_eq!(reg.claim(50, et.key, 6, 5), Ok(true));

        // One-shot: wins once then stays disabled even for newer generations until MOD.
        assert_eq!(reg.claim(50, oneshot.key, 1, 5), Ok(true));
        assert_eq!(reg.claim(50, oneshot.key, 2, 5), Ok(false));
        assert_eq!(reg.ctl(50, linux_abi::EPOLL_CTL_MOD, oneshot), Ok(6));
        assert_eq!(reg.claim(50, oneshot.key, 1, 6), Ok(true));

        // Level-triggered: always returns true.
        assert_eq!(reg.claim(50, level.key, 1, 6), Ok(true));
        assert_eq!(reg.claim(50, level.key, 1, 6), Ok(true));
    }

    #[test]
    fn retire_cleans_up_interests_and_reverse_index() {
        let mut reg = EpollRegistry::new();
        assert_eq!(reg.create(60, None), Ok(1));
        let rec = record(1, 2, 555, 1, linux_abi::EPOLLIN, 1);
        assert_eq!(reg.ctl(60, linux_abi::EPOLL_CTL_ADD, rec), Ok(2));

        assert_eq!(reg.retire(60), Some(3));
        assert_eq!(reg.snapshot(60, 8), Err(EpollError::NotFound));
        assert_eq!(reg.claim(60, rec.key, 1, 2), Err(EpollError::NotFound));
        // Reverse index bucket was cleaned up, so purging yields no wakes and
        // never panics on a dangling epoll token.
        assert_eq!(reg.purge_object(2, 555), alloc::vec![]);
    }

    #[test]
    fn handle_create_registers_in_global_registry_and_retires_cleanly() {
        let handle = EpollHandle::create(None).expect("create epoll handle");
        let token = handle.token_id();
        let rec = record(9, 5, 9999, 1, linux_abi::EPOLLIN, 42);
        assert_eq!(epoll_ctl(token, linux_abi::EPOLL_CTL_ADD, rec), Ok(2));
        let (generation, entries) = epoll_snapshot(token, 8).expect("snapshot");
        assert_eq!(generation, 2);
        assert_eq!(entries.len(), 1);
        assert_eq!(epoll_retire(token), Some(3));
        assert_eq!(epoll_snapshot(token, 8), Err(EpollError::NotFound));
    }

    #[test]
    fn open_description_drop_retires_unreleased_instance_and_refunds_charge() {
        use kernel_mm::api::charge;
        // Charge group 63 is reserved for this test.
        let group = 63;
        charge::init_group(group, None);
        charge::set_limit(group, 4);

        let handle = EpollHandle::create(Some(group)).expect("create charged epoll");
        let token = handle.token_id();
        assert_eq!(charge::usage(group), 1);
        assert_eq!(charge::retainers(group), 1);
        assert!(epoll_snapshot(token, 8).is_ok());

        drop(handle);

        assert_eq!(epoll_snapshot(token, 8), Err(EpollError::NotFound));
        assert_eq!(charge::usage(group), 0);
        assert_eq!(charge::retainers(group), 0);
    }

    #[test]
    fn open_description_release_effects_retires_once_and_refuses_acquire_after_zero() {
        let handle = EpollHandle::create(None).expect("create epoll handle");
        let token = handle.token_id();
        let snapshot = handle.clone();
        assert!(handle.try_acquire_descriptor_reference());

        let first = snapshot.release_descriptor_reference_effects();
        assert!(!first.is_final());
        assert!(epoll_snapshot(token, 8).is_ok());

        match handle.release_descriptor_reference_effects() {
            super::LocalReleaseEffects::Final {
                wake,
                epoll_purge,
                drained,
            } => {
                assert_eq!(
                    wake,
                    Some(super::LocalWake {
                        token,
                        generation: 2,
                    })
                );
                assert_eq!(epoll_purge, None);
                assert!(drained.is_empty());
            }
            super::LocalReleaseEffects::StillOpen => panic!("final release must return Final"),
        }
        assert!(handle.is_last_reference());
        assert!(!snapshot.try_acquire_descriptor_reference());
        assert_eq!(epoll_snapshot(token, 8), Err(EpollError::NotFound));
        assert_eq!(epoll_retire(token), None);
    }

    #[test]
    fn synthetic_from_token_drop_does_not_retire_live_registry_entry() {
        let live = EpollHandle::create(None).expect("create live epoll");
        let token = live.token_id();
        let synthetic = EpollHandle::from_token(token);
        drop(synthetic);
        assert!(epoll_snapshot(token, 8).is_ok());
        assert!(live.release_descriptor_reference_effects().is_final());
        assert_eq!(epoll_snapshot(token, 8), Err(EpollError::NotFound));
    }

    fn ready_probes(reg: &mut EpollRegistry, epoll: u64) -> (u64, Vec<EpollReadyProbe>) {
        let snapshot = reg.ready_snapshot(epoll).unwrap().unwrap();
        let probes = match snapshot.probes {
            EpollProbeBatch::Empty => Vec::new(),
            EpollProbeBatch::One(probe) => alloc::vec![probe],
            EpollProbeBatch::Many(probes) => probes,
        };
        (snapshot.generation, probes)
    }

    fn subscribed_record(fd: u64, object: u64) -> EpollInterestRecord {
        record(fd, WAITSET_PROVIDER_KERNEL, object, 1, linux_abi::EPOLLIN, fd)
    }

    #[test]
    fn ready_notification_fans_out_only_to_its_live_members() {
        let mut reg = EpollRegistry::new();
        for epoll in 1..=2 {
            reg.create(epoll, None).unwrap();
            for fd in 0..2 {
                reg.ctl_with_notifications(
                    epoll, linux_abi::EPOLL_CTL_ADD, subscribed_record(fd, 11 + fd), true,
                ).unwrap();
            }
            let (generation, initial) = ready_probes(&mut reg, epoll);
            assert_eq!(initial.len(), 2);
            assert_eq!(reg.validate_ready_snapshot(epoll, generation, &initial), Ok(true));
            assert!(ready_probes(&mut reg, epoll).1.is_empty());
        }
        for _ in 0..10 { reg.notify_local_object(11); }
        for epoll in 1..=2 {
            let (_, fresh) = ready_probes(&mut reg, epoll);
            assert_eq!(fresh.len(), 1, "duplicate wakes are coalesced");
            assert_eq!(fresh[0].record.key.object_id, 11);
        }
        reg.purge_object(WAITSET_PROVIDER_KERNEL, 11);
        reg.notify_local_object(11);
        assert!(ready_probes(&mut reg, 1).1.is_empty());
        assert!(ready_probes(&mut reg, 2).1.is_empty());
    }

    #[test]
    fn stale_negative_cannot_clear_a_racing_notification_or_rebind() {
        let mut reg = EpollRegistry::new();
        reg.create(1, None).unwrap();
        let old = subscribed_record(2, 11);
        reg.ctl_with_notifications(1, linux_abi::EPOLL_CTL_ADD, old, true).unwrap();
        let (generation, observed) = ready_probes(&mut reg, 1);
        reg.notify_local_object(old.key.object_id);
        assert_eq!(reg.validate_ready_snapshot(1, generation, &observed), Ok(true));
        let (_, still_pending) = ready_probes(&mut reg, 1);
        assert_eq!(still_pending.len(), 1);
        assert_ne!(observed[0].stamp, still_pending[0].stamp);
        let changed = EpollInterestRecord { data: 99, ..old };
        reg.ctl_with_notifications(1, linux_abi::EPOLL_CTL_MOD, changed, true).unwrap();
        assert_eq!(reg.validate_ready_snapshot(1, generation, &observed), Ok(false));
        assert_eq!(ready_probes(&mut reg, 1).1[0].record.data, 99);
    }

    #[test]
    fn ready_local_set_rotates_and_mixed_registration_forces_fallback() {
        let mut reg = EpollRegistry::new();
        reg.create(1, None).unwrap();
        let left = subscribed_record(0, 11);
        let right = subscribed_record(1, 12);
        reg.ctl_with_notifications(1, linux_abi::EPOLL_CTL_ADD, left, true).unwrap();
        reg.ctl_with_notifications(1, linux_abi::EPOLL_CTL_ADD, right, true).unwrap();
        assert_eq!(ready_probes(&mut reg, 1).1[0].record, left);
        assert_eq!(reg.snapshot(1, 1).unwrap().1[0].0, right);
        assert_eq!(ready_probes(&mut reg, 1).1[0].record, left);
        assert_eq!(ready_probes(&mut reg, 1).1[0].record, right);
        let slow = record(2, WAITSET_PROVIDER_KERNEL, 13, 1, linux_abi::EPOLLONESHOT, 2);
        reg.ctl(1, linux_abi::EPOLL_CTL_ADD, slow).unwrap();
        assert!(reg.ready_snapshot(1).unwrap().is_none());
        reg.ctl(1, linux_abi::EPOLL_CTL_DEL, slow).unwrap();
        assert_eq!(ready_probes(&mut reg, 1).1.len(), 2);
    }

    #[test]
    fn optional_notification_capacity_preserves_baseline_add_and_mod() {
        use kernel_mm::api::charge;
        // Private charge group for the notified-interest storage test.
        let group = 57;
        charge::init_group(group, None);
        charge::set_limit(group, 2);
        let mut reg = EpollRegistry::new();
        reg.create(1, Some(group)).unwrap();
        let item = subscribed_record(0, 11);
        reg.ctl_with_notifications(1, linux_abi::EPOLL_CTL_ADD, item, true).unwrap();
        assert!(reg.ready_snapshot(1).unwrap().is_none());
        assert_eq!(charge::usage(group), 2);
        let rearmed = EpollInterestRecord { data: 77, ..item };
        reg.ctl_with_notifications(1, linux_abi::EPOLL_CTL_MOD, rearmed, true).unwrap();
        assert!(reg.ready_snapshot(1).unwrap().is_none());
        assert_eq!(reg.snapshot(1, 1).unwrap().1[0].0, rearmed);
        assert_eq!(charge::usage(group), 2);
        charge::set_limit(group, 3);
        reg.ctl_with_notifications(1, linux_abi::EPOLL_CTL_MOD, rearmed, true).unwrap();
        assert_eq!(charge::usage(group), 3);
        assert_eq!(ready_probes(&mut reg, 1).1[0].record, rearmed);
        for fd in 1..=16 {
            reg.ctl_with_notifications(1, linux_abi::EPOLL_CTL_ADD, subscribed_record(fd, fd + 11), true).unwrap();
        }
        assert_eq!(reg.snapshot(1, 17).unwrap().1.len(), 17);
        assert!(reg.ready_snapshot(1).unwrap().is_none());
        assert_eq!(charge::usage(group), 3);
        for fd in 1..=16 {
            reg.ctl(1, linux_abi::EPOLL_CTL_DEL, subscribed_record(fd, fd + 11)).unwrap();
        }
        reg.ctl(1, linux_abi::EPOLL_CTL_DEL, item).unwrap();
        assert_eq!(charge::usage(group), 1);
        assert!(reg.retire(1).is_some());
        assert_eq!(charge::usage(group), 0);
    }

    #[test]
    fn epoll_instance_and_interest_pages_are_charged_and_refunded_exactly_once() {
        use kernel_mm::api::charge;
        // Charge group 56 is reserved for this test.
        let g = 56;
        charge::init_group(g, None);
        charge::set_limit(g, 3);
        let mut reg = EpollRegistry::new();
        assert_eq!(reg.create(1, Some(g)), Ok(1));
        assert_eq!(charge::usage(g), 1);
        assert_eq!(reg.create(2, Some(g)), Ok(1));
        assert_eq!(charge::usage(g), 2);
        // 16 interests fit the object's first interest page: 1 + 1 = 2 pages.
        for fd in 0..16 {
            reg.ctl(1, linux_abi::EPOLL_CTL_ADD, record(fd, 1, fd + 1, 1, linux_abi::EPOLLIN, 0))
                .unwrap();
        }
        assert_eq!(charge::usage(g), 3);
        // The 17th needs a second interest page: refused, nothing changes.
        assert_eq!(
            reg.ctl(1, linux_abi::EPOLL_CTL_ADD, record(16, 1, 17, 1, linux_abi::EPOLLIN, 0)),
            Err(EpollError::Capacity)
        );
        assert_eq!(charge::usage(g), 3);
        assert_eq!(reg.create(3, Some(g)), Err(EpollError::Capacity));
        assert_eq!(charge::usage(g), 3);
        // DEL shrinks; purge shrinks; retire refunds the rest exactly once.
        reg.ctl(1, linux_abi::EPOLL_CTL_DEL, record(0, 1, 1, 0, 0, 0)).unwrap();
        assert_eq!(charge::usage(g), 3);
        reg.purge_object(1, 2);
        reg.purge_object(1, 3);
        reg.purge_object(1, 4);
        reg.purge_object(1, 5);
        reg.purge_object(1, 6);
        reg.purge_object(1, 7);
        reg.purge_object(1, 8);
        reg.purge_object(1, 9);
        reg.purge_object(1, 10);
        reg.purge_object(1, 11);
        reg.purge_object(1, 12);
        reg.purge_object(1, 13);
        reg.purge_object(1, 14);
        reg.purge_object(1, 15);
        reg.purge_object(1, 16);
        assert_eq!(charge::usage(g), 2, "empty interest set keeps only the object page");
        assert!(reg.retire(1).is_some());
        assert_eq!(charge::usage(g), 1);
        assert!(reg.retire(1).is_none());
        assert_eq!(charge::usage(g), 1, "double retire refunds nothing");
        assert!(reg.retire(2).is_some());
        assert_eq!(charge::usage(g), 0);
        assert_eq!(charge::retainers(g), 0);
    }
}
