//! Run the production lane and policy on two host threads. The fake registry
//! mirrors CREATE's file-only EEXIST check, including unsealed objects.
use super::*;
use std::sync::{Condvar, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Default)]
struct Registry {
    fake: Fake,
    live: BTreeMap<u64, u64>,
    custody: Custody,
    seal_order: Vec<u64>,
    endpoints: Vec<u64>,
    alias: bool,
    duplicate_builds: usize,
    delay_lead: bool,
    fail_lead: Option<i64>,
    retry_lead: bool,
}

struct Pair {
    state: Mutex<Registry>,
    sealed: Condvar,
}

struct Peer<'a> {
    pair: &'a Pair,
    helper: bool,
}

impl WarmHost for Peer<'_> {
    fn read(&mut self, path: &str, offset: u64, out: &mut [u8]) -> Result<ReadChunk, i32> {
        let mut state = self.pair.state.lock().unwrap();
        if state.retry_lead && self.helper && offset > 0 {
            state.retry_lead = false;
            return Err(11);
        }
        let mut read = state.fake.read(path, offset, out)?;
        read.identity.object = match path {
            "/lib/a.so" => 1,
            "/lib/b.so" if state.alias => 1,
            "/lib/b.so" => 2,
            _ => 3,
        };
        Ok(read)
    }

    fn create(&mut self, id: LibraryIdentityWire) -> Result<u64, i64> {
        let mut state = self.pair.state.lock().unwrap();
        if let Some(&object) = state.live.get(&id.file.object) {
            if !state.fake.objects[&object].1 {
                state.duplicate_builds += 1;
            }
            return Err(EEXIST);
        }
        let object = state.fake.create(id)?;
        state.live.insert(id.file.object, object);
        Ok(object)
    }

    fn supply(&mut self, object: u64, page: u64, bytes: &[u8]) -> Result<(), i64> {
        let mut state = self.pair.state.lock().unwrap();
        if state.delay_lead && object == 1 && page == 0 {
            // Force the second seal before the first supply. A serial or
            // lock-held implementation fails instead of wedging the test.
            let (guard, timeout) = self
                .pair
                .sealed
                .wait_timeout_while(state, Duration::from_secs(2), |state| {
                    state.seal_order.is_empty()
                })
                .unwrap();
            if timeout.timed_out() {
                return Err(-110);
            }
            state = guard;
        }
        if object == 1 {
            if let Some(errno) = state.fail_lead {
                return Err(errno);
            }
        }
        state.fake.supply(object, page, bytes)
    }

    fn seal(&mut self, object: u64) -> Result<(), i64> {
        let mut state = self.pair.state.lock().unwrap();
        state.fake.seal(object)?;
        state.seal_order.push(object);
        self.pair.sealed.notify_all();
        Ok(())
    }

    fn retire(&mut self, object: u64) {
        let mut state = self.pair.state.lock().unwrap();
        assert!(!state.fake.objects[&object].2);
        state.live.retain(|_, handle| *handle != object);
        state.fake.retire(object);
    }
}

fn run_pair(state: Registry, attempts: u64) -> (Registry, Vec<Result<WarmReport, WarmError>>) {
    let pair = Pair {
        state: Mutex::new(state),
        sealed: Condvar::new(),
    };
    let lane = WarmLane::new();
    let mut custody = Custody::new();
    let results = thread::scope(|threads| {
        threads.spawn(|| {
            let mut peer = Peer {
                pair: &pair,
                helper: true,
            };
            lane.serve(Some(&mut peer), &mut [0; PAGE], |peer, endpoint| {
                peer.pair.state.lock().unwrap().endpoints.push(endpoint);
            });
        });
        let mut helper = lane.connect().unwrap();
        assert!(lane.connect().is_none(), "only one coordinator can submit");
        let mut owner = Peer {
            pair: &pair,
            helper: false,
        };
        let mut manifest = std::vec![0; MAX_MANIFEST_BYTES];
        (1..=attempts)
            .map(|endpoint| {
                warm(
                    &mut owner,
                    &mut manifest,
                    &mut [0; PAGE],
                    &mut custody,
                    Some((&mut helper, endpoint)),
                )
            })
            .collect()
    });
    let mut state = pair.state.into_inner().unwrap();
    state.custody = custody;
    (state, results)
}

fn three_rows() -> Registry {
    Registry {
        fake: host_with(&[
            ("/lib/a.so", pattern(PAGE + 7, 1)),
            ("/lib/b.so", pattern(PAGE + 7, 2)),
            ("/lib/c.so", pattern(3, 3)),
        ]),
        delay_lead: true,
        ..Registry::default()
    }
}

#[test]
fn overlapping_streams_keep_manifest_rank_and_one_reclaim_owner() {
    let (state, results) = run_pair(three_rows(), 1);
    assert_eq!(results[0].unwrap().sealed, 3);
    assert_eq!(state.seal_order, [2, 1, 3]);
    assert_eq!(state.custody.records(), [(0, 1, 2), (1, 2, 2), (2, 3, 1)]);
    let mut victims = [0; 3];
    assert_eq!(state.custody.plan(5, &mut victims), (3, 5));
    assert_eq!(victims, [3, 2, 1]);
}

#[test]
fn alias_waits_for_the_first_seal_or_retirement_even_with_different_hashes() {
    for corrupt in [false, true] {
        let data = pattern(PAGE * 3, 1);
        let first = if corrupt {
            pattern(data.len(), 7)
        } else {
            data.clone()
        };
        let mut fake = host_with(&[("/lib/a.so", first), ("/lib/b.so", data.clone())]);
        fake.files.get_mut("/lib/a.so").unwrap().0 = data;
        let (state, results) = run_pair(
            Registry {
                fake,
                alias: true,
                ..Registry::default()
            },
            1,
        );
        let report = results[0].unwrap();
        assert_eq!(state.duplicate_builds, 0);
        assert_eq!(report.sealed, 1);
        if corrupt {
            assert_eq!((report.present, report.refused), (0, 1));
            assert!(state.fake.objects[&1].2);
            assert_eq!(state.custody.records(), [(1, 2, 3)]);
        } else {
            assert_eq!((report.present, report.refused), (1, 0));
            assert_eq!(state.custody.records(), [(0, 1, 3)]);
        }
    }
}

#[test]
fn retry_drains_both_results_and_rebinds_without_duplicate_publication() {
    let (state, results) = run_pair(
        Registry {
            retry_lead: true,
            ..three_rows()
        },
        2,
    );
    assert_eq!(results[0], Err(WarmError::Host(11)));
    let report = results[1].unwrap();
    assert_eq!((report.sealed, report.present), (2, 1));
    assert_eq!(state.endpoints, [1, 2]);
    assert!(state.fake.objects[&1].2);
    assert_eq!(state.custody.records(), [(1, 2, 2), (0, 3, 2), (2, 4, 1)]);
    assert_eq!(state.custody.objects(), 3);
}

#[test]
fn budget_stop_collects_the_already_sealed_peer_without_starting_a_third_row() {
    let (state, results) = run_pair(
        Registry {
            fail_lead: Some(ENOMEM),
            ..three_rows()
        },
        1,
    );
    let report = results[0].unwrap();
    assert!(report.budget_exhausted);
    assert_eq!((report.sealed, report.refused), (1, 1));
    assert_eq!(state.fake.objects.len(), 2);
    assert!(state.fake.objects[&1].2);
    assert_eq!(state.custody.records(), [(1, 2, 2)]);
}

#[test]
fn successive_jobs_cannot_collect_a_previous_result() {
    let (state, results) = run_pair(three_rows(), 64);
    assert_eq!(results[0].unwrap().sealed, 3);
    for report in &results[1..] {
        assert_eq!(
            report.unwrap(),
            WarmReport {
                present: 3,
                ..WarmReport::default()
            }
        );
    }
    assert!(state.endpoints.iter().copied().eq(1..=64));
    assert_eq!(state.custody.objects(), 3);
    assert_eq!(state.fake.objects.len(), 3);
}

#[test]
fn unavailable_helper_releases_startup_for_serial_warming() {
    let lane = WarmLane::new();
    lane.serve::<Fake>(None, &mut [0; PAGE], |_, _| unreachable!());
    assert!(lane.connect().is_none());
}
