//! Shuttle proofs for `kernel/ps/src/multitask/scheduler/reaper/retired_map.rs`.
//!
//! Production serializes the updates of one slot (the row's cleanup lock) while
//! siblings in the same leaf or summary word race freely, so each model gives
//! every slot at most one updating thread. Every operation is SeqCst, so
//! shuttle's sequentially consistent schedules cover the protocol.

use crate::shuttle_src::ps_reaper_retired_map::RetiredMap;
use shuttle::sync::Arc;
use shuttle::thread;

// Two L0 words (root bits 0 and 1): leaf index 64 is the first of the second one.
type Map = RetiredMap<65, 2>;

fn new_map() -> Arc<Map> {
    Arc::new(Map::new())
}

fn reachable(map: &Map) -> Vec<usize> {
    map.snapshot().collect()
}

#[test]
fn retired_map_sibling_set_survives_a_racing_clear_of_the_last_other_bit() {
    crate::ring3_concurrency::shuttle_run(|| {
        let map = new_map();
        map.set(1, true);
        let clear = {
            let map = map.clone();
            thread::spawn(move || map.set(1, false))
        };
        map.set(0, true);
        clear.join().unwrap();
        assert_eq!(reachable(&map), vec![0]);
    });
}

#[test]
fn retired_map_set_survives_a_racing_clear_in_a_sibling_leaf_word() {
    crate::ring3_concurrency::shuttle_run(|| {
        let map = new_map();
        // Slot 0 is the only candidate of leaf word 0; slot 64 lives in leaf word 1
        // under the same L0 word and the same root bit.
        map.set(0, true);
        let clear = {
            let map = map.clone();
            thread::spawn(move || map.set(0, false))
        };
        map.set(64, true);
        clear.join().unwrap();
        assert_eq!(reachable(&map), vec![64]);
    });
}

#[test]
fn retired_map_quiescent_iteration_is_exactly_the_set_slots_in_order() {
    crate::ring3_concurrency::shuttle_run(|| {
        let map = new_map();
        map.set(3, true);
        map.set(4096, true);
        let first = {
            let map = map.clone();
            thread::spawn(move || {
                map.set(3, false);
                map.set(5, true);
            })
        };
        let second = {
            let map = map.clone();
            thread::spawn(move || {
                map.set(4096, false);
                map.set(4100, true);
            })
        };
        map.set(70, true);
        first.join().unwrap();
        second.join().unwrap();
        assert_eq!(reachable(&map), vec![5, 70, 4100]);
    });
}
