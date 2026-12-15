//! Exhaustive operation-sequence tests of `libs/storage-fat/src/map_registry.rs`
//! (the per-file read-map revocation registry) against an independent model
//! written from the module contract: a registration is current exactly until
//! a write overlapping any of its dependency spans, its own replacement or
//! removal, or eviction of the oldest registration; a generation is never
//! reused. The entry cap is lowered to 2 by a registered rule so eviction is
//! reachable; the byte cap is not reachable at this size.

use crate::lane_r3::kv::svc_map_registry::{normalize, MapRegistry, Span};
use crate::lane_r3::kv::svc_storage_file_io::RangeError;
use std::collections::BTreeMap;
use std::vec;
use std::vec::Vec;

const OBJECTS: [u64; 3] = [1, 2, 3];

fn dep_sets() -> [Vec<Span>; 3] {
    [vec![(0, 2)], vec![(4, 6)], vec![(1, 3), (5, 7)]]
}

#[derive(Clone, Copy, Debug)]
enum Op {
    /// Plan and register `deps[set]` for `object` under the expected generation.
    Admit(usize, usize),
    /// The same with a generation one behind the expected one.
    AdmitStale(usize, usize),
    Revoke(u64, u64),
    Remove(usize),
    Clear,
    /// Consumes a generation, as `FatDisk` does for the device's immutable one.
    Allocate,
}

fn ops() -> Vec<Op> {
    let mut out = Vec::new();
    for object in 0..OBJECTS.len() {
        for set in 0..3 {
            out.push(Op::Admit(object, set));
            out.push(Op::AdmitStale(object, set));
        }
        out.push(Op::Remove(object));
    }
    for (start, end) in [(0, 1), (2, 4), (5, 6), (0, 8), (3, 3), (6, 2)] {
        out.push(Op::Revoke(start, end));
    }
    out.push(Op::Clear);
    out.push(Op::Allocate);
    out
}

struct Model {
    next: u64,
    entries: BTreeMap<u64, (u64, Vec<Span>)>,
}

impl Model {
    fn overlaps(deps: &[Span], start: u64, end: u64) -> bool {
        start < end && deps.iter().any(|&(a, b)| a < end && b > start)
    }

    fn expected(&self, object: u64) -> u64 {
        self.entries.get(&object).map_or(self.next, |entry| entry.0)
    }

    fn evict_oldest(&mut self) {
        let oldest = self.entries.iter().min_by_key(|(_, entry)| entry.0).map(|(object, _)| *object);
        if let Some(object) = oldest {
            self.entries.remove(&object);
        }
    }

    /// Mirrors the contract of `admit`; returns the expected result.
    fn admit(&mut self, object: u64, generation: u64, deps: Vec<Span>) -> Result<(), RangeError> {
        if let Some(entry) = self.entries.get(&object) {
            if entry.0 == generation && entry.1 == deps {
                return Ok(());
            }
            self.entries.remove(&object);
            return Err(RangeError::Stale);
        }
        if generation != self.next {
            return Err(RangeError::Stale);
        }
        while self.entries.len() >= 2 {
            self.evict_oldest();
        }
        self.next = generation + 1;
        self.entries.insert(object, (generation, deps));
        Ok(())
    }
}

fn apply(registry: &mut MapRegistry, model: &mut Model, op: Op, history: &mut Vec<(u64, u64)>) {
    let sets = dep_sets();
    match op {
        Op::Admit(object, set) => {
            let object = OBJECTS[object];
            let generation = registry.expected_generation(object);
            assert_eq!(generation, model.expected(object), "{op:?}");
            let got = registry.admit(object, generation, sets[set].clone());
            let want = model.admit(object, generation, sets[set].clone());
            assert_eq!(got, want, "{op:?}");
            history.push((object, generation));
        }
        Op::AdmitStale(object, set) => {
            let object = OBJECTS[object];
            let generation = registry.expected_generation(object).wrapping_sub(1);
            let got = registry.admit(object, generation, sets[set].clone());
            let want = model.admit(object, generation, sets[set].clone());
            assert_eq!(got, want, "{op:?}");
        }
        Op::Revoke(start, end) => {
            let mut revoked = Vec::new();
            registry.revoke_into(start, end, Some(&mut revoked));
            let mut want: Vec<(u64, u64)> = Vec::new();
            model.entries.retain(|&object, entry| {
                let hit = Model::overlaps(&entry.1, start, end);
                if hit {
                    want.push((object, entry.0));
                }
                !hit
            });
            revoked.sort();
            want.sort();
            assert_eq!(revoked, want, "{op:?}: exactly the overlapping registrations are revoked");
        }
        Op::Remove(object) => {
            let object = OBJECTS[object];
            let got = registry.remove_object(object);
            let want = model.entries.remove(&object).map(|entry| entry.0);
            assert_eq!(got, want, "{op:?}");
        }
        Op::Clear => {
            let mut removed = Vec::new();
            registry.clear_into(Some(&mut removed));
            let mut want: Vec<(u64, u64)> = model.entries.iter().map(|(&o, e)| (o, e.0)).collect();
            model.entries.clear();
            removed.sort();
            want.sort();
            assert_eq!(removed, want, "{op:?}");
        }
        Op::Allocate => {
            let got = registry.allocate_generation();
            assert_eq!(got, model.next, "{op:?}");
            model.next += 1;
        }
    }
    // Observable state: every generation ever handed out is current exactly
    // when the model still holds it, and the next one is never one in use.
    assert_eq!(registry.is_empty(), model.entries.is_empty());
    for &object in &OBJECTS {
        assert_eq!(registry.expected_generation(object), model.expected(object));
        for generation in 0..=model.next + 1 {
            let current = model.entries.get(&object).is_some_and(|entry| entry.0 == generation);
            assert_eq!(registry.is_current(object, generation), current, "{op:?} object={object} generation={generation}");
        }
    }
    assert!(model.entries.values().all(|entry| entry.0 < model.next), "a live generation is never the next one");
    assert!(history.iter().all(|&(_, generation)| generation < model.next));
}

fn walk(depth: usize, registry_template: &dyn Fn() -> (MapRegistry, Model), prefix: &mut Vec<Op>, count: &mut u64) {
    // Replay each full sequence on fresh state: the registry is not Clone.
    let (mut registry, mut model) = registry_template();
    let mut history = Vec::new();
    for &op in prefix.iter() {
        apply(&mut registry, &mut model, op, &mut history);
    }
    *count += 1;
    if depth == 0 {
        return;
    }
    for op in ops() {
        prefix.push(op);
        walk(depth - 1, registry_template, prefix, count);
        prefix.pop();
    }
}

#[test]
fn registry_follows_the_revocation_model_for_every_short_operation_sequence() {
    let mut count = 0;
    walk(
        4,
        &|| (MapRegistry::new(), Model { next: 1, entries: BTreeMap::new() }),
        &mut Vec::new(),
        &mut count,
    );
    // Every prefix of length 0..=4 is replayed once.
    let n = ops().len() as u64;
    assert_eq!(count, 1 + n + n.pow(2) + n.pow(3) + n.pow(4));
}

/// `normalize` sorts, drops empties and merges overlapping or touching spans,
/// so the registry's binary search sees disjoint ascending spans. Compared
/// with a point-set oracle over every 0..=3 span multiset on a 0..5 device.
#[test]
fn normalize_yields_the_sorted_disjoint_cover_of_every_small_span_set() {
    let mut spans: Vec<Span> = Vec::new();
    for start in 0..=5u64 {
        for end in 0..=5u64 {
            spans.push((start, end));
        }
    }
    let mut checked = 0;
    let mut check = |input: Vec<Span>| {
        let mut points = [false; 5];
        for &(a, b) in &input {
            for point in a..b.min(5) {
                points[point as usize] = true;
            }
        }
        let mut output = input.clone();
        normalize(&mut output);
        assert!(output.iter().all(|&(a, b)| a < b), "{input:?} -> {output:?}: no empty span");
        assert!(output.windows(2).all(|pair| pair[0].1 < pair[1].0), "{input:?} -> {output:?}: ascending, disjoint, not touching");
        let mut cover = [false; 5];
        for &(a, b) in &output {
            for point in a..b {
                cover[point as usize] = true;
            }
        }
        assert_eq!(cover, points, "{input:?} -> {output:?}: same points");
        checked += 1;
    };
    check(Vec::new());
    for &a in &spans {
        check(vec![a]);
        for &b in &spans {
            check(vec![a, b]);
            for &c in &spans {
                check(vec![a, b, c]);
            }
        }
    }
    assert_eq!(checked, 1 + 36 + 36 * 36 + 36 * 36 * 36);
}

/// `FileReadMap::push` over every file length 0..=4, device size 0..=4 and
/// every two-push sequence (steps 0..=5; hole, unwritten, data at every device
/// offset 0..=5): ranges stay contiguous from 0, `covered` never passes the
/// file, data ranges never leave the device, a refused push changes nothing
/// and `finish` succeeds exactly when the file is covered. Adjacent ranges
/// merge only when both device and file offsets continue.
#[test]
fn read_map_pushes_tile_the_file_without_overflow_for_every_small_layout() {
    use crate::lane_r3::kv::svc_storage_file_io::{FileIdentity, FileReadMap, RangeKind};
    let id = FileIdentity { volume: 1, object: 1, generation: 1 };
    let mut kinds = vec![RangeKind::Hole, RangeKind::Unwritten];
    for offset in 0..=5u64 {
        kinds.push(RangeKind::Data { device_offset: offset });
    }
    let mut runs = 0u32;
    for len in 0..=4u64 {
        for device in 0..=4u64 {
            for step1 in 0..=5u64 {
                for k1 in &kinds {
                    for step2 in 0..=5u64 {
                        for k2 in &kinds {
                            let mut map = FileReadMap::new(id, len, device, 16 * 32).unwrap();
                            let mut covered = 0u64;
                            for (step, kind) in [(step1, *k1), (step2, *k2)] {
                                let before = map.ranges().to_vec();
                                let fits = step != 0
                                    && covered + step <= len
                                    && match kind {
                                        RangeKind::Data { device_offset } => device_offset + step <= device,
                                        _ => true,
                                    };
                                match map.push(step, kind) {
                                    Ok(()) => {
                                        assert!(fits, "accepted an invalid push");
                                        covered += step;
                                    }
                                    Err(_) => {
                                        assert!(!fits, "refused a valid push");
                                        assert_eq!(map.ranges(), &before[..], "a refusal changes nothing");
                                    }
                                }
                            }
                            let mut offset = 0;
                            for range in map.ranges() {
                                assert_eq!(range.offset, offset);
                                assert!(range.len != 0);
                                offset += range.len;
                                if let RangeKind::Data { device_offset } = range.kind {
                                    assert!(device_offset + range.len <= device);
                                }
                            }
                            assert_eq!(offset, covered);
                            assert_eq!(map.finish().is_ok(), covered == len);
                            runs += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(runs, 5 * 5 * 6 * 8 * 6 * 8);
}
