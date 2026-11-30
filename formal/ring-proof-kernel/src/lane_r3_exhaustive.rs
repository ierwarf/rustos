//! Exhaustive-enumeration tests of lane_r3.
//!
//! Each test enumerates every input of a small domain through the shipped file
//! (`crate::lane_r3::kv::<source>`) and compares it with an independent oracle
//! written from the owner contract, never from the algorithm under test.

use crate::lane_r3::kv::r3_lru::LruCache;
use crate::lane_r3::kv::r3_path_normalize::{normalize_absolute_path, SymlinkComponents};
use crate::lane_r3::kv::r3_snapshot_budget::{snapshot_reservation_bytes, SnapshotBudget};
use crate::lane_r3::kv::r3_snapshot_geometry::RingGeometry;
use crate::lane_r3::kv::{EINVAL, ENAMETOOLONG};
use rustos_user_abi::syscall::VFS_IPC_PATH_CAPACITY;
use std::string::{String, ToString};
use std::vec;
use std::vec::Vec;

/// Every path of up to `depth` components drawn from `alphabet`, with and
/// without a leading slash.
fn paths(alphabet: &[&str], depth: usize) -> Vec<String> {
    let mut parts: Vec<Vec<&str>> = vec![vec![]];
    let mut frontier: Vec<Vec<&str>> = vec![vec![]];
    for _ in 0..depth {
        let mut next = Vec::new();
        for prefix in &frontier {
            for part in alphabet {
                let mut extended = prefix.clone();
                extended.push(part);
                next.push(extended);
            }
        }
        parts.extend(next.iter().cloned());
        frontier = next;
    }
    let mut out = Vec::new();
    for list in parts {
        let joined = list.join("/");
        out.push(joined.clone());
        out.push(std::format!("/{joined}"));
    }
    out
}

fn nonempty_components(path: &str) -> Vec<String> {
    path.split('/').filter(|c| !c.is_empty()).map(|c| c.to_string()).collect()
}

/// The owner contract of `normalize_absolute_path`, as a stack machine.
fn oracle_normalize(base: &str, path: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    let sources: Vec<&str> =
        if path.starts_with('/') { vec![path] } else { vec![base, path] };
    for source in sources {
        for component in source.split('/') {
            match component {
                "" | "." => {}
                ".." => {
                    stack.pop();
                }
                other => stack.push(other),
            }
        }
    }
    std::format!("/{}", stack.join("/"))
}

/// Normalization equals the stack-machine oracle for every base and path of up
/// to four components over {empty, `.`, `..`, two names}; the result is clean
/// (no empty, `.` or `..` component, no trailing slash), cannot climb above
/// `/`, ignores the base for an absolute path, and is a fixed point.
#[test]
fn path_normalization_matches_the_stack_oracle_never_escapes_and_is_idempotent() {
    let alphabet = ["", ".", "..", "a", "bc"];
    let inputs = paths(&alphabet, 4);
    let bases = paths(&alphabet, 3);
    let mut checked = 0u64;
    for base in &bases {
        for path in &inputs {
            let got = normalize_absolute_path(base, path).expect("short paths fit");
            assert_eq!(got, oracle_normalize(base, path), "base {base:?} path {path:?}");
            assert!(got.starts_with('/'));
            assert!(got == "/" || !got.ends_with('/'), "trailing slash in {got:?}");
            for component in got.split('/').skip(1).filter(|_| got != "/") {
                assert!(!component.is_empty() && component != "." && component != "..", "{got:?}");
            }
            assert_eq!(normalize_absolute_path("/anywhere", &got).as_deref(), Ok(got.as_str()));
            assert_eq!(normalize_absolute_path(&got, &got).as_deref(), Ok(got.as_str()));
            if path.starts_with('/') {
                assert_eq!(normalize_absolute_path("/other/base", path).unwrap(), got);
            }
            checked += 1;
        }
    }
    assert!(checked > 450_000, "the enumeration shrank: {checked}");
}

/// A `..` flood from any base stays at `/`; NUL and backslash are refused
/// wherever they sit, so no spelling smuggles a `..` past the component split.
#[test]
fn path_normalization_refuses_nul_and_backslash_and_cannot_climb_above_root() {
    for base in paths(&["a", ".."], 3) {
        let flood = normalize_absolute_path(&base, &"../".repeat(8)).unwrap();
        assert_eq!(flood, "/", "base {base:?}");
    }
    for bad in ['\0', '\\'] {
        for position in 0..4 {
            let mut path = std::string::String::from("a/b/c");
            path.insert(position, bad);
            assert_eq!(normalize_absolute_path("/", &path), Err(EINVAL), "{path:?}");
            assert_eq!(normalize_absolute_path("/", &std::format!("/{path}")), Err(EINVAL));
        }
    }
}

/// The capacity is exact in both the verbatim fast path and the rebuilt path:
/// a result of `VFS_IPC_PATH_CAPACITY` bytes is accepted, one more byte is
/// `ENAMETOOLONG`, and a long intermediate that normalizes short is accepted.
#[test]
fn path_normalization_capacity_is_exact_on_both_paths() {
    let cap = VFS_IPC_PATH_CAPACITY;
    let clean = |len: usize| {
        let mut p = String::from("/");
        while p.len() < len {
            p.push(if p.len() % 2 == 1 { 'a' } else { '/' });
        }
        p.truncate(len);
        if p.ends_with('/') {
            p.pop();
            p.push('z');
        }
        p
    };
    for len in cap - 3..=cap + 3 {
        let path = clean(len);
        assert_eq!(path.len(), len);
        let fast = normalize_absolute_path("/", &path);
        let rebuilt = normalize_absolute_path("/", &std::format!("//{path}"));
        if len <= cap {
            assert_eq!(fast.as_deref(), Ok(path.as_str()), "fast path at {len}");
            assert_eq!(rebuilt.as_deref(), Ok(path.as_str()), "rebuilt path at {len}");
        } else {
            assert_eq!(fast, Err(ENAMETOOLONG), "fast path at {len}");
            assert_eq!(rebuilt, Err(ENAMETOOLONG), "rebuilt path at {len}");
        }
    }
    let long = "a".repeat(cap * 3);
    assert_eq!(normalize_absolute_path("/", &std::format!("{long}/../b")).as_deref(), Ok("/b"));
    assert_eq!(normalize_absolute_path(&std::format!("/{long}"), "../c").as_deref(), Ok("/c"));
}

/// `SymlinkComponents` yields exactly the non-empty components of the path in
/// order, and `prepend_target` splices the target's components before the
/// still-unresolved suffix, at every position, one and two levels deep.
#[test]
fn symlink_components_yield_the_oracle_sequence_through_nested_targets() {
    let alphabet = ["", ".", "..", "a", "bc"];
    let all = paths(&alphabet, 3);
    let targets = paths(&["", "x", ".."], 2);
    let drain = |c: &mut SymlinkComponents| {
        let mut out = Vec::new();
        while let Some(component) = c.next_component() {
            out.push(component.to_string());
        }
        out
    };
    for path in &all {
        let expected = nonempty_components(path);
        let mut plain = SymlinkComponents::new(path);
        assert_eq!(plain.is_empty(), expected.is_empty(), "{path:?}");
        assert_eq!(drain(&mut plain), expected, "{path:?}");
        assert!(plain.is_empty());
        for taken in 0..=expected.len() {
            for target in &targets {
                let mut walker = SymlinkComponents::new(path);
                let mut seen: Vec<String> =
                    (0..taken).map(|_| walker.next_component().unwrap().to_string()).collect();
                walker.prepend_target(target.clone());
                let mut want: Vec<String> = nonempty_components(target);
                want.extend(expected[taken..].iter().cloned());
                assert_eq!(walker.is_empty(), want.is_empty(), "{path:?} after {taken} + {target:?}");
                // A second level: splice again after one more component.
                for second in targets.iter().take(4) {
                    let mut nested = SymlinkComponents::new(path);
                    for _ in 0..taken {
                        nested.next_component();
                    }
                    nested.prepend_target(target.clone());
                    let mut seen2: Vec<String> = Vec::new();
                    if let Some(first) = nested.next_component() {
                        seen2.push(first.to_string());
                    }
                    nested.prepend_target(second.clone());
                    let mut want2: Vec<String> = seen2.clone();
                    // Sequence = what was yielded, then second's components, then the rest.
                    let rest: Vec<String> = want.iter().skip(seen2.len()).cloned().collect();
                    want2.extend(nonempty_components(second));
                    want2.extend(rest);
                    seen2.extend(drain(&mut nested));
                    assert_eq!(seen2, want2, "{path:?} {taken} {target:?} {second:?}");
                }
                seen.extend(drain(&mut walker));
                let mut full: Vec<String> = expected[..taken].to_vec();
                full.extend(want);
                assert_eq!(seen, full, "{path:?} after {taken} + {target:?}");
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Insert(u8, usize),
    Get(u8),
    Remove(u8),
    Pop,
}

/// Every operation sequence of length 5 over three keys, weights 0..=2 and
/// every (entry, weight) cap pair, against a recency-list model: the resident
/// set, its total weight and the recency order always match, the caps are
/// never exceeded, every eviction list is exact, and a refused insert leaves no
/// stale predecessor.
#[test]
fn lru_cache_matches_a_recency_list_model_and_never_exceeds_its_caps() {
    let mut ops = vec![Op::Pop];
    for key in 0..3u8 {
        ops.push(Op::Get(key));
        ops.push(Op::Remove(key));
        for weight in 0..=2usize {
            ops.push(Op::Insert(key, weight));
        }
    }
    let mut sequences: Vec<Vec<usize>> = vec![vec![]];
    for _ in 0..5 {
        let mut next = Vec::new();
        for seq in &sequences {
            for op in 0..ops.len() {
                let mut extended = seq.clone();
                extended.push(op);
                next.push(extended);
            }
        }
        sequences = next;
    }
    let mut runs = 0u64;
    for (max_entries, max_weight) in [(1usize, 1usize), (2, 2), (2, 3), (3, 4), (0, 2), (3, 1)] {
        for seq in &sequences {
            // Model: front = least recently used.
            let mut model: Vec<(u8, usize)> = Vec::new();
            let mut cache: LruCache<u8, usize> = LruCache::new(max_entries, max_weight);
            for &index in seq {
                match ops[index] {
                    Op::Get(key) => {
                        let hit = cache.get(&key).copied();
                        let position = model.iter().position(|(k, _)| *k == key);
                        assert_eq!(hit.is_some(), position.is_some());
                        if let Some(position) = position {
                            let entry = model.remove(position);
                            assert_eq!(hit, Some(entry.1));
                            model.push(entry);
                        }
                    }
                    Op::Remove(key) => {
                        let removed = cache.remove(&key);
                        let position = model.iter().position(|(k, _)| *k == key);
                        assert_eq!(removed, position.map(|p| model.remove(p).1));
                    }
                    Op::Pop => {
                        let popped = cache.pop_lru();
                        let want = if model.is_empty() { None } else { Some(model.remove(0)) };
                        assert_eq!(popped, want);
                    }
                    Op::Insert(key, weight) => {
                        let mut evicted = Vec::new();
                        let result = cache.insert_with(key, weight, weight, |k, v| evicted.push((k, v)));
                        let position = model.iter().position(|(k, _)| *k == key);
                        let replaced = position.map(|p| model.remove(p));
                        let mut want_evicted = Vec::new();
                        if weight > max_weight || max_entries == 0 {
                            assert_eq!(result, Err(weight));
                            if let Some(old) = replaced {
                                want_evicted.push(old);
                            }
                        } else {
                            while model.len() >= max_entries
                                || model.iter().map(|e| e.1).sum::<usize>() + weight > max_weight
                            {
                                want_evicted.push(model.remove(0));
                            }
                            model.push((key, weight));
                            assert_eq!(result, Ok(replaced.map(|e| e.1)));
                        }
                        assert_eq!(evicted, want_evicted, "evictions of {:?}", ops[index]);
                    }
                }
                assert_eq!(cache.len(), model.len());
                let weight: usize = model.iter().map(|e| e.1).sum();
                assert_eq!(cache.weight(), weight);
                assert!(cache.len() <= max_entries && cache.weight() <= max_weight, "cap exceeded");
                for key in 0..3u8 {
                    assert_eq!(cache.contains_key(&key), model.iter().any(|(k, _)| *k == key));
                }
            }
            // Draining must follow the model's recency order exactly (this walks
            // every link of the intrusive list and its free-slot chain).
            for entry in model {
                assert_eq!(cache.pop_lru(), Some(entry));
            }
            assert_eq!(cache.pop_lru(), None);
            assert_eq!((cache.len(), cache.weight()), (0, 0));
            runs += 1;
        }
    }
    assert!(runs > 1_000_000, "the enumeration shrank: {runs}");
}

/// Every reserve/drop sequence over a limit of 5 with amounts {0, 1, 2, 3, 5,
/// usize::MAX}: `used` equals the sum of live reservations, never exceeds the
/// limit, a refused reserve changes nothing, and dropping refunds exactly.
#[test]
fn snapshot_budget_used_is_the_live_sum_and_never_exceeds_the_limit() {
    const LIMIT: usize = 5;
    let amounts = [0usize, 1, 2, 3, 5, usize::MAX];
    // An op is either reserve(amount) or drop(live reservation i, i in 0..3).
    let ops: Vec<(bool, usize)> =
        amounts.iter().map(|&a| (true, a)).chain((0..3).map(|i| (false, i))).collect();
    let mut sequences: Vec<Vec<usize>> = vec![vec![]];
    for _ in 0..6 {
        let mut next = Vec::new();
        for seq in &sequences {
            for op in 0..ops.len() {
                let mut extended = seq.clone();
                extended.push(op);
                next.push(extended);
            }
        }
        sequences = next;
    }
    for seq in &sequences {
        let budget = SnapshotBudget::new(LIMIT);
        let mut live = Vec::new();
        let mut sum = 0usize;
        for &index in seq {
            match ops[index] {
                (true, amount) => {
                    let got = budget.reserve(amount);
                    let fits = amount != 0 && sum.checked_add(amount).is_some_and(|t| t <= LIMIT);
                    assert_eq!(got.is_some(), fits, "reserve {amount} with {sum} used");
                    if let Some(reservation) = got {
                        sum += amount;
                        live.push((amount, reservation));
                    }
                }
                (false, slot) => {
                    if slot < live.len() {
                        let (amount, reservation) = live.remove(slot);
                        drop(reservation);
                        sum -= amount;
                    }
                }
            }
            assert_eq!(budget.used(), sum);
            assert!(budget.used() <= LIMIT);
        }
        drop(live);
        assert_eq!(budget.used(), 0, "a refund was lost");
    }
}

/// The ring geometry tiles the transfer exactly for every length up to 60,
/// window cap 1..=9 and slot cap 1..=5, and refuses an empty transfer or a
/// zero cap.
#[test]
fn ring_geometry_tiles_the_transfer_and_bounds_the_buffer() {
    assert!(RingGeometry::new(0, 4, 3).is_none());
    assert!(RingGeometry::new(5, 0, 3).is_none());
    assert!(RingGeometry::new(5, 4, 0).is_none());
    for len in 1..=60u64 {
        for window_cap in 1..=9usize {
            for slot_cap in 1..=5usize {
                let g = RingGeometry::new(len, window_cap, slot_cap).unwrap();
                let window = window_cap.min(len as usize);
                assert_eq!(g.windows(), len.div_ceil(window as u64));
                assert_eq!(g.slots(), (g.windows() as usize).min(slot_cap));
                assert_eq!(g.buffer_bytes(), Some(window * g.slots()));
                let mut cursor = 0u64;
                for index in 0..g.windows() {
                    let (offset, bytes) = g.span(index);
                    assert_eq!(offset, cursor, "windows tile with no gap or overlap");
                    assert!(bytes >= 1 && bytes <= window);
                    cursor += bytes as u64;
                }
                assert_eq!(cursor, len);
            }
        }
    }
}

/// The reservation bills at least the file, its page metadata, the map and the
/// ring, refuses sizes whose bill overflows, and never refuses a size a real
/// snapshot can have (up to 1 TiB).
#[test]
fn snapshot_reservation_bills_the_file_and_refuses_only_overflow() {
    let mut probes: Vec<u64> = (0..=4097).collect();
    probes.extend([1 << 20, (4 << 20) - 1, 4 << 20, (4 << 20) + 1, 12 << 20, 306_789_704, 1 << 40]);
    probes.extend([u64::MAX / 4097, u64::MAX / 4096, u64::MAX - 4095, u64::MAX - 1, u64::MAX]);
    for file in probes {
        match snapshot_reservation_bytes(file) {
            Some(bytes) => {
                assert!(bytes as u64 >= file, "reservation below the file size for {file}");
                assert!(bytes >= 2 * 1024 * 1024 + 128 * 1024);
            }
            None => assert!(file > (1 << 40), "a real snapshot size {file} was refused"),
        }
    }
}

mod idl_codec {
    use crate::lane_r3::kv::r3_idl::{Builder, FieldKind, FieldSpec, IdlError, Message, Schema};
    use crate::lane_r3::kv::r3_wire::{Header, WireError, HEADER_SIZE, MAX_BODY_BYTES};
    use std::vec::Vec;

    const FIELDS: [FieldSpec; 6] = [
        FieldSpec { tag: 1, kind: FieldKind::U64, required: true, max_len: 8 },
        FieldSpec { tag: 2, kind: FieldKind::Utf8, required: true, max_len: 8 },
        FieldSpec { tag: 3, kind: FieldKind::Bool, required: false, max_len: 1 },
        FieldSpec { tag: 5, kind: FieldKind::Bytes, required: false, max_len: 4 },
        FieldSpec { tag: 6, kind: FieldKind::U16, required: false, max_len: 2 },
        FieldSpec { tag: 9, kind: FieldKind::U32, required: false, max_len: 4 },
    ];
    const SCHEMA: Schema<'static> = Schema { opcode: 7, fields: &FIELDS };

    /// Rebuilds a decoded message through the encoder: the canonical form.
    fn reencode(message: &Message<'_>) -> Result<Vec<u8>, IdlError> {
        let mut builder = Builder::new(SCHEMA)?;
        for spec in &FIELDS {
            if let Some(field) = message.field(spec.tag) {
                builder.field(spec.tag, field.bytes)?;
            }
        }
        builder.finish(message.header().request_id)
    }

    fn messages() -> Vec<Vec<u8>> {
        let numbers: [&[u8]; 2] = [&0u64.to_le_bytes(), &u64::MAX.to_le_bytes()];
        let texts: [&[u8]; 2] = [b"a", "h\u{e9}".as_bytes()];
        let bools: [Option<&[u8]>; 2] = [None, Some(&[1])];
        let bytes: [Option<&[u8]>; 3] = [None, Some(b""), Some(b"xyz")];
        let shorts: [Option<&[u8]>; 2] = [None, Some(&7u16.to_le_bytes())];
        let words: [Option<&[u8]>; 2] = [None, Some(&9u32.to_le_bytes())];
        let mut out = Vec::new();
        for n in numbers {
            for t in texts {
                for b in bools {
                    for y in bytes {
                        for s in shorts {
                            for w in words {
                                let mut builder = Builder::new(SCHEMA).unwrap();
                                builder.field(1, n).unwrap();
                                builder.field(2, t).unwrap();
                                for (tag, value) in [(3, b), (5, y), (6, s), (9, w)] {
                                    if let Some(value) = value {
                                        builder.field(tag, value).unwrap();
                                    }
                                }
                                out.push(builder.finish(0x0102_0304_0506_0708).unwrap());
                            }
                        }
                    }
                }
            }
        }
        out
    }

    /// Canonical-only decoding: every message the encoder makes decodes and
    /// re-encodes to the same bytes, and any frame that is one byte mutated (all
    /// 255 other values at every offset), truncated at every length, or
    /// extended by one byte is either refused or is itself canonical (decode
    /// then re-encode reproduces the input exactly). The decoder never panics
    /// on any of them, and every refusal of a frame cut short is a typed error.
    #[test]
    fn idl_decoder_accepts_only_canonical_bytes_and_never_panics_on_mutations() {
        let mut accepted_mutations = 0u64;
        let mut total = 0u64;
        let check = |frame: &[u8], accepted: &mut u64| {
            if let Ok(message) = Message::decode(SCHEMA, frame) {
                assert_eq!(reencode(&message).as_deref(), Ok(frame), "non-canonical frame accepted: {frame:02x?}");
                *accepted += 1;
            }
        };
        for frame in messages() {
            let message = Message::decode(SCHEMA, &frame).expect("encoder output decodes");
            assert_eq!(reencode(&message).as_deref(), Ok(frame.as_slice()));
            for offset in 0..frame.len() {
                for value in 0..=255u8 {
                    if value == frame[offset] {
                        continue;
                    }
                    let mut mutated = frame.clone();
                    mutated[offset] = value;
                    check(&mutated, &mut accepted_mutations);
                    total += 1;
                }
            }
            for cut in 0..frame.len() {
                let truncated = &frame[..cut];
                assert!(Message::decode(SCHEMA, truncated).is_err(), "truncation at {cut} accepted");
            }
            for extra in [0u8, 1, 0xff] {
                let mut longer = frame.clone();
                longer.push(extra);
                assert!(Message::decode(SCHEMA, &longer).is_err(), "trailing byte accepted");
            }
        }
        assert!(total > 1_000_000 && accepted_mutations > 0, "{total} {accepted_mutations}");
    }

    /// The envelope's length arithmetic: for every declared body length around
    /// the cap and every actual length near it, `Header::decode` accepts exactly
    /// the frames whose length is `HEADER_SIZE + body_len` with `body_len <= MAX`.
    #[test]
    fn wire_header_length_arithmetic_is_exact_around_the_body_cap() {
        let declared = [0u32, 1, 23, 24, 25, MAX_BODY_BYTES as u32 - 1, MAX_BODY_BYTES as u32,
            MAX_BODY_BYTES as u32 + 1, u32::MAX - 23, u32::MAX - 1, u32::MAX];
        for body_len in declared {
            for actual in [0usize, 1, 24, 25, 48, 100, MAX_BODY_BYTES, MAX_BODY_BYTES + 24, MAX_BODY_BYTES + 25] {
                let mut frame = std::vec![0u8; actual.max(HEADER_SIZE)];
                frame.truncate(actual.max(HEADER_SIZE));
                if actual >= HEADER_SIZE {
                    frame[0..4].copy_from_slice(&0x504d_4352u32.to_le_bytes());
                    frame[4..6].copy_from_slice(&1u16.to_le_bytes());
                    frame[8..12].copy_from_slice(&body_len.to_le_bytes());
                } else {
                    frame.truncate(actual);
                }
                let result = Header::decode(&frame);
                if actual < HEADER_SIZE {
                    assert_eq!(result.err(), Some(WireError::Truncated));
                } else if body_len as usize > MAX_BODY_BYTES {
                    assert_eq!(result.err(), Some(WireError::InvalidLength), "declared {body_len}");
                } else {
                    let total = HEADER_SIZE + body_len as usize;
                    match actual.cmp(&total) {
                        core::cmp::Ordering::Less => assert_eq!(result.err(), Some(WireError::Truncated)),
                        core::cmp::Ordering::Greater => assert_eq!(result.err(), Some(WireError::ExcessData)),
                        core::cmp::Ordering::Equal => {
                            let (header, body) = result.unwrap();
                            assert_eq!(body.len(), body_len as usize);
                            assert_eq!(header.body_len, body_len);
                        }
                    }
                }
            }
        }
    }
}
