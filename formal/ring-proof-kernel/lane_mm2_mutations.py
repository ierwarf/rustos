#!/usr/bin/env python3
"""Run defensive mm/mm2 mutation checks on copied sources, never the worktree.

Use --prepare-only and an empty --work-dir to retain an isolated, unmutated
proof workspace for Kani or to run test filters manually. Cargo artifacts go
only to the caller's explicit CARGO_TARGET_DIR.
"""

import argparse
import json
from pathlib import Path
import os
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
CRATE = Path('formal/ring-proof-kernel')
REGISTRY = Path('formal/ring-proofs.tsv')
PARTS = Path('formal/ring-proofs.d')
CHECKER = Path('formal/check-ring-proofs.py')
KEEP = {'ps', 'mm', 'ipc', 'r3', 'mm2'}
LEASE = 'kernel/compat/src/user/syscall/linux/mm_request_lease/table.rs'
GRANT = 'kernel/mm/src/memory/frame_capability/registry.rs'
INDEX = 'kernel/mm/src/memory/phys/free_word_index.rs'
HEAP = 'kernel/mm/src/memory/heap/tracker.rs'
SOURCE = 'kernel/mm/src/memory/frame_source/table.rs'

# Each replacement must match exactly once. Filters choose the owning
# family or a focused witness that can fail without unwinding a broken pin.
CASES = {
    'L3-const-ticket-seq': (LEASE, 'lease_',
        'let seq = self.next_ticket.fetch_add(1, Ordering::Relaxed);', 'let seq = 1_u64;'),
    'L9-begin-apply-relaxed': (LEASE, 'lease_',
        'if slot.ticket.load(Ordering::Acquire) != ticket {', 'if slot.ticket.load(Ordering::Relaxed) != ticket {'),
    'L11-no-generation-pack': (LEASE, 'lease_',
        '(u64::from(process_generation) << 32) | u64::from(mm_generation)',
        '(u64::from(process_generation) << 32) | u64::from(process_generation)'),
    'G1-take-ignores-generation': (GRANT, 'grant_', '|| slot_generation(observed) != generation', '|| false'),
    'G2-publish-shares-slot': (GRANT, 'grant_',
        '.is_err()\n            {\n                continue;\n            }\n            let generation',
        '.is_err() && false\n            {\n                continue;\n            }\n            let generation'),
    'G3-take-ignores-vma-generation': (GRANT, 'grant_',
        '|| slot.vma_generation.load(Ordering::Relaxed) != binding.vma_generation', '|| false'),
    'G4-take-ignores-epoch': (GRANT, 'grant_',
        '|| slot.pager_epoch.load(Ordering::Relaxed) != binding.pager_epoch', '|| false'),
    'G5-take-ignores-rights': (GRANT, 'grant_',
        '|| required_rights & !slot.rights.load(Ordering::Relaxed) != 0', '|| false'),
    'G6-take-claim-not-exclusive': (GRANT, 'grant_',
        '.is_err()\n        {\n            return Err(FrameGrantError::Stale);',
        '.is_err() && false\n        {\n            return Err(FrameGrantError::Stale);'),
    'G7-wx-allowed': (GRANT, 'grant_',
        '|| (rights & FRAME_RIGHT_WRITE != 0 && rights & FRAME_RIGHT_EXECUTE != 0)', '|| false'),
    'P1-reserve-double-claim': (GRANT, '::fault_',
        'if word.fetch_and(!mask, Ordering::AcqRel) & mask == 0 {',
        'if word.fetch_and(!mask, Ordering::AcqRel) & mask == 2 {'),
    'P2-reserve-ignores-fill': (GRANT, '::fault_',
        'if self.state.load(Ordering::Acquire) != FAULT_FRAME_POOL_READY {\n            return Err(FrameGrantError::Pressure);',
        'if false {\n            return Err(FrameGrantError::Pressure);'),
    'P3-refill-wake-lost': (GRANT, '::fault_',
        'if remaining <= PAGER_FAULT_REFILL_LOW_WATERMARK {', 'if false {'),
    'P4-init-twice': (GRANT, '::fault_',
        '.is_err()\n        {\n            // ORDERING: observe a completed Ready',
        '.is_err() && false\n        {\n            // ORDERING: observe a completed Ready'),
    'P5-ready-bit-relaxed': (GRANT, '::fault_',
        'self.ready[word_index].fetch_or(1 << bit, Ordering::Release);',
        'self.ready[word_index].fetch_or(1 << bit, Ordering::Relaxed);'),
    'P6-slot-cas-relaxed': (GRANT, '::fault_',
        '.compare_exchange(0, frame_phys, Ordering::Release, Ordering::Relaxed)',
        '.compare_exchange(0, frame_phys, Ordering::Relaxed, Ordering::Relaxed)'),
    'I1-neighbour-skipped': (INDEX, 'free_run_index_',
        'if prev_used & (1_u64 << (BITS_PER_WORD - 1)) == 0 {',
        'if prev_used & (1_u64 << (BITS_PER_WORD - 1)) != 0 {'),
    'I2-seven-word-threshold': (INDEX, 'free_run_index_',
        'let r7 = r4 & (r2 >> 4) & (r1 >> 6);', 'let r7 = r4 & (r2 >> 4) & (r1 >> 5);'),
    'I3-parent-edge': (INDEX, 'free_run_index_',
        'if (before == 0) == (after == 0) {\n                break;',
        'if false {\n                break;'),
    'I4-descend-wrong-bit': (INDEX, 'free_run_index_',
        'found = found * BITS_PER_WORD + children.trailing_zeros() as usize;',
        'found = found * BITS_PER_WORD + children.leading_zeros() as usize;'),
    'H1-no-backshift': (HEAP, 'heap_tracker_agrees_', 'if hole_distance < scan_distance {', 'if false {'),
    'H2-delete-leaves-hole': (HEAP, 'heap_tracker_agrees_',
        'self.close_deletion_hole(slot);', 'self.active[slot] = ActiveAllocEntry::EMPTY;'),
    'H3-oldest-quarantine-layout': (HEAP, 'heap_tracker_agrees_',
        '(0..self.freed_cursor.min(FREED_QUARANTINE_SLOTS))\n            .map(|age| self.freed[(self.freed_cursor - 1 - age) % FREED_QUARANTINE_SLOTS])\n            .find(|entry| entry.ptr == ptr)',
        'self.freed.iter().find(|entry| entry.ptr == ptr).copied()'),
    'H4-quarantine-never-recorded': (HEAP, 'heap_tracker_agrees_',
        'self.record_freed(ptr, entry.size, entry.align);', ''),
    'F1-pin-ignores-state': (SOURCE, 'source_',
        'if generation(value) != expected || value & STATE_MASK != LIVE {', 'if generation(value) != expected {'),
    'F2-pin-ignores-generation': (SOURCE, 'source_reclaim_races_retire_and_never_crosses_generations',
        'if generation(value) != expected || value & STATE_MASK != LIVE {', 'if value & STATE_MASK != LIVE {'),
    'F3-every-release-enqueues': (SOURCE, 'source_live_word_publishes_payload_to_a_racing_pin', 'if references(old) != 1 {', 'if false {'),
    'F4-retire-keeps-owner-ref': (SOURCE, 'source_',
        'self.release_pin(pin.index, pin.generation); // source-owner reference', '// owner reference kept'),
    'F5-live-store-relaxed': (SOURCE, 'source_live_word_publishes_payload_to_a_racing_pin',
        'slot.word.store(word(next, 1, LIVE), Ordering::Release);',
        'slot.word.store(word(next, 1, LIVE), Ordering::Relaxed);'),
    'F6-release-pin-relaxed': (SOURCE, 'source_',
        'let old = slot.word.fetch_sub(REF_ONE, Ordering::AcqRel);',
        'let old = slot.word.fetch_sub(REF_ONE, Ordering::Relaxed);'),
    'F7-reclaim-lock-ignored': (SOURCE, 'source_concurrent_reclaimers_release_each_slot_once',
        '.is_err()\n        {\n            return 0;\n        }\n        // Only this consumer touches backlog.',
        '.is_err() && false\n        {\n            return 0;\n        }\n        // Only this consumer touches backlog.'),
    'F8-publish-claims-busy-slot': (SOURCE, 'source_publishers_race_for_one_slot_and_supply_once',
        'if old & STATE_MASK != FREE || generation(old) == GEN_MAX {', 'if generation(old) == GEN_MAX {'),
    'F9-reclaim-reuses-generation': (SOURCE, 'source_reclaim_races_retire_and_never_crosses_generations',
        '.store(word(generation(value), 0, FREE), Ordering::Release);',
        '.store(word(generation(value) - 1, 0, FREE), Ordering::Release);'),
    'F10-sweep-ignores-owner': (SOURCE, 'source_owner_retirement_is_exact_under_races',
        'if pin.source.owner != owner {\n            return Err(FrameSourceError::Authority);\n        }\n        let slot', 'let slot'),
}


def copy(root, relative):
    dest = root / relative
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / relative, dest)


def prepare(root):
    shutil.copytree(ROOT / CRATE, root / CRATE, ignore=shutil.ignore_patterns('target', '__pycache__'))
    for dep in ('rustos-user-abi', 'rustos-kani-stubs'):
        path = Path('libs') / dep
        shutil.copytree(ROOT / path, root / path, ignore=shutil.ignore_patterns('target'))
    parts = list((ROOT / PARTS).glob('*.tsv'))
    source_ids = {}
    for path in (REGISTRY, CHECKER, Path('rust-toolchain.toml'), *(p.relative_to(ROOT) for p in parts if p.stem in KEEP)):
        copy(root, path)
        if path.suffix == '.tsv':
            for line in (root / path).read_text().splitlines():
                cols = line.split('\t')
                if cols[0] == 'source':
                    source_ids[cols[5]] = cols[1]
                    copy(root, Path(cols[5]))
                elif cols[0] == 'mirror':
                    copy(root, Path(cols[2]))
    src = root / CRATE / 'src'
    lib = src / 'lib.rs'
    text = lib.read_text()
    for lane in sorted({p.stem for p in parts} - KEEP):
        text = text.replace(f'lane!(lane_{lane}, "lane_{lane}_shim.rs");\n', '')
        text = re.sub(rf'#\[cfg\((?:test|kani)\)\]\nmod lane_{lane}_\w+;\n', '', text)
        for path in src.glob(f'lane_{lane}_*.rs'):
            path.unlink()
    lib.write_text(text)
    subprocess.run(['python3', str(root / CHECKER)], check=True)
    return source_ids


def test(root, test_filter, source_id=None, marker=None):
    cmd = ['cargo', 'test', '--locked', '-q', '--message-format=json', test_filter]
    p = subprocess.run(cmd, cwd=root / CRATE, capture_output=True, text=True, timeout=180)
    messages, output = [], []
    for line in p.stdout.splitlines():
        if line.startswith('{'):
            messages.append(json.loads(line))
        else:
            output.append(line)
    output = '\n'.join(output)
    failed = sorted(set(re.findall(r'^(\S+) --- FAILED$', output, re.M)))
    summary = ' '.join(line for line in output.splitlines() if line.startswith('test result:'))
    # A compile error, a panic abort, or a no-match filter is not a kill.
    if (p.returncode != 0 and not failed) or not summary or re.search(r': ok\. 0 passed; 0 failed;', summary):
        raise RuntimeError(f'{cmd}: no valid test result\n{p.stdout}\n{p.stderr}')
    if 'Model exceeded maximum number of branches' in output or 'max_branches' in output:
        raise RuntimeError(f'{cmd}: loom exploration exceeded the branch bound\n{output}')
    if marker:
        emitted = [Path(m['out_dir']) / 'kani' / f'{source_id}.rs' for m in messages
                   if m.get('reason') == 'build-script-executed']
        if not any(path.is_file() and path.read_text().startswith(marker) for path in emitted):
            raise RuntimeError(f'compiled proof input for {source_id} lacks {marker.strip()}')
    return failed, summary


def run(root, names, prepare_only):
    source_ids = prepare(root)
    if prepare_only:
        return
    build = root / CRATE / 'build.rs'
    # Keep Cargo's shared target fingerprints from reusing a build-script run
    # that tracked another scratch workspace's absolute source paths.
    build_text = build.read_text() + f'\n// mm2 copied workspace: {root}\n'
    build.write_text(build_text)
    cases = [CASES[name] for name in names]
    # A clean passing run for every filter makes every reported kill
    # attributable to the single source change under test.
    for test_filter in sorted({case[1] for case in cases}):
        failed, summary = test(root, test_filter)
        print(f'BASELINE {test_filter}: {summary}', flush=True)
        if failed:
            raise RuntimeError(f'baseline failed: {failed}')
    for name, (relative, test_filter, old, new) in zip(names, cases):
        path = root / relative
        original = path.read_text()
        if original.count(old) != 1:
            raise RuntimeError(f'{name}: expected one anchor in {relative}, found {original.count(old)}')
        marker = f'// mm2 mutation: {name}\n'
        try:
            path.write_text(marker + original.replace(old, new, 1))
            build.write_text(build_text + marker)
            failed, summary = test(root, test_filter, source_ids[relative], marker)
        finally:
            path.write_text(original)
            build.write_text(build_text)
        status = 'KILLED by ' + ', '.join(failed) if failed else 'SURVIVED'
        print(f'{name}: {status} | {summary}', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cases', nargs='*', metavar='CASE', help='default: run all cases')
    parser.add_argument('--work-dir', type=Path, help='empty directory for the isolated workspace')
    parser.add_argument('--prepare-only', action='store_true', help='copy sources without applying any mutations')
    args = parser.parse_args()
    target = os.environ.get('CARGO_TARGET_DIR')
    if not target or not Path(target).is_absolute():
        parser.error('set an absolute CARGO_TARGET_DIR')
    if args.prepare_only and not args.work_dir:
        parser.error('--prepare-only requires --work-dir')
    for name in args.cases:
        if name not in CASES:
            parser.error(f'unknown case {name}')
    names = args.cases or list(CASES)
    if args.work_dir:
        root = args.work_dir.resolve()
        if root.is_relative_to(ROOT) or ROOT.is_relative_to(root):
            parser.error('--work-dir must be outside the repository')
        root.mkdir(parents=True, exist_ok=True)
        if any(root.iterdir()):
            parser.error('--work-dir must be empty')
        run(root, names, args.prepare_only)
    else:
        with tempfile.TemporaryDirectory(prefix='rustos-mm2-') as tmp:
            run(Path(tmp), names, args.prepare_only)


if __name__ == '__main__':
    main()
