#!/usr/bin/env python3
"""Render a complete x86-64 Linux syscall inventory from archived ipcbench suites."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re

RESULT = re.compile(r'^ipcbench: result name=(\S+) iters=(\d+) min=\d+ p50=(\d+) p90=\d+ p99=(\d+)')
SKIP = re.compile(r'^ipcbench: skip name=(\S+) reason=(\S+)$')
SUITES = {
    'core_abi': {},
    'core_chrome': dict(zip(
        ('statx_path', 'statx_missing', 'statx_fd', 'access', 'readlink_nonsymlink', 'close',
         'getpid', 'gettid', 'epoll_wait_ready', 'recvmsg_seqpacket', 'sendto_seqpacket'),
        ('statx', 'statx', 'statx', 'access', 'readlink', 'close', 'getpid', 'gettid',
         'epoll_wait', 'recvmsg', 'sendto'))),
    'core_syscalls': dict(zip(
        ('getuid', 'read_memfd', 'write_memfd', 'openat', 'stat', 'pipe2', 'epoll_wait_empty', 'futex_wake_empty'),
        ('getuid', 'read', 'write', 'openat', 'newfstatat', 'pipe2', 'epoll_wait', 'futex'))),
    'core_seek': {**dict.fromkeys(('seek_set_zero', 'seek_set_move', 'seek_cur_move', 'seek_cur_query', 'seek_end',
                                  'seek_end_immutable', 'seek_end_mutable'), 'lseek'),
                  'seek_directory_page': 'getdents64'},
    'core_memory': {'mmap_reserve_only': 'mmap', 'munmap_resident_page': 'munmap',
                    'mprotect_readonly': 'mprotect'},
    'core_scheduler': {'sched_yield': 'sched_yield', 'wake_to_run_futex': 'futex', 'smp_balance_futex': 'futex'},
    'core_lifecycle': {'fork_exit_wait': 'clone,exit_group,wait4',
                       'fork_exec_exit_wait': 'clone,execve,exit_group,wait4',
                       'thread_clone_exit_join': 'clone,exit,futex',
                       'exec_replace_single_thread': 'execve',
                       'spawn_activation_to_first_turn': 'clone',
                       'exit_retire_to_reap': 'exit_group,wait4',
                       'fork_cow_private_write': 'clone,exit_group,wait4'},
}
GROUPS = {
    'host/policy-changing scenario intentionally not run': '''reboot kexec_load kexec_file_load init_module
        finit_module delete_module iopl ioperm swapon swapoff mount umount2 pivot_root chroot sethostname
        setdomainname acct syslog vhangup fanotify_init fanotify_mark bpf perf_event_open seccomp
        quotactl quotactl_fd settimeofday adjtimex clock_settime clock_adjtime setns unshare
        open_by_handle_at name_to_handle_at move_mount fsopen fsconfig fsmount fspick open_tree mount_setattr
        add_key request_key keyctl setuid setgid setgroups setresuid setresgid setreuid setregid setfsuid setfsgid
        capset landlock_create_ruleset landlock_add_rule landlock_restrict_self'''.split(),
    'legacy/reserved entry; no Linux 6.12 implementation listed': [],
}


def catalogue(path):
    entries = {}
    for line in path.read_text().splitlines():
        v = line.partition('#')[0].split()
        if len(v) >= 3 and v[0].isdigit() and v[1] in ('64', 'common'):
            nr = int(v[0])
            if nr in entries:
                raise ValueError(f'duplicate syscall number {nr}')
            entries[nr] = (v[2], len(v) >= 4 and 'ni_syscall' not in v[3])
    if entries.get(0, (None,))[0] != 'read' or len(entries) < 300:
        raise ValueError('expected Linux arch/x86/entry/syscalls/syscall_64.tbl')
    if len({name for name, _ in entries.values()}) != len(entries):
        raise ValueError('duplicate syscall name')
    return entries


def file_sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def parse(raw):
    seen, khz, end, started = {}, 0, False, False
    for line in raw.splitlines():
        line = line.strip().removeprefix('user-debug payload=').removesuffix(r'\n')
        if line == 'ipcbench: begin':
            if started:
                raise ValueError('duplicate benchmark begin')
            started = True
        if not started:
            continue
        if line == 'ipcbench: end':
            end = True
            break
        if line.startswith('ipcbench: tsc_khz='):
            if khz:
                raise ValueError('duplicate calibrated frequency')
            khz = int(line.split('=', 1)[1])
        elif m := RESULT.match(line):
            name, count, p50, p99 = m.groups()
            if name in seen:
                raise ValueError(f'duplicate outcome: {name}')
            seen[name] = (int(count), int(p50), int(p99))
        elif m := SKIP.fullmatch(line):
            name, reason = m.groups()
            if name in seen:
                raise ValueError(f'duplicate outcome: {name}')
            seen[name] = reason
    if not end or khz <= 0 or not isinstance(seen.get('vmexit_cpuid'), tuple) or seen['vmexit_cpuid'][0] != 50000:
        raise ValueError('incomplete benchmark transcript')
    return khz, seen


def archive(log, suite, linux):
    prefix = 'linux-baseline' if linux else 'core-path'
    path = Path(re.search(rf'^{prefix} archive=(.+)$', log.read_text(), re.M)[1])
    meta = json.loads((path / 'metadata.json').read_text())
    if meta['suite'] != suite or file_sha(path / 'ipcbench.elf') != meta['ipcbench_sha256']:
        raise ValueError(f'suite or ELF identity mismatch: {path}')
    raw = (path / 'guest.log').read_text()
    if linux:
        seal = json.loads((path / 'source.json').read_text())
        if (meta['exit_code'] != 0 or meta.get('timeout') or not seal['collection_complete']
                or seal['ipcbench_sha256'] != meta['ipcbench_sha256']
                or not re.search(r'^ipcbench: end\nlinux-baseline: child-complete v=1$', raw, re.M)):
            raise ValueError(f'unsealed or incomplete Linux archive: {path}')
        meta['source_tree_hash'] = seal['source_tree_hash']
    elif not all(meta[k] for k in ('launch_ok', 'source_and_elf_unchanged', 'staged_elf_match')):
        raise ValueError(f'incomplete RustOS archive: {path}')
    return (path, meta, *parse(raw))


def outcome(row, khz):
    if row is None:
        return 'no outcome'
    if isinstance(row, tuple):
        n, p50, p99 = row
        return f'{p50 * 1000 / khz:.3f} / {p99 * 1000 / khz:.3f} (n={n})'
    if row == 'abi-errno-38':
        return 'ENOSYS in this scenario'
    if row in ('abi-errno-1', 'abi-errno-13'):
        return f'permission denied ({row})'
    return 'not measured: ' + row


def collect(directory, trace, entries, replay):
    known = {name for name, _ in entries.values()}
    probes, cohorts, pairs = defaultdict(list), [], []
    for suite, names in SUITES.items():
        rust = directory / f'{suite}.rustos.log'
        linux = directory / f'{suite}.linux.log'
        if not rust.exists() and not linux.exists():
            continue
        a_path, a, ka, ar = archive(rust, suite, False)
        b_path, b, kb, br = archive(linux, suite, True)
        for key in ('vcpus', 'ipcbench_sha256', 'host_boot_id', 'source_tree_hash'):
            if a[key] != b[key]:
                raise ValueError(f'{suite}: RustOS/Linux {key} mismatch')
        linux_vmm = 'QEMU'
        if replay:
            stem = directory / f'{suite}.linux-ch'
            exit_file = stem.with_name(stem.name + '.exit')
            if exit_file.exists():
                if exit_file.read_text().strip() != '0':
                    raise ValueError(f'{suite}: replay failed')
                raw = stem.with_name(stem.name + '.guest.log').read_text()
                if not re.search(r'^ipcbench: end\nlinux-baseline: child-complete v=1$', raw, re.M):
                    raise ValueError(f'{suite}: replay lacks PID1 completion')
                kb, replay_rows = parse(raw)
                if set(br) != set(replay_rows):
                    raise ValueError(f'{suite}: replay scenario mismatch')
                br = replay_rows
                linux_vmm = 'Cloud Hypervisor replay'
        ac, bc = ar['vmexit_cpuid'][1], br['vmexit_cpuid'][1]
        cohorts.append((suite, a_path, b_path, ac, bc, a['vcpus'], a['ipcbench_sha256'][:12], linux_vmm))
        scale = {'core_chrome': 'chrome_', 'core_syscalls': 'syscall_'}.get(suite, '')
        keys = ({key: key.removeprefix('abi_') for key in set(ar) | set(br) if key.startswith('abi_')}
                if suite == 'core_abi' else {scale + key: value for key, value in names.items()})
        for key, calls in sorted(keys.items()):
            if key not in ar or key not in br:
                raise ValueError(f'{suite}: missing outcome for {key}')
            ra, rb = ar[key], br[key]
            if isinstance(ra, tuple) and isinstance(rb, tuple) and ra[0] != rb[0]:
                raise ValueError(f'{suite}: sample count mismatch for {key}')
            pair = isinstance(ra, tuple) and isinstance(rb, tuple) and suite != 'core_lifecycle'
            for call in calls.split(','):
                if call not in known:
                    raise ValueError(f'{key}: unknown syscall {call}')
                probes[call].append(key)
            pairs.append((calls, key, outcome(ra, ka), outcome(rb, kb), pair))
    if not cohorts:
        raise ValueError('no benchmark archives')
    counts = Counter()
    if trace:
        for line in trace.open(errors='replace'):
            if m := re.match(r'\s*\d+\s+\d{2}:\d{2}:\d{2}\.\d+\s+([a-z_0-9]+)\(', line):
                counts[m[1]] += 1
    return cohorts, probes, pairs, counts


def render(entries, directory, trace, replay):
    cohorts, probes, pairs, counts = collect(directory, trace, entries, replay)
    exact = {calls for calls, _, _, _, timing in pairs if timing}
    enosys = {calls for calls, _, ar, _, _ in pairs if ar == 'ENOSYS in this scenario'}
    permission = {calls for calls, _, ar, _, _ in pairs if ar.startswith('permission denied')}
    covered = Counter()
    lines = ['# Linux x86-64 syscall coverage', '',
             'Numbers cover `common` and `64` entries, not x32/i386 or unassigned holes. '
             'Raw p50 / p99 are in µs. No correction or speed ratios. '
             'A scenario failure does not prove that other argument combinations fail. '
             'Lifecycle rows are compound transactions, not isolated syscall latency.', '',
             '| Suite | vCPUs | ELF prefix | Linux VMM | RustOS / Linux CPUID p50 (ticks) | Gap | Archives |',
             '|---|---:|---|---|---:|---:|---|']
    for suite, a, b, ac, bc, v, elf, linux_vmm in cohorts:
        lines.append(f'| `{suite}` | {v} | `{elf}` | {linux_vmm} | {ac} / {bc} | {abs(ac-bc)/bc:.1%} | [RustOS]({a}) · [Linux initramfs]({b}) |')
    lines.extend(['', '## Complete number inventory', '',
                  '| No. | Syscall | Chrome entries | Coverage / scenarios |', '|---:|---|---:|---|'])
    for nr, (name, implemented) in sorted(entries.items()):
        if name in exact:
            status = 'paired timings'
        elif name in enosys:
            status = 'RustOS ENOSYS in tested scenario'
        elif name in permission:
            status = 'permission denied in tested scenario'
        elif name in probes:
            status = 'scenario(s) attempted or compound only; see outcomes'
        elif not implemented:
            status = 'legacy/reserved entry; no reference implementation listed'
        elif name in GROUPS['host/policy-changing scenario intentionally not run']:
            status = 'host/policy-changing scenario intentionally not run'
        else:
            status = 'not attempted; needs a validated scenario'
        covered[status] += 1
        refs = ', '.join(f'`{p}`' for p in probes[name])
        lines.append(f'| {nr} | `{name}` | {counts.get(name, "–")} | {status}' + (f': {refs}' if refs else '') + ' |')
    lines[2:2] = [f'**{len(entries)} numbered entries** — ' + '; '.join(f'{n} {label}' for label, n in covered.items()) + '.', '']
    lines.extend(['', '## Scenario outcomes', '', '| Syscall(s) | Scenario | RustOS p50 / p99 | Linux p50 / p99 |', '|---|---|---:|---:|'])
    for call, name, ar, br, _ in pairs:
        lines.append(f'| `{call}` | `{name}` | {ar} | {br} |')
    return '\n'.join(lines)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--table', type=Path, required=True)
    p.add_argument('--runs', type=Path, required=True)
    p.add_argument('--chrome-trace', type=Path)
    p.add_argument('--cloud-hypervisor-replay', action='store_true')
    args = p.parse_args()
    print(render(catalogue(args.table), args.runs, args.chrome_trace, args.cloud_hypervisor_replay))
    print(f'\nCatalogue: `{args.table}` (SHA-256 `{file_sha(args.table)}`).')


if __name__ == '__main__':
    main()
