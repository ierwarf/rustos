# GUI message latency attribution, 2026-12-20

Scope: Win32 posted-message handoff (`winmsg-probe`) tail and uiserver input
ready-to-dequeue tail. No product service code changed; the only change is the
probe (`apps/windows/winmsg-probe/main.c`, see `tools/bench/winmsg.md`).

## Method

`kvm-smoke --launch-desktop winmsg-probe.desktop --no-auto-verify --os-disk
<scratch>` at 1 and 8 vCPU. The probe now runs a quiesce wait, then a cold and
a warm 4,096-transfer phase and prints per-phase p50/p99/max and tail rows.
A temporary in-memory ring in winsrvd (since removed) stamped poll enter/return,
each request, reply write and wake signal; QPC and CLOCK_MONOTONIC share a base
so PE and winsrvd stamps join. Host load average was about 3.5 from other agents
(no `--host-cpu-pressure`); runs are not isolated from it.

## winmsg root cause

- winsrvd work per request is about 1.6 us (`send_message`/`get_message`
  handler plus reply write); signal syscall about 2 us. The queue and wake
  logic is not the tail.
- 1 vCPU, not quiesced: every 4 ms scheduler quantum a competing CPU-bound task
  takes about 2 ms, and both the PE threads and winsrvd stall behind it. With
  an 8 s settle before measuring, p99 was 67 us with 2 tails over 300 us. The
  hog's identity is unconfirmed (suspects: storaged read-ahead, Wine page
  loading); `/proc/<pid>/stat` has no foreign CPU time.
- 8 vCPU: in q8v-a, 80 of 113 slow winsrvd cycles had their largest gap inside
  `poll()` (server idle, request not yet sent or wake not yet delivered), 6
  between signal return and the next poll (server preempted), 3 inside a
  handler/reply. The p50 of 62 to 106 us (vs 17.8 us on 1 vCPU and Wine) is
  cross-CPU wake latency of an idle vCPU (HLT/IPI), a kernel/hypervisor matter.

## Measurements (post_to_get, us)

| vCPU | boot | quiesce | cold p50/p99/max (tails>=300us) | warm p50/p99/max (tails) |
|---|---|---|---|---|
| 1 | q1v-a | ok 5.9 s | 19.3 / 2314 / 4094 (84) | 61.3 / 165 / 1419 (6) |
| 1 | fa2 | TIMEOUT 25 s | 18.8 / 3232 / 22203 (94) | 41.9 / 9447 / 15837 (108) |
| 1 | fc2 | TIMEOUT 25 s | 17.9 / 1156 / 3999 (51) | 56.2 / 208 / 1941 (14) |
| 1 | fe2 | ok 5.4 s | 18.0 / 783 / 3779 (52) | 57.6 / 179 / 4077 (19) |
| 8 | q8v-a | ok 0.5 s | 77.5 / 239 / 1942 (23) | 106.4 / 254 / 2883 (25) |
| 8 | fb2 | ok 0.5 s | 63.2 / 238 / 6925 (30) | 62.2 / 269 / 3229 (35) |
| 8 | fd2 | ok 0.7 s | 70.0 / 168 / 5561 (18) | 101.1 / 238 / 3076 (25) |
| 8 | ff2 | ok 0.5 s | 69.2 / 230 / 1866 (26) | 100.4 / 312 / 2802 (44) |

Reference (earlier 1 vCPU run): RustOS 18.9/2280.7/4057.2, host Wine
17.8/32.9/44.7. The 1 vCPU warm phase p50 rises to 40 to 60 us because the
warm phase starts while the host is contended; this is not a code regression.
Boots whose quiesce timed out show the hog still running after 25 s, and have
the worst tails.

## Input handoff tail (core_gui, 8 vCPU)

p99 14.75 ms, 10/128 over 1 ms. The probe measures epoll return to UI-thread
`try_recv`. The tail aligns with long uiserver UI-thread phases: GPU scene
rebuild 12 to 186 ms, desktop chrome repaint about 10 ms, Wayland startup
dispatch. These run on the same thread that dequeues input, so a ready event
waits for them. It is not wake latency.

## Not done / proposals

- Kernel (not edited, not owned): when a waker is about to block, place the
  woken thread on the same CPU (wake-affine) or spin briefly before HLT, to cut
  the 8 vCPU cross-CPU wake cost; and identify/limit the startup CPU hog at
  1 vCPU (per-task foreign CPU time in `/proc` would let this be seen).
- uiserver: move or time-slice scene rebuild and chrome repaint off the input
  dequeue thread (or give the dequeue its own thread and hand off via the
  existing mpsc). Not implemented: it restructures the monolithic main loop and
  cannot be verified without a core_gui run.
- The 8 vCPU cold/warm tails (about 25 per 4,096) were decomposed only on
  q8v-a, and only to "server idle in poll"; the client-side stamp that would
  separate client delay from poll-wake delay was not collected.
