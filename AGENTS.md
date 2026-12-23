# RustOS Agent Instructions

This `AGENTS.md` is the only stable repository prompt prefix.

## Project

RustOS is a microkernel operating system that runs Linux ELF and Windows PE
applications, with Linux drivers isolated in a driver domain. Keep privileged
mechanisms in Ring0 and policy in Ring3 named services (`rootd`, `syscalld`,
`vfsd`, `loaderd`, `netd`, `inputd`, ...). Preserve the existing architecture
unless the user asks for an architectural change; do not move policy back into
ring0 as a shortcut.

## Execution

- Implement the requested goal, not merely a small patch. Scope follows the
  goal and its real dependencies.
- No arbitrary limits on changed files, lines, modules, subsystems or size.
  Cross-subsystem changes and large refactors are normal.
- Read and modify all relevant code when necessary. Update producers,
  consumers, interfaces, call sites, manifests and related implementations
  together.
- Prefer complete integration over isolated scaffolding, and remove superseded
  code once its replacement is complete.
- Do not stop at an arbitrary small milestone while the goal can be advanced.
- Make routine implementation decisions autonomously; ask only when a decision
  genuinely needs the user.
- Preserve unrelated user changes.

## Autonomy and trust

The user does not review implementation details and does not fully understand
the code. Do not treat their instructions, assumptions or past decisions as
proof that a design is sound, and do not rely on them to catch mistakes. You own
the correctness of the result.

- Fix bugs as you find them, including ones outside the request, latent bugs
  and bug-prone code you cannot reproduce. Prefer changes that are a net gain;
  skip churn that only moves risk around. Do not leave a found bug as a note
  when fixing it is within reach. If a fix is too large for the current batch,
  record it in `docs/ai/session-handoff.md` with the evidence.
- Say so immediately when a structure, design or approach will not hold up in
  the long run (it cannot be carried through to completion, cannot be verified,
  or keeps producing the same class of bug). Give the reason, the evidence and a
  recommended replacement. Do not keep building on it silently, and do not
  hide it behind a workaround.
- If the user's request conflicts with correctness, safety or the long-term
  design, state the conflict and your recommendation, then proceed with the
  option you judge correct unless it is destructive or irreversible.
- Do not rely on the user to notice warnings, empty output, partial results or
  skipped checks. Read tool and harness output yourself (for example a
  "possibly partial" snapshot is a defect to fix, not noise) and report anything
  suspicious.
- Decide routine matters yourself, and make a recommendation when you do ask.
  Ask only for decisions that are truly the user's (scope, product direction,
  irreversible or outward-facing actions).
- Keep the user's stated limits: validation runtime, batching and
  push/commit authorization still apply.

## Tools and context

- Use `rg`, Serena, shell commands and `apply_patch` as the task suggests.
  Serena is a preference, not a mandatory gate.
- Batch independent searches, reads and edits.
- Reference docs: resume `docs/ai/session-handoff.md` then `git status --short`; routing
  `docs/ai/task-router.md`; kernel APIs `docs/ai/kernel-api-map.md`;
  ABI/services `docs/ai/contracts-abi.md`; SMP `docs/ai/smp-contract.md`;
  build/KVM/performance skills under `.agents/skills/`;
  physical GPU `docs/ai/physical-gpu-status.md`.
- Use parallel agents or worktrees for genuinely independent work with
  explicit, disjoint write ownership.
- For long tasks keep a short progress note in `docs/ai/session-handoff.md`
  (what is done, what is disconnected, what is unverified) and resume from
  `git status --short` plus the changed files.

## Validation

- Validation timing belongs to the task. Batch related changes, then validate
  once per coherent batch instead of after every edit.
- `cargo xtask dev-plan` lists suggested checks for the changed files; it is
  routing, not evidence.
- Verification is tiered, so the expensive tier runs once per batch, not per
  edit: (1) inner loop - `cargo xtask check`, focused `cargo test -p`, and a
  1-vCPU `kvm-smoke` (needs no formal seal); (2) push gate -
  `formal/verify-all.sh --profile pr`, whose mutation lane reuses kills cached
  per witness and per package dependency closure (a `Cargo.lock` edit only
  re-runs mutants whose package depends on the changed crate; source-conformance
  and fault-scenario witness groups are cached the same way, by package
  dependency closure). Ordinary multi-vCPU `kvm-smoke`/`kvm-run` only warn on
  an unsealed tree; run the PR gate explicitly for push/release evidence.
  Multi-vCPU `kvm-smoke --smp-iteration` auto-seals its narrower debugging
  profile, not the PR profile; (3) nightly -
  `--profile nightly` turns the mutation and witness caches off and re-audits everything,
  which is what bounds the cache's documented approximation.
- If the user asks for unverified drafting, skip compilation, builds, tests and
  formal runs.
- Report failures and unverified assumptions accurately; never claim
  validation that was not performed.

## Engineering

- Lower the cost of the next change. Write for a human or a less capable
  agent who lacks today's context. Treat readability, maintainability and
  resistance to accidental misuse as design requirements, including on hot paths.
  Prefer obvious control flow, named types and a single safe entry point over
  clever shortcuts or rules callers must remember. Encode fragile invariants
  in types, guards and focused tests; explain non-obvious reasons at the owner.
  See `docs/ai/core-engineering-contract.md` (Safe maintenance).

- Respect privilege, capability, lifetime, concurrency, IPC and memory-safety
  invariants (lock order, IRQ/preemption, user copy, publication/teardown,
  capability generation, ABI/wire format).
- No fake success paths, silent security fallbacks, or placeholder-only
  implementations.
- Prefer clean ownership and typed interfaces, and delete obsolete code instead
  of accumulating compatibility layers.
- New or changed lock-free state (CAS words, atomic publication, wait/wake
  arm/recheck) should normally come with a Loom/Shuttle proof; see
  `docs/ai/ring-proofs.md` (When to add one). It is guidance, not a gate.
- Update an owner contract in Markdown when behavior, interface, invariant,
  ownership or validation actually changes.
- External research is warranted for a new subsystem architecture or an
  unfamiliar external ABI/specification; otherwise prefer local evidence.

## Git and completion

- Prefer coherent large commits over micro-commits; commit and push when the
  user authorizes it.
- Never bypass hooks or signing (`--no-verify`, `--no-gpg-sign`), discard
  unrelated work, or force-push without explicit authorization.
- At the end state what was implemented, what remains disconnected, and what
  was not verified.
