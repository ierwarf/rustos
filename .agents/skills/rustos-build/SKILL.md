---
name: rustos-build
description: Build, check, compile, or stage the RustOS workspace through its signed xtask and DVM wrappers. Use for RustOS build requests; skip unrelated Rust projects.
---

# RustOS Build

For source changes, use `rustos-code-editing`. Do not preflight tools the
change does not need; prefer Serena for semantic navigation/editing when useful.

## Routing

Run `cargo xtask dev-plan` after edits. It selects `now` checks and the
one-time `stable-batch` gates; its output is routing, not validation evidence.

| Need | Command |
| --- | --- |
| Fast workspace check | `cargo xtask check` |
| Full signed image | `cargo xtask build` |
| Kernel | `cargo xtask build-kernel` |
| Userspace | `cargo xtask build-user` |
| Restage existing artifacts | `cargo xtask stage` |
| Linux DVM appliance | `cargo xtask build-dvm` (see DVM changes below) |

Do not call root `cargo build` directly. The xtask wrapper owns cross-target
configuration and the repository-local development signing identity. Only set
`RUSTOS_GRUB_SIGNING_KEY` or `RUSTOS_GPG_HOME` when the user supplies the
intended signing material; never invent overrides.

## DVM changes

Before any Linux DVM integration build, run:

```sh
make -C driver-domains/linux build-plan
```

Run the plan's narrow lane. For a cached relay source edit, use its matching
`dev-*` compile while iterating, then one matching `rebuild-*` after the set is
stable and before `verify-dvm` or KVM. A cold/toolchain/config change may use
`cargo xtask build-dvm`. An interrupted build resumes the same target; do not
run `clean` or `distclean` as recovery.

Disk lifetime: every `build/` and `target/` entry has a class (see
`tools/xtask/src/build/lifecycle.rs`). Evidence (`build/formal`,
`build/verify`, `build/ring3-evidence`) and products (`build/image`,
`build/artifacts`, `build/runtime-libs`, ...) are never reclaimed. Everything
else is reclaimed automatically when an artifact-producing xtask command ends:
`target/<lane>` directories, incremental sessions beyond the newest three per
crate, `build/kvm` disk images, `build/net-speed-bench/*`, and any other
top-level `build/` name, once idle past the TTL (2-3 days) and then oldest-first
past the budget or the free-space floor. Anything a running process holds open
is kept. Put ad-hoc lanes in `target/<name>` or `build/<name>` rather than
elsewhere so the pass can see them, and use `cargo xtask clean --auto
--dry-run` to preview. Do not rely on a lane surviving past its TTL.

## Evidence

Treat command output, hook output, artifact verification, and the selected
tests as evidence. Keep `Cargo.lock`, generated output, and runtime logs out
of routine inspection. Never bypass hooks with `--no-verify` or signing flags.
