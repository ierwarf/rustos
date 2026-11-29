# AI Repo Map

**Role:** deeper source ownership map. Use after `docs/ai-map.md` when the
one-screen entry index isn't enough — typically when an area needs an
annotated entrypoint or a pre-edit checklist.

Do not preload token policy or the task router before this map; open them only for a missing budget or routing detail.

## Core entrypoints (annotated)

- Workspace: `Cargo.toml`
- Build/run CLI: `tools/xtask/src/cli.rs`
- Build orchestration: `tools/xtask/src/build/` (`mod.rs`, `cargo.rs`)
- Stage/registries: `tools/xtask/src/stage/mod.rs`
- KVM parallel-boot runner: `tools/xtask/src/kvm.rs`
- Host config/env: `tools/xtask/src/config/` (`mod.rs`, `project.rs`)
- Package schema: `tools/xtask/src/package_manifest.rs`
- Runtime client/protocol: `libs/runtime-control/src/lib.rs`
- Logging config parser/cfg: `tools/build_log_cfg.rs`
- Logging policy: `config/rustos.toml` `[logging]`
- Fault injection policy: `config/rustos.toml` `[fault_injection]`
- Fault injection runtime: `kernel/nucleus-core/src/util/fault_injection.rs`
- Kernel API surfaces: `kernel/*/src/api.rs`
- Kernel boot entry: `kernel/src/main.rs`
- Kernel orchestration: `kernel/executive/src/lib.rs`, `kernel/executive/src/boot.rs`

## Ownership

- `boot/` — boot protocol crate shared by the GRUB-loaded nucleus.
- `kernel/` — kernel entry and subsystem crates.
- `services/` — userspace services (`initd`, `runtimed`, `uiserver`, etc.).
- `apps/` — user/demo applications.
- `driver-domains/linux/` — isolated Linux DVM image, relays, and contracts.
- `drivers/libs/` — shared keyboard and evdev input helpers.
- `libs/` — general shared crates, including `driver-domain-protocol` (DVM wire contracts).
- `compat/` — Windows userspace system DLL sources; kernel Linux/Windows ABI mechanisms live under `kernel/compat/`.
- `assets/image/` — static files copied into boot image.
- `vendor/` — vendored upstream inputs and source dependencies, including locally patched `rust-fatfs` and `wayland-backend`.
- `build/` — generated output; do not edit as source.
- `logs/` — run/debug output; do not edit as source.

## Before editing

- Package/stage behavior → `tools/xtask/src/package_manifest.rs` and
  `tools/xtask/src/stage/mod.rs`.
- KVM behavior → `tools/xtask/src/kvm.rs`.
- Runtime launch behavior → `services/runtimed/src/main.rs` and
  `libs/runtime-control/src/lib.rs`.
- UI behavior → `services/uiserver/src/app/*` and `services/uiserver/src/render.rs`.
- Kernel subsystem integration → relevant `kernel/*/src/api.rs` first, then the
  backing module.
- Documentation navigation → `docs/SUMMARY.md` first.

## Docs

- Human landing: `docs/index.md`
- mdBook nav: `docs/SUMMARY.md`
- Structure rules: `docs/structure.md`
- Logging: `docs/logging.md`
- OS dev APIs: `docs/api/*.md`
- Task guides: `docs/guides/*.md`
- Stable paths/env: `docs/reference/*.md`

## Avoid by default

- `target/`, `build/`, `logs/` — generated or run output.
- `vendor/` — upstream inputs; inspect the relevant source and patch provenance when auditing a vendored dependency.
- `Cargo.lock` — only inspect if dependency resolution changed.
- `perf.data` — binary profiling output; never inspect as text.
- Full `docs/logging.md` or `docs/api/kernel.md` — use AI contracts first.

The generated-path rule is in `token-policy.md` (“Shell, logs, and diffs”);
bounded task-specific exceptions are listed in `commands.md` (“Generated path
exceptions”).
