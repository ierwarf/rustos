use anyhow::Context;
use clap::{CommandFactory, Parser, Subcommand};

use crate::Result;
use crate::build;
use crate::config::{self as config_mod, Config};
use crate::kvm;
use crate::stage;
use crate::testinfra;
use crate::util::{default_root_dir, env_path};
use crate::verify;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "cargo xtask", disable_version_flag = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<XtaskCommand>,
}

#[derive(Subcommand)]
enum XtaskCommand {
    Build {
        #[arg(long)]
        timings: bool,
    },
    Check {
        #[arg(long)]
        timings: bool,
    },
    /// Reclaim build artifacts.
    ///
    /// Bare `clean` is the full wipe: the whole target tree, `build/`, and
    /// `logs/`. That is rarely what a working tree needs, and AGENTS.md tells
    /// an interrupted build to resume rather than clean. The flags below are
    /// the graduated forms - each one names artifacts that are provably not
    /// reachable by a future build, so nothing warm is thrown away.
    Clean {
        /// Drop only compilation artifacts untouched for this many days.
        ///
        /// Cargo keys an incremental session directory by crate and
        /// fingerprint and never revisits a session whose fingerprint has
        /// moved on, so aged sessions are pure residue: 1372 of 1733 of them
        /// held 24G here. The current build cache is left alone.
        #[arg(long, value_name = "DAYS")]
        stale: Option<u32>,
        /// Also drop the formal lanes' regenerable scratch.
        ///
        /// The mutation shards' cargo target trees, the ABI differential's
        /// Wine prefix, and the proof kernels' build caches. Evidence - every
        /// log, summary, signature, and proof index under `build/formal` - is
        /// never touched; it totals under 10M against their 14G.
        #[arg(long)]
        scratch: bool,
        /// Apply the artifact lifetime policy now, without the throttle.
        ///
        /// Every build, KVM, bench and verify command already runs this pass
        /// when it finishes: stale lane targets, incremental sessions, KVM disk
        /// images and unregistered `build/` scratch are removed after their
        /// TTL, then oldest-first until the reclaimable total fits the budget
        /// and the disk keeps its free-space floor. Evidence and products are
        /// never touched, nor anything a running process holds open. Tune with
        /// `RUSTOS_RECLAIM_TTL_DAYS`, `RUSTOS_RECLAIM_BUDGET_GB` and
        /// `RUSTOS_RECLAIM_FREE_FLOOR_GB`; `RUSTOS_AUTO_RECLAIM=0` turns the
        /// automatic pass off.
        #[arg(long)]
        auto: bool,
        /// Report what each tier would reclaim and delete nothing.
        #[arg(long = "dry-run")]
        dry_run: bool,
    },
    /// Assemble a standalone bootable 3-partition GPT raw USB appliance image
    /// (FAT32 ESP + ext4 RUSTOS_L0 + FAT32 RUSTOS_DATA) without root privileges.
    #[command(name = "build-usb-gpt")]
    BuildUsbGpt {
        #[arg(long, value_name = "IMG")]
        output: PathBuf,
        #[arg(long, value_name = "DIR")]
        esp_dir: PathBuf,
        #[arg(long, default_value_t = 512)]
        esp_mib: u64,
        #[arg(long, value_name = "IMG")]
        l0_ext4: PathBuf,
        #[arg(long, value_name = "DIR")]
        data_dir: PathBuf,
        #[arg(long, default_value_t = 1800)]
        data_mib: u64,
    },
    #[command(name = "dev-plan")]
    DevPlan,
    /// Check source-level operation costs on reviewed OS hot paths; no guest runs.
    CostCheck {
        /// Write the full inventory and any regressions as JSON, even if the check fails.
        #[arg(long, value_name = "JSON")]
        report: Option<PathBuf>,
        /// Write a new baseline candidate for review; never updates the active baseline.
        #[arg(long, value_name = "NEW_JSON")]
        candidate: Option<PathBuf>,
    },
    /// Check the ratchet on code that branches on the process ABI
    /// (`UserAbi::Linux` / `UserAbi::Windows`).
    ///
    /// Fails when an untagged site appears that
    /// `docs/ai/abi-branch-baseline.tsv` does not list.
    #[command(name = "abi-branches")]
    AbiBranches {
        /// Regenerate the baseline instead of checking.
        #[arg(long)]
        write: bool,
    },
    /// Inventory timeouts and polling in Ring 3 services and check the ratchet.
    ///
    /// Fails when an untagged sleep, duration literal or timing constant appears
    /// that `docs/ai/performance/timeout-baseline.tsv` does not list.
    Timeouts {
        /// Regenerate the baseline and the inventory instead of checking.
        #[arg(long)]
        write: bool,
    },
    #[command(name = "formal-contracts")]
    FormalContracts {
        #[command(subcommand)]
        command: FormalContractsCommand,
    },
    #[command(name = "kvm-smoke", disable_help_flag = true)]
    KvmSmoke {
        #[arg(allow_hyphen_values = true, trailing_var_arg = true)]
        args: Vec<String>,
    },
    /// Experimental headless Cloud Hypervisor bootstrap and DVM control proof.
    CloudHypervisorSmoke {
        /// Cloud Hypervisor executable built with the fw_cfg feature.
        #[arg(long)]
        vmm: PathBuf,
        /// x86-64 Cloud Hypervisor UEFI firmware (CLOUDHV.fd).
        #[arg(long)]
        firmware: PathBuf,
        /// Require the experimental directed-MSI-X block data path (needs a
        /// doorbell-enabled VMM; stock Cloud Hypervisor does not support it).
        #[arg(long)]
        block: bool,
    },
    #[command(name = "kvm-run")]
    KvmRun {
        #[arg(long = "build")]
        build_image: bool,
        #[arg(long = "rustos-vcpus", default_value_t = crate::kvm::DEFAULT_RUSTOS_VCPUS, value_parser = clap::value_parser!(u8).range(1..=16))]
        rustos_vcpus: u8,
        /// Refuse a multicore launch whose formal profile is unsealed instead
        /// of sealing it first.
        #[arg(long = "no-auto-verify")]
        no_auto_verify: bool,
        /// Non-commercial lab mode: attach one xHCI controller that is already
        /// bound to vfio-pci (sole IOMMU-group member) to the DVM and omit the
        /// virtual DVM keyboard and pointer, so a physical USB keyboard and
        /// pointer drive the session. No sealed profile; the controller's
        /// binding is never changed.
        #[arg(long = "physical-usb", value_name = "BDF")]
        physical_usb: Option<String>,
        /// Bare-metal mode: assign a pre-bound physical GPU to the DVM and use
        /// its native KMS scanout instead of the virtual GTK window.
        #[arg(long = "physical-gpu", value_name = "BDF", requires = "gpu_firmware")]
        physical_gpu: Option<String>,
        /// Owner-private relocated AMD VFCT ACPI table produced by
        /// `rustos-hostd prepare-amd-vfct`.
        #[arg(long = "gpu-firmware", value_name = "PATH", requires = "physical_gpu")]
        gpu_firmware: Option<PathBuf>,
        /// Additional pre-bound vfio-pci devices (Wi-Fi, Ethernet, extra xHCI
        /// USB controllers) to assign to the DVM in bulk. Repeatable.
        #[arg(long = "vfio-device", value_name = "BDF")]
        vfio_devices: Vec<String>,
        /// Optional owner-private wpa_supplicant.conf exposed to the DVM via
        /// fw_cfg (`opt/rustos/wifi.conf`).
        #[arg(long = "wifi-config", value_name = "PATH")]
        wifi_config: Option<PathBuf>,
        /// Run without the interactive GTK display viewer (headless mode).
        #[arg(long = "headless")]
        headless: bool,
        /// Omit the host `passt` / virtual `virtio-net` backend (used on
        /// bare-metal when the DVM owns a physical NIC or offline nested KVM).
        #[arg(long = "no-network")]
        no_network: bool,
        /// Show the guest at 1:1 instead of scaling it to fit the QEMU window.
        /// By default the interactive window scales so the whole desktop fits
        /// a host screen smaller than the guest's display.
        #[arg(long = "actual-size")]
        actual_size: bool,
        /// Give the OS disk a writable `C:` partition. The disk is recreated
        /// every run unless --os-disk is used.
        #[arg(long = "writable-storage")]
        writable_storage: bool,
        /// Keep the OS disk in this image across runs: the hidden system
        /// partition is refreshed from the fresh build, `C:` and its drive
        /// identity are kept. Implies --writable-storage. A missing file is
        /// created; a file that is not an OS disk of this layout (for example
        /// an older single-disk image) is refused, never overwritten.
        #[arg(long = "os-disk", value_name = "PATH")]
        os_disk: Option<PathBuf>,
        /// Attach the virtual virtio-gpu render RPC channel (`RSDVMGR1`)
        /// (enabled by default in `kvm-run`; retained for CLI compatibility).
        #[arg(long = "dvm-gpu-rpc", hide = true, conflicts_with = "no_dvm_gpu_rpc")]
        dvm_gpu_rpc: bool,
        /// Disable the virtual virtio-gpu render RPC channel (`RSDVMGR1`) so
        /// desktop apps run without `/dev/dri/renderD128`.
        #[arg(long = "no-dvm-gpu-rpc")]
        no_dvm_gpu_rpc: bool,
        /// Attach one more whole disk (the ESP disk and the OS disk are always
        /// attached), repeatable up to seven times. Every partition on it
        /// gets a drive letter that stays with the partition (GPT partition
        /// GUID) across runs. A missing file is created as a sparse 1 GiB GPT
        /// disk with one FAT32 partition; an existing file is attached as is
        /// and keeps its contents. Implies --writable-storage.
        #[arg(long = "disk", value_name = "PATH")]
        disks: Vec<PathBuf>,
    },
    /// Measure ring3 syscall, scheduler, and IPC round-trip cost.
    ///
    /// The image is always rebuilt. Measuring a stale one is silent: the run
    /// completes, the table looks ordinary, and it describes a binary that no
    /// longer exists in the tree.
    Bench {
        /// Write the rendered table to this path so a regression is visible in
        /// a diff instead of only in a terminal that has scrolled away.
        #[arg(long, conflicts_with = "isolate_probe")]
        baseline: Option<PathBuf>,
        /// Compare this run's `min` column against a previously written table,
        /// with the hardware anchor reported first. Every figure in this lane
        /// is an invariant-TSC tick, so a host clock change moves every probe
        /// at once and reads as an improvement; the anchor is what separates
        /// the two.
        #[arg(long, conflicts_with = "isolate_probe")]
        compare: Option<PathBuf>,
        /// Lock contention only exists with more than one CPU wanting the same
        /// word, so a contention claim needs a run at more than one.
        #[arg(long = "rustos-vcpus", default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=8))]
        rustos_vcpus: u8,
        /// Reboot with `ipcbench` restricted to this one probe, so its
        /// `ipc-call-phase-*` / `usermem-phase-*` counters belong to that probe
        /// alone for the whole boot instead of being summed across every probe
        /// the harness runs. Prints the isolated phase table only; the ordinary
        /// probe-timing table needs the unrestricted run.
        #[arg(long = "isolate-probe", alias = "suite")]
        isolate_probe: Option<String>,
        /// Run the exact ipcbench ELF in a same-host Linux KVM guest instead.
        /// Requires a core_* suite; never reuses or modifies the DVM rootfs.
        #[arg(long, requires = "isolate_probe", conflicts_with_all = ["ipc_max_cycles", "baseline", "compare", "linux_baseline"])]
        linux_guest: bool,
        /// Compare core-suite p50/p99/mean with an archived Linux guest log.
        /// Requires matching host boot, vCPU count, ELF and CPUID anchor.
        #[arg(long, requires = "isolate_probe")]
        linux_baseline: Option<PathBuf>,
        /// Fail unless the isolated IPC round trip's raw maximum (all 20,000
        /// samples, including outliers) is at most this many invariant-TSC ticks.
        /// Diagnostic profiles cannot provide shipping acceptance evidence.
        #[arg(long = "ipc-max-cycles", requires = "isolate_probe", value_parser = clap::value_parser!(u64).range(1..))]
        ipc_max_cycles: Option<u64>,
    },
    /// Diagnose syscall/IPC components with exact-ELF disassembly. UI readiness
    /// failures may leave usable closed component windows, never shipping proof.
    #[command(name = "bench-components")]
    BenchComponents {
        #[arg(long = "rustos-vcpus", default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=8))]
        rustos_vcpus: u8,
        /// Diagnostic suite only: includes settle and multiple full IPC runs.
        /// Does not change the ordinary bench or SMP acceptance timeouts.
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=120))]
        timeout: u64,
    },
    /// Repeat the bench lane to reproduce a defect that is rare per boot.
    ///
    /// An SMP fail-stop that appears in roughly one boot of ten cannot be
    /// confirmed fixed by one boot. This keeps going past a failure and names
    /// every failed run with the guest's own panic line, from the per-run log
    /// archive that `bench` writes. It derives no measurement of its own.
    Soak {
        /// How many boots to run. A defect seen once in ten needs enough runs
        /// that not seeing it means something.
        #[arg(long, default_value_t = 25)]
        runs: usize,
        #[arg(long = "rustos-vcpus", default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=8))]
        rustos_vcpus: u8,
        #[arg(long = "isolate-probe")]
        isolate_probe: Option<String>,
    },
    /// Run the whole local verification pipeline as one command.
    ///
    /// The stages were six separate invocations that had to be recalled from
    /// `docs/ai/commands.md`, run in the right order, and read out of six
    /// redirected logs. Two mistakes came from that: booting against a formal
    /// seal invalidated by a later edit, and testing the freestanding service
    /// binaries the wrong way. Both are ordering and invocation facts, so they
    /// belong in one place that cannot get them wrong.
    ///
    /// Quiet on success: one line per stage. A failing stage prints its own
    /// output and the exact command to rerun.
    Verify {
        /// Also boot the 8-vCPU acceptance topology after sealing.
        #[arg(long)]
        gate: bool,
        /// Boots for the gate. A defect that appears in one boot of four is a
        /// rate, and one run cannot measure it.
        #[arg(long, default_value_t = 4)]
        repeat: usize,
        #[arg(long = "rustos-vcpus", default_value_t = 8, value_parser = clap::value_parser!(u8).range(1..=8))]
        rustos_vcpus: u8,
        #[arg(long = "min-ui-fps", default_value_t = 60)]
        min_ui_fps: u32,
    },
    Selftest,
    #[command(name = "fuzz-host")]
    FuzzHost {
        #[arg(long, default_value = "all")]
        target: String,
        #[arg(long, default_value_t = 256)]
        iterations: usize,
        #[arg(long)]
        corpus: Option<PathBuf>,
    },
    Stage,
    /// Sync files from a staging directory onto a disk image's `C:` partition.
    #[command(name = "sync-c-drive")]
    SyncCDrive {
        #[arg(long)]
        disk: PathBuf,
        #[arg(long)]
        dir: PathBuf,
    },
    #[command(name = "build-kernel")]
    BuildKernel,
    #[command(name = "build-user")]
    BuildUser,
    #[command(name = "build-dvm")]
    BuildDvm,
    #[command(name = "verify-dvm")]
    VerifyDvm,
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
}

#[derive(Clone, Subcommand)]
pub(crate) enum FormalContractsCommand {
    /// Validate the typed contract graph and generated documentation.
    Check,
    /// Regenerate the human-readable contract index from the typed graph.
    Generate,
    /// Run impacted native witnesses, batched by exact package/features.
    Test {
        /// Explicit changed paths; otherwise inspect the current worktree.
        #[arg(value_name = "PATH")]
        paths: Vec<PathBuf>,
    },
    /// Print the formal gates affected by the current worktree or named paths.
    Impact {
        /// Compare committed paths in BASE...HEAD (for CI); otherwise inspect
        /// the current worktree.
        #[arg(long)]
        base: Option<String>,
        #[arg(value_name = "PATH")]
        paths: Vec<PathBuf>,
    },
    /// Bind formal, build, and runtime evidence into one signed manifest.
    Evidence {
        #[arg(long, default_value = "pr")]
        profile: String,
        #[arg(long, default_value = "qemu-commercial")]
        topology: String,
        #[arg(long)]
        allow_dirty: bool,
        #[arg(long)]
        sign: bool,
    },
}

#[derive(Subcommand)]
enum ConfigCommand {
    Check,
    Show,
}

pub(crate) fn run() -> Result<()> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) if err.use_stderr() => return Err(err.into()),
        Err(err) => {
            err.print()?;
            return Ok(());
        }
    };

    if matches!(&cli.command, Some(XtaskCommand::DevPlan)) {
        let root = env_path("ROOT_DIR").unwrap_or_else(default_root_dir);
        return crate::dev::print_plan(&root);
    }
    if let Some(XtaskCommand::CostCheck { report, candidate }) = &cli.command {
        let root = env_path("ROOT_DIR").unwrap_or_else(default_root_dir);
        return crate::static_cost::run(&root, report.as_deref(), candidate.as_deref());
    }
    if let Some(XtaskCommand::AbiBranches { write }) = &cli.command {
        let root = env_path("ROOT_DIR").unwrap_or_else(default_root_dir);
        return crate::abi_branch_audit::run(&root, *write);
    }
    if let Some(XtaskCommand::Timeouts { write }) = &cli.command {
        let root = env_path("ROOT_DIR").unwrap_or_else(default_root_dir);
        return crate::timeout_audit::run(&root, *write);
    }
    if let Some(XtaskCommand::FormalContracts { command }) = &cli.command {
        let root = env_path("ROOT_DIR").unwrap_or_else(default_root_dir);
        return crate::formal_contracts::run(&root, command);
    }
    if cli.command.is_none() {
        Cli::command().print_help()?;
        println!();
        return Ok(());
    }

    let config = Config::from_env()?;

    // Commands that write build output reclaim expired output when they end,
    // pass or fail: a failed KVM run leaves the largest images behind.
    let produces_artifacts = !matches!(
        cli.command,
        Some(XtaskCommand::Clean { .. } | XtaskCommand::Config { .. } | XtaskCommand::SyncCDrive { .. })
    );
    if produces_artifacts {
        build::reclaim_before(&config);
    }
    let result = match cli.command {
        Some(XtaskCommand::Build { timings }) => build::build(&config, timings),
        Some(XtaskCommand::Check { timings }) => build::check(&config, timings),
        Some(XtaskCommand::Clean {
            stale,
            scratch,
            auto,
            dry_run,
        }) => build::clean(&config, stale, scratch, auto, dry_run),
        Some(XtaskCommand::BuildUsbGpt {
            output,
            esp_dir,
            esp_mib,
            l0_ext4,
            data_dir,
            data_mib,
        }) => crate::disk_image::write_usb_appliance_gpt_image(
            &output, &esp_dir, esp_mib, &l0_ext4, &data_dir, data_mib,
        ),
        Some(XtaskCommand::DevPlan) => unreachable!("dev-plan returned before loading config"),
        Some(XtaskCommand::CostCheck { .. }) => {
            unreachable!("cost-check returned before loading config")
        }
        Some(XtaskCommand::AbiBranches { .. }) => {
            unreachable!("abi-branches returned before loading config")
        }
        Some(XtaskCommand::Timeouts { .. }) => {
            unreachable!("timeouts returned before loading config")
        }
        Some(XtaskCommand::FormalContracts { .. }) => {
            unreachable!("formal-contracts returned before loading config")
        }
        Some(XtaskCommand::KvmSmoke { args }) => kvm::kvm_smoke_command(&config, args.into_iter()),
        Some(XtaskCommand::CloudHypervisorSmoke { vmm, firmware, block }) => {
            kvm::cloud_hypervisor_smoke(&config, &vmm, &firmware, block)
        }
        Some(XtaskCommand::KvmRun {
            build_image,
            rustos_vcpus,
            no_auto_verify,
            physical_usb,
            physical_gpu,
            gpu_firmware,
            vfio_devices,
            wifi_config,
            headless,
            no_network,
            actual_size,
            writable_storage,
            os_disk,
            dvm_gpu_rpc,
            no_dvm_gpu_rpc,
            disks,
        }) => {
            let _ = dvm_gpu_rpc;
            kvm::kvm_run_command(
                &config,
                build_image,
                rustos_vcpus,
                !no_auto_verify,
                physical_usb,
                physical_gpu,
                gpu_firmware,
                vfio_devices,
                wifi_config,
                headless,
                no_network,
                !actual_size,
                writable_storage || os_disk.is_some() || !disks.is_empty(),
                os_disk,
                disks,
                !no_dvm_gpu_rpc,
            )
        }
        Some(XtaskCommand::Bench {
            baseline,
            compare,
            rustos_vcpus,
            isolate_probe,
            ipc_max_cycles,
            linux_guest,
            linux_baseline,
        }) => {
            if linux_guest {
                let suite = isolate_probe
                    .as_deref()
                    .context("--linux-guest requires --isolate-probe <suite>")?;
                crate::bench::linux_guest(&config, suite, rustos_vcpus)
            } else {
                crate::bench::bench(
                    &config, baseline.as_deref(), compare.as_deref(), rustos_vcpus,
                    isolate_probe.as_deref(), ipc_max_cycles, linux_baseline.as_deref(),
                )
            }
        },
        Some(XtaskCommand::BenchComponents { rustos_vcpus, timeout }) => {
            crate::bench::bench_components(&config, rustos_vcpus, timeout)
        }
        Some(XtaskCommand::Soak {
            runs,
            rustos_vcpus,
            isolate_probe,
        }) => crate::soak::soak(&config, runs, rustos_vcpus, isolate_probe.as_deref()),
        Some(XtaskCommand::Verify {
            gate,
            repeat,
            rustos_vcpus,
            min_ui_fps,
        }) => {
            anyhow::ensure!(
                (1..=64).contains(&repeat),
                "--repeat must be in 1..=64, got {repeat}"
            );
            verify::verify(&config, gate, repeat, rustos_vcpus, min_ui_fps)
        }
        Some(XtaskCommand::Selftest) => testinfra::selftest(&config),
        Some(XtaskCommand::FuzzHost {
            target,
            iterations,
            corpus,
        }) => testinfra::fuzz_host(&config, &target, iterations, corpus.as_deref()),
        Some(XtaskCommand::Stage) => stage::stage(&config),
        Some(XtaskCommand::SyncCDrive { disk, dir }) => {
            crate::disk_image::sync_c_drive_dir(&disk, &dir)
        }
        Some(XtaskCommand::BuildKernel) => build::build_nucleus(&config),
        Some(XtaskCommand::BuildUser) => build::build_user(&config),
        Some(XtaskCommand::BuildDvm) => kvm::build_dvm_command(&config),
        Some(XtaskCommand::VerifyDvm) => kvm::verify_dvm_command(&config),
        Some(XtaskCommand::Config { command }) => match command {
            ConfigCommand::Check => config_mod::check(&config),
            ConfigCommand::Show => config_mod::show(&config),
        },
        None => unreachable!("missing command returned before loading config"),
    };
    if produces_artifacts {
        build::reclaim_after(&config);
    }
    result
}
