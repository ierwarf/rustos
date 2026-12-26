use std::env;
use std::process::Command;

use crate::Result;
use crate::config::Config;
use crate::util::{env_string, run_command};

pub(crate) fn run_cargo_kernel_rustc(
    config: &Config,
    package: &str,
    rustc_args: &[String],
) -> Result<()> {
    let mut command = Command::new(&config.cargo);
    command
        .arg("rustc")
        .arg("--manifest-path")
        .arg(&config.workspace_manifest);
    for flag in &config.kernel_cargo_zflags {
        command.arg(flag);
    }
    command
        .arg("-p")
        .arg(package)
        .arg("--bin")
        .arg(package)
        .arg("--target")
        .arg(&config.kernel_target)
        .arg("--release")
        .arg("--");
    for arg in rustc_args {
        command.arg(arg);
    }
    apply_kernel_cargo_env(config, &mut command);
    run_command(&mut command)?;
    Ok(())
}

pub(crate) fn run_cargo_kernel_check(config: &Config, package: &str) -> Result<()> {
    let mut command = Command::new(&config.cargo);
    command
        .arg("check")
        .arg("--manifest-path")
        .arg(&config.workspace_manifest);
    for flag in &config.kernel_cargo_zflags {
        command.arg(flag);
    }
    command
        .arg("-p")
        .arg(package)
        .arg("--target")
        .arg(&config.kernel_target);
    apply_kernel_cargo_env(config, &mut command);
    run_command(&mut command)?;
    Ok(())
}

pub(crate) fn apply_kernel_cargo_env<'a>(
    config: &Config,
    command: &'a mut Command,
) -> &'a mut Command {
    let uses_sccache = rustc_wrapper_is_sccache(config);
    apply_owned_target_rustflags(command, &kernel_rustflags_env(config));
    command
        .env("CARGO_TARGET_DIR", &config.cargo_target_dir)
        .env("RUSTOS_CONFIG", &config.project_config_path)
        .env(
            "RUSTOS_LOCK_TELEMETRY",
            config.project.lock_telemetry.enabled.to_string(),
        )
        .env(
            "RUSTOS_LOCK_PHASE_PROFILE",
            config.project.lock_telemetry.phase_profile.to_string(),
        )
        .env(
            "RUSTOS_SCHEDULER_PHASE_PROFILE",
            config.project.scheduler_telemetry.phase_profile.to_string(),
        )
        .env(
            "RUSTOS_SYSCALL_PHASE_PROFILE",
            config.project.syscall_telemetry.phase_profile.to_string(),
        )
        .env(
            "RUSTOS_IPC_PHASE_PROFILE",
            config.project.ipc_telemetry.phase_profile.to_string(),
        )
        .env(
            "RUSTOS_LIFECYCLE_TRACE",
            config.project.lifecycle_telemetry.phase_profile.to_string(),
        )
        .env(
            "RUSTOS_USERMEM_PHASE_PROFILE",
            config.project.usermem_telemetry.phase_profile.to_string(),
        )
        .env(
            "RUSTOS_LOCK_TELEMETRY_WARN_WAIT_CYCLES",
            config.project.lock_telemetry.warn_wait_cycles.to_string(),
        )
        .env(
            "RUSTOS_LOCK_TELEMETRY_WARN_HOLD_CYCLES",
            config.project.lock_telemetry.warn_hold_cycles.to_string(),
        )
        .env(
            "CARGO_INCREMENTAL",
            if config.project.kernel.build.incremental && !uses_sccache {
                "1"
            } else {
                "0"
            },
        );
    if uses_sccache {
        command
            .env("RUSTC_WRAPPER", "")
            .env("CARGO_BUILD_RUSTC_WRAPPER", "");
    }
    command
}

/// Cargo prioritizes encoded flags over RUSTFLAGS. Owned target hardening must
/// clear that higher-priority channel, not just append mandatory string flags.
pub(crate) fn apply_owned_target_rustflags<'a>(
    command: &'a mut Command,
    flags: &str,
) -> &'a mut Command {
    command
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env("RUSTFLAGS", flags)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn owned_flags_remove_encoded_override_from_the_child_environment() {
        let mut command = Command::new("cargo");
        command.env("CARGO_ENCODED_RUSTFLAGS", "-Z\x1fcf-protection=none");
        apply_owned_target_rustflags(&mut command, "-Z cf-protection=branch -C jump-tables=n");
        let environment: Vec<_> = command.get_envs().collect();
        assert!(environment.contains(&(OsStr::new("CARGO_ENCODED_RUSTFLAGS"), None)));
        assert!(environment.contains(&(
            OsStr::new("RUSTFLAGS"),
            Some(OsStr::new("-Z cf-protection=branch -C jump-tables=n"))
        )));
    }
}

pub(crate) fn kernel_rustflags_env(config: &Config) -> String {
    let inherited = env::var("RUSTFLAGS").unwrap_or_default();
    let mut flags = config.project.kernel.build.rustflags(&inherited);
    if config.project.kernel.build.kcov {
        flags.push_str(
            " --cfg rustos_kcov -C passes=sancov-module -C llvm-args=-sanitizer-coverage-level=3 -C llvm-args=-sanitizer-coverage-trace-pc -C llvm-args=-sanitizer-coverage-trace-compares",
        );
    }
    flags
}

fn rustc_wrapper_is_sccache(config: &Config) -> bool {
    env_string("RUSTC_WRAPPER")
        .or_else(|| env_string("CARGO_BUILD_RUSTC_WRAPPER"))
        .or_else(|| configured_rustc_wrapper(config))
        .is_some_and(|wrapper| wrapper.contains("sccache"))
}

fn configured_rustc_wrapper(config: &Config) -> Option<String> {
    let cargo_config = config.root_dir.join(".cargo/config.toml");
    let text = fs_err::read_to_string(cargo_config).ok()?;
    let parsed = toml::from_str::<toml::Value>(&text).ok()?;
    parsed
        .get("build")
        .and_then(|build| build.get("rustc-wrapper"))
        .and_then(toml::Value::as_str)
        .map(str::to_owned)
}
