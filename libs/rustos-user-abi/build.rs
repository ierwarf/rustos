//! Emits the diagnostic timeout scale selected for this build.
//!
//! `RUSTOS_TIMEOUT_EXPOSE_SCALE=<n>` multiplies every IPC timeout class in
//! `timeouts.rs` by `n`, so a path that only survives because a timer expires
//! shows up as a long stall instead of a short, forgiven delay. The kernel and
//! every service include this crate, so one environment value keeps their
//! limits ordered. Unset means 1, the product value.

use std::{env, fs, path::PathBuf};

const VARIABLE: &str = "RUSTOS_TIMEOUT_EXPOSE_SCALE";
/// Largest accepted scale. The largest class ceiling is 30 s, and a `u32`
/// millisecond argument must still hold the scaled value.
const MAX_SCALE: u64 = 100;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-env-changed={VARIABLE}");
    println!("cargo:rerun-if-changed=build.rs");
    let scale = match env::var(VARIABLE) {
        Ok(text) if text.is_empty() => 1,
        Ok(text) => text
            .parse::<u64>()
            .ok()
            .filter(|value| (1..=MAX_SCALE).contains(value))
            .ok_or_else(|| format!("{VARIABLE} must be an integer in 1..={MAX_SCALE}, got {text:?}"))?,
        Err(env::VarError::NotPresent) => 1,
        Err(error) => return Err(format!("{VARIABLE} is not readable: {error}").into()),
    };
    let out = PathBuf::from(env::var_os("OUT_DIR").ok_or("cargo must set OUT_DIR")?);
    fs::write(
        out.join("timeout_scale.rs"),
        format!("pub const TIMEOUT_EXPOSE_SCALE: u64 = {scale};\n"),
    )?;
    Ok(())
}
