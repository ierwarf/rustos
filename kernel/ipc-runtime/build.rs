// GENERATED: this build script uses only the phase-profile portion of the shared cfg emitter.
#[allow(dead_code)]
mod shared {
    include!("../../tools/build_log_cfg.rs");
}

fn main() {
    println!("cargo:rustc-check-cfg=cfg(rustos_boot_image)");
    println!("cargo:rustc-check-cfg=cfg(rustos_ipc_phase_profile)");
    println!("cargo:rerun-if-changed=../../tools/build_log_cfg.rs");
    let path = std::path::Path::new("../../config/rustos.toml");
    shared::emit_project_config_rerun(path);
    let source = shared::read_project_config(path).expect("failed to read shared RustOS config");
    shared::emit_phase_profile_cfgs(&source);
}
