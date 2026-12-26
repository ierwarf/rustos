use std::path::PathBuf;

mod shared {
    include!("../../tools/build_log_cfg.rs");
}

fn main() {
    let logging_path = PathBuf::from("../../config/rustos.toml");
    let log_cfg_path = PathBuf::from("../../tools/build_log_cfg.rs");
    shared::emit_project_config_rerun(&logging_path);
    println!("cargo:rerun-if-changed={}", log_cfg_path.display());
    println!("cargo:rustc-check-cfg=cfg(rustos_building_kernel_compat)");
    println!("cargo:rustc-check-cfg=cfg(rustos_boot_image)");
    println!("cargo:rustc-check-cfg=cfg(rustos_kcov)");
    println!("cargo:rustc-cfg=rustos_building_kernel_compat");

    let logging =
        shared::read_project_config(&logging_path).expect("failed to read shared RustOS config");
    shared::emit_log_cfgs(&logging);
    shared::emit_boot_trace_cfg(&logging);
}
