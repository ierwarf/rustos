use std::path::PathBuf;

fn main() {
    println!("cargo:rustc-link-arg-bin=loaderd=-nostartfiles");
    println!("cargo:rustc-link-arg-bin=loaderd=-static-pie");
    println!("cargo:rustc-link-arg-bin=loaderd=-Wl,--no-dynamic-linker");
    println!("cargo:rustc-link-arg-bin=loaderd=-Wl,-e,_start");

    // The platform profile every Windows process sees is decided here, from
    // the same `ui.conf` sections uiserver reads, and embedded as the exact
    // bytes loaderd publishes to Ring0. An invalid profile fails the build.
    let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let source = manifest.join("../..").join(platform_profile::SOURCE_PATH);
    println!("cargo:rerun-if-changed={}", source.display());
    let text = std::fs::read_to_string(&source)
        .unwrap_or_else(|error| panic!("{}: {error}", source.display()));
    let profile = platform_profile::parse_text(&text)
        .unwrap_or_else(|error| panic!("{}: {error}", source.display()));
    let platform = profile.to_windows().unwrap_or_else(|error| {
        panic!("{}: platform profile is not representable: {error:?}", source.display())
    });
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("out dir")).join("windows_platform.bin");
    std::fs::write(&out, platform.encode()).unwrap_or_else(|error| panic!("{}: {error}", out.display()));
}
