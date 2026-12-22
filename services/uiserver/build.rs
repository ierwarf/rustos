use std::env;
use std::error::Error;
use std::path::{Path, PathBuf};

// GENERATED: the build script compiles the runtime module only to bake the
// glyph atlas; it uses a subset of the module's items.
#[allow(dead_code)]
#[path = "src/glyph_atlas.rs"]
mod glyph_atlas;
// GENERATED: only the configuration parser is needed at build time.
#[allow(dead_code)]
#[path = "src/ui_config.rs"]
mod ui_config;
#[path = "src/cursor_sprites.rs"]
mod cursor_sprites;

mod shared {
    include!("../../tools/build_log_cfg.rs");
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rustc-check-cfg=cfg(rustos_ui_soft_wake)");
    println!("cargo:rerun-if-env-changed=RUSTOS_UI_COMPOSED_WAIT");
    // The forwarding worker remains available for signed A/B builds only.
    match env::var("RUSTOS_UI_COMPOSED_WAIT").as_deref() {
        Err(env::VarError::NotPresent) | Ok("1") => println!("cargo:rustc-cfg=rustos_ui_soft_wake"),
        Ok("0") => {}
        _ => return Err("RUSTOS_UI_COMPOSED_WAIT must be 0 or 1".into()),
    }
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("failed to resolve repo root from CARGO_MANIFEST_DIR")?;
    println!("cargo:rerun-if-changed=src/ui_config.rs");
    println!("cargo:rerun-if-changed=src/glyph_atlas.rs");
    let logging_path = repo_root.join("config/rustos.toml");
    let log_cfg_path = repo_root.join("tools/build_log_cfg.rs");

    shared::emit_project_config_rerun(&logging_path);
    println!("cargo:rerun-if-changed={}", log_cfg_path.display());
    let logging = shared::read_project_config(&logging_path)?;
    shared::emit_log_cfgs(&logging);
    build_bundled_atlases(&repo_root.join("assets/ui/bundle"))?;
    println!("cargo:rerun-if-changed=src/cursor_sprites.rs");
    println!("cargo:rerun-if-changed=assets/cursor/cursor_motion_alpha.bin");
    let bounds = cursor_sprites::build_texel_bounds().ok_or("empty cursor sprite")?;
    std::fs::write(PathBuf::from(env::var("OUT_DIR")?).join("cursor_texel_bounds.rs"), format!("{bounds:?}\n"))?;
    Ok(())
}

/// Compile the shipped, licensed faces into the same atlas representation used
/// by custom runtime fonts. Target startup does no file I/O or font parsing.
fn build_bundled_atlases(bundle: &Path) -> Result<(), Box<dyn Error>> {
    use std::fmt::Write;
    let config_path = bundle.join("ui.conf");
    println!("cargo:rerun-if-changed={}", config_path.display());
    let config_bytes = ui_config::read_bounded(&config_path, ui_config::MAX_CONFIG_BYTES)?;
    let config =
        ui_config::parse(std::str::from_utf8(&config_bytes)?).map_err(|err| err.to_string())?;
    let out = PathBuf::from(env::var("OUT_DIR")?);
    let mut generated = String::from(
        "fn make_bundled_assets() -> UiAssets {\nlet mut atlases = BTreeMap::new();\n",
    );
    let mut faces = std::collections::BTreeMap::new();
    for role in ui_config::FontRole::ALL {
        let spec = config.fonts.get(&role).ok_or("bundled font role missing")?;
        let path = bundle.join(&spec.file);
        if !faces.contains_key(&path) {
            println!("cargo:rerun-if-changed={}", path.display());
            let bytes = ui_config::read_bounded(&path, ui_config::MAX_FONT_FILE_BYTES)?;
            let face = fontdue::Font::from_bytes(bytes, fontdue::FontSettings::default())?;
            faces.insert(path.clone(), face);
        }
        let scaled_spec = spec.scaled(config.display_scale_percent);
        let atlas = glyph_atlas::build_atlas(&faces[&path], &scaled_spec)?;
        let alpha_name = format!("{role:?}.alpha");
        std::fs::write(out.join(&alpha_name), &atlas.alpha)?;
        writeln!(generated, "atlases.insert(FontRole::{role:?}, GlyphAtlas {{ glyphs: std::borrow::Cow::Borrowed(&[")?;
        for glyph in atlas.glyphs.iter() {
            writeln!(generated, "crate::glyph_atlas::GlyphMetrics {{ width: {}, height: {}, advance: {}, atlas_offset: {} }},", glyph.width, glyph.height, glyph.advance, glyph.atlas_offset)?;
        }
        writeln!(generated, "] ), alpha: std::borrow::Cow::Borrowed(include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{alpha_name}\"))), line_height: {}, cell_width: {}, monospace: {}, fallback: None }});", atlas.line_height, atlas.cell_width, atlas.monospace)?;
    }
    writeln!(
        generated,
        "UiAssets {{ atlases, display_scale_percent: {}, layout: crate::ui_config::{:?}, clock_utc_offset_minutes: {}, summary: String::from(\"bundled build-time atlases\"), config: None, faces: BTreeMap::new() }}\n}}",
        config.display_scale_percent, config.layout, config.clock_utc_offset_minutes
    )?;
    std::fs::write(out.join("ui_bundled_atlases.rs"), generated)?;
    Ok(())
}
