//! UI assets start with build-time bundled atlases and the bundled clock offset.
//! Configured assets load off the UI thread; the main loop explicitly promotes
//! them between frames. Failed or unavailable overrides retain usable text.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

use crate::app::{ConsoleWindow, DesktopSurfaceCache};
use crate::boot_volume::{self, Attempt};
use crate::glyph_atlas::{build_atlas, GlyphAtlas};
use crate::startup::Dependency;
use crate::sys::{spawn_ui_thread, UiThreadRole};
use crate::ui_config::{self, FontRole, MAX_CONFIG_BYTES, MAX_FONT_FILE_BYTES};
use crate::ui_scale::{self, UiScale};
use crate::wayland::WaylandCompositor;

pub(crate) struct UiAssets {
    atlases: BTreeMap<FontRole, GlyphAtlas>,
    display_scale_percent: u32,
    layout: ui_config::UiLayoutConfig,
    clock_utc_offset_minutes: i32,
    /// One line for the boot log: what loaded.
    summary: String,
    /// Retained config and parsed font faces so dynamic runtime DPI scale
    /// changes can re-rasterize glyph atlases without disk I/O.
    config: Option<ui_config::UiConfig>,
    faces: BTreeMap<PathBuf, Arc<fontdue::Font>>,
}

/// Why a load failed, which decides whether trying again can help.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum LoadError {
    /// A file could not be read. The loader reads only after vfsd reports the
    /// boot volume ready, so this is authoritative unless the volume was
    /// replaced under the read (`boot_volume::read_when_ready` handles that).
    Io(String),
    /// The files were read but are not a valid asset set; retrying cannot help.
    Invalid(String),
}

/// What the loader thread reports to the main loop.
pub(crate) enum AssetLoad {
    Ready(UiAssets),
    Failed(String),
}

struct AssetStore {
    configured: RwLock<Option<Arc<UiAssets>>>,
    revision: AtomicU64,
}

impl AssetStore {
    const fn new() -> Self {
        Self {
            configured: RwLock::new(None),
            revision: AtomicU64::new(1),
        }
    }

    fn assets(&self) -> Arc<UiAssets> {
        if let Ok(guard) = self.configured.read() {
            if let Some(assets) = guard.as_ref() {
                return Arc::clone(assets);
            }
        }
        Arc::clone(bundled_assets())
    }

    fn invalidate_caches(
        &self,
        desktop: &mut DesktopSurfaceCache,
        consoles: &mut [ConsoleWindow],
    ) {
        desktop.invalidate_chrome();
        desktop.clock_checked = None;
        for window in consoles {
            window.terminal_dirty = true;
            window.invalidate_surface();
        }
        // ORDERING: Release publishes the updated asset store before readers
        // observe the incremented revision.
        self.revision.fetch_add(1, Ordering::Release);
    }

    // Only the UI thread promotes, before any drawing in that loop iteration.
    // No renderer can see new geometry with old retained cache revisions.
    fn promote_with_visibility(
        &self,
        loaded: UiAssets,
        desktop: &mut DesktopSurfaceCache,
        consoles: &mut [ConsoleWindow],
        non_ascii_visible: bool,
    ) -> bool {
        let Ok(mut guard) = self.configured.write() else {
            return false;
        };
        if guard.is_some() {
            return false;
        }
        let baseline = bundled_assets();
        let needs_invalidation = !loaded.same_ascii_state(baseline)
            || (non_ascii_visible && loaded.fallback_differs(baseline));
        let loaded_scale = loaded.display_scale();
        *guard = Some(Arc::new(loaded));
        drop(guard);
        let scale_changed = ui_scale::set(loaded_scale);
        if needs_invalidation || scale_changed {
            self.invalidate_caches(desktop, consoles);
            true
        } else {
            false
        }
    }

    fn promote(
        &self,
        loaded: UiAssets,
        desktop: &mut DesktopSurfaceCache,
        consoles: &mut [ConsoleWindow],
    ) -> bool {
        self.promote_with_visibility(loaded, desktop, consoles, true)
    }

    /// Dynamically updates the active UI scale, re-rasterizing loaded font
    /// atlases in memory when available, invalidating retained chrome/console
    /// caches, and notifying the Wayland compositor.
    fn apply_scale(
        &self,
        scale: UiScale,
        desktop: &mut DesktopSurfaceCache,
        consoles: &mut [ConsoleWindow],
        wayland: Option<&mut WaylandCompositor>,
    ) -> bool {
        let scale_changed = ui_scale::set(scale);
        let mut fonts_updated = false;
        if let Ok(mut guard) = self.configured.write() {
            if let Some(current) = guard.as_ref() {
                if current.display_scale_percent != scale.percent() {
                    if let Some(rescaled) = current.rescaled(scale) {
                        *guard = Some(Arc::new(rescaled));
                        fonts_updated = true;
                    }
                }
            }
        }
        let wayland_changed = wayland
            .map(|compositor| compositor.set_output_scale(scale.wayland_output_scale()))
            .unwrap_or(false);
        if scale_changed || fonts_updated || wayland_changed {
            self.invalidate_caches(desktop, consoles);
            true
        } else {
            false
        }
    }
}

static ASSETS: AssetStore = AssetStore::new();
static BUNDLED: OnceLock<Arc<UiAssets>> = OnceLock::new();
include!(concat!(env!("OUT_DIR"), "/ui_bundled_atlases.rs"));

pub(crate) fn bundled_assets() -> &'static Arc<UiAssets> {
    BUNDLED.get_or_init(|| Arc::new(make_bundled_assets()))
}

pub(crate) fn asset_revision() -> u64 {
    // ORDERING: Acquire pairs with the Release increment in `invalidate_caches`.
    ASSETS
        .revision
        .load(Ordering::Acquire)
        .wrapping_add(ui_scale::revision().saturating_sub(1))
}

pub(crate) fn has_non_ascii_cached_text(
    launchers: &[crate::app::LauncherProgram],
    consoles: &[ConsoleWindow],
    wayland: &[crate::wayland::WaylandWindowSnapshot],
) -> bool {
    launchers.iter().any(|p| !p.title.is_ascii())
        || consoles.iter().any(|w| !w.title.is_ascii())
        || wayland.iter().any(|w| !w.title.is_ascii())
}

/// Promotes loaded assets into the store, skipping full cache invalidation when
/// scale, layout, timezone, ASCII rasters, and every cached surface match.
pub(crate) fn promote_for_scene(
    loaded: UiAssets,
    desktop: &mut DesktopSurfaceCache,
    consoles: &mut [ConsoleWindow],
    wayland: &[crate::wayland::WaylandWindowSnapshot],
    launchers: &[crate::app::LauncherProgram],
) -> bool {
    let non_ascii_visible = has_non_ascii_cached_text(launchers, consoles, wayland);
    ASSETS.promote_with_visibility(loaded, desktop, consoles, non_ascii_visible)
}

/// Applies a new UI DPI scale dynamically between rendered frames.
pub(crate) fn apply_scale(
    scale: UiScale,
    desktop: &mut DesktopSurfaceCache,
    consoles: &mut [ConsoleWindow],
    wayland: Option<&mut WaylandCompositor>,
) -> bool {
    ASSETS.apply_scale(scale, desktop, consoles, wayland)
}

/// The total wait for the boot volume is the `Assets` dependency's owned
/// budget (`crate::startup::Dependency::policy`), so the published readiness
/// record and this loader can never disagree about when the loader gives up.
fn ready_budget() -> Duration {
    Dependency::Assets.policy().total_budget
}

/// The active set; bundled geometry and pixels are available without storage.
pub(crate) fn assets() -> Arc<UiAssets> {
    ASSETS.assets()
}

pub(crate) fn clock_utc_offset_minutes() -> i32 {
    assets().clock_utc_offset_minutes()
}

pub(crate) fn layout() -> ui_config::UiLayoutConfig {
    assets().layout()
}

/// Where the `ui-assets` data package installs its configuration. runtimed
/// launches uiserver with a fixed environment, so the variable below is an
/// override for development rather than something the image has to set.
const INSTALLED_CONFIG_PATH: &str = "/assets/ui/ui.conf";

fn config_path() -> PathBuf {
    std::env::var_os("RUSTOS_UI_CONFIG")
        .map_or_else(|| PathBuf::from(INSTALLED_CONFIG_PATH), PathBuf::from)
}

#[cfg(test)]
pub(crate) fn repo_bundle_config() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/ui/bundle/ui.conf")
}

/// Load the assets on a background thread, retrying while the boot volume is
/// not readable yet. The channel transfers ownership to the UI loop; the
/// loader never publishes fonts in the middle of rendering a frame.
pub(crate) fn start_asset_loader() -> Receiver<AssetLoad> {
    let (sender, receiver) = mpsc::channel();
    let spawned = spawn_ui_thread(
        UiThreadRole::Background,
        "uiserver-asset-loader",
        move || {
            let started = Instant::now();
            let path = config_path();
            let mut waited = false;
            let startup = crate::startup::global();
            startup.begin(Dependency::Assets);
            let outcome = load_after_volume_ready(&path, &mut waited);
            let elapsed_ms = started.elapsed().as_millis();
            match &outcome {
                Ok(_) => startup.succeed(Dependency::Assets),
                // Bundled typography is a complete fallback, so the desktop
                // degrades instead of failing; the record still says why.
                Err(_) => {
                    startup.fail(Dependency::Assets, libc::ENOENT, false);
                }
            }
            let report = match outcome {
                Ok(loaded) => {
                    let summary = format!("{} elapsed_ms={elapsed_ms}", loaded.summary());
                    crate::sys::diag_line(format!("uiserver: ui assets loaded {summary}"));
                    AssetLoad::Ready(loaded)
                }
                Err(message) => AssetLoad::Failed(format!(
                    "unavailable, keeping bundled text: {message} elapsed_ms={elapsed_ms}"
                )),
            };
            let _ = sender.send(report);
            crate::ui_wait::wake_main_loop();
        },
    );
    if spawned.is_err() {
        // The thread could not start; with no sender left the channel just
        // disconnects and the server retains bundled typography.
        crate::sys::diag_line("uiserver: ui asset loader thread failed to start");
    }
    receiver
}

/// Load the assets once vfsd reports the boot volume ready, and again only if
/// the volume was replaced under a failed read. On a host with no RustOS boot
/// volume there is no readiness edge to wait for: read once.
fn load_after_volume_ready(path: &Path, waited: &mut bool) -> Result<UiAssets, String> {
    let attempt = || match UiAssets::load(path) {
        Ok(loaded) => Attempt::Done(loaded),
        Err(LoadError::Io(message)) => Attempt::Unreadable(message),
        Err(LoadError::Invalid(message)) => Attempt::Terminal(message),
    };
    if !crate::sys::running_on_rustos() {
        return match attempt() {
            Attempt::Done(loaded) => Ok(loaded),
            Attempt::Terminal(message) | Attempt::Unreadable(message) => Err(message),
        };
    }
    let mut watch = boot_volume::open()
        .map_err(|errno| format!("boot-volume readiness unavailable errno={errno}"))?;
    if !std::mem::replace(waited, true) {
        crate::sys::diag_line("uiserver: ui assets wait for the boot volume".to_string());
    }
    boot_volume::read_when_ready(&mut watch, ready_budget(), attempt)
        .map_err(|failure| failure.message().to_string())
}

/// Parse the fallback face once, however many roles name it.
fn load_fallback_face(
    faces: &mut BTreeMap<PathBuf, Arc<fontdue::Font>>,
    path: &Path,
) -> Result<Arc<fontdue::Font>, String> {
    if let Some(face) = faces.get(path) {
        return Ok(Arc::clone(face));
    }
    let bytes = ui_config::read_bounded(path, MAX_FONT_FILE_BYTES)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    // Captions are drawn one `char` at a time, so GSUB-only glyphs are unused.
    let settings = fontdue::FontSettings {
        load_substitutions: false,
        ..fontdue::FontSettings::default()
    };
    let face = Arc::new(
        fontdue::Font::from_bytes(bytes, settings)
            .map_err(|err| format!("cannot parse {}: {err}", path.display()))?,
    );
    faces.insert(path.to_path_buf(), Arc::clone(&face));
    Ok(face)
}

fn read_error(path: &Path, what: &str, err: &std::io::Error) -> LoadError {
    let message = format!("cannot read {what}{}: {err}", path.display());
    // An oversized file stays oversized. Anything else, including "no such
    // file" and "no such device", can be the boot volume not being published
    // yet, so the retry budget decides when to stop waiting.
    match err.kind() {
        std::io::ErrorKind::InvalidData => LoadError::Invalid(message),
        _ => LoadError::Io(message),
    }
}

impl UiAssets {
    pub(crate) fn load(config_path: &Path) -> Result<Self, LoadError> {
        let text = ui_config::read_bounded(config_path, MAX_CONFIG_BYTES)
            .map_err(|err| read_error(config_path, "", &err))?;
        let text = String::from_utf8(text)
            .map_err(|_| LoadError::Invalid(format!("{} is not UTF-8", config_path.display())))?;
        let config = ui_config::parse(&text).map_err(|err| {
            LoadError::Invalid(format!("invalid {}: {err}", config_path.display()))
        })?;
        let base = config_path.parent().unwrap_or(Path::new("."));

        // Several roles may share one face; parse each file once.
        let mut faces: BTreeMap<PathBuf, Arc<fontdue::Font>> = BTreeMap::new();
        let mut atlases = BTreeMap::new();
        for (role, spec) in &config.fonts {
            let path = base.join(&spec.file);
            if !faces.contains_key(&path) {
                let bytes = ui_config::read_bounded(&path, MAX_FONT_FILE_BYTES)
                    .map_err(|err| read_error(&path, "font ", &err))?;
                // Only printable ASCII is ever rasterized, one `char` at a time
                // (`build_atlas`), so GSUB-only glyphs (ligatures, stylistic
                // alternates) are unreachable. fontdue outlines every cmap glyph
                // and, by default, every GSUB glyph as well; skipping the latter
                // shortens the boot-time parse without changing any rasterized
                // pixel (`build_time_and_runtime_atlases_have_identical_geometry_and_pixels`).
                let settings = fontdue::FontSettings {
                    load_substitutions: false,
                    ..fontdue::FontSettings::default()
                };
                let face = fontdue::Font::from_bytes(bytes, settings)
                    .map_err(|err| {
                        LoadError::Invalid(format!("cannot parse font {}: {err}", path.display()))
                    })?;
                faces.insert(path.clone(), Arc::new(face));
            }
            let scaled_spec = spec.scaled(config.display_scale_percent);
            let mut atlas = build_atlas(&faces[&path], &scaled_spec)
                .map_err(|err| LoadError::Invalid(format!("font {}: {err}", path.display())))?;
            if let Some(fallback) = &spec.fallback {
                let fallback_path = base.join(fallback);
                // Hangul captions are an enhancement: without the face the
                // role keeps drawing `?`, and everything else still loads.
                match load_fallback_face(&mut faces, &fallback_path) {
                    Ok(face) => atlas = atlas.with_fallback(face, &scaled_spec, &faces[&path]),
                    Err(message) => crate::sys::diag_line(format!(
                        "uiserver: fallback font unavailable role={role:?}: {message}"
                    )),
                }
            }
            atlases.insert(*role, atlas);
        }
        let summary = format!(
            "loaded config={} fonts={} files={} scale_percent={} utc_offset_minutes={}",
            config_path.display(),
            atlases.len(),
            faces.len(),
            config.display_scale_percent,
            config.clock_utc_offset_minutes
        );
        let retained_faces = config
            .fonts
            .values()
            .flat_map(|spec| std::iter::once(&spec.file).chain(spec.fallback.as_ref()))
            .filter_map(|file| {
                faces
                    .get(&base.join(file))
                    .map(|face| (file.clone(), Arc::clone(face)))
            })
            .collect();
        Ok(Self {
            atlases,
            display_scale_percent: config.display_scale_percent,
            layout: config.layout,
            clock_utc_offset_minutes: config.clock_utc_offset_minutes,
            summary,
            config: Some(config),
            faces: retained_faces,
        })
    }

    pub(crate) fn rescaled(&self, scale: UiScale) -> Option<Self> {
        let config = self.config.as_ref()?;
        let mut atlases = BTreeMap::new();
        for (role, spec) in &config.fonts {
            let face = self.faces.get(&spec.file)?;
            let scaled_spec = spec.scaled(scale.percent());
            let mut atlas = build_atlas(face, &scaled_spec).ok()?;
            if let Some(fallback) = spec.fallback.as_ref().and_then(|file| self.faces.get(file)) {
                atlas = atlas.with_fallback(Arc::clone(fallback), &scaled_spec, face);
            }
            atlases.insert(*role, atlas);
        }
        Some(Self {
            atlases,
            display_scale_percent: scale.percent(),
            layout: self.layout,
            clock_utc_offset_minutes: self.clock_utc_offset_minutes,
            summary: format!("rescaled runtime atlases scale_percent={}", scale.percent()),
            config: Some(config.clone()),
            faces: self.faces.clone(),
        })
    }

    pub(crate) fn same_ascii_state(&self, other: &Self) -> bool {
        self.display_scale_percent == other.display_scale_percent
            && self.layout == other.layout
            && self.clock_utc_offset_minutes == other.clock_utc_offset_minutes
            && FontRole::ALL.iter().all(|&role| match (self.atlas(role), other.atlas(role)) {
                (Some(a), Some(b)) => a.same_ascii_raster(b),
                (None, None) => true,
                _ => false,
            })
    }

    pub(crate) fn fallback_differs(&self, other: &Self) -> bool {
        FontRole::ALL.iter().any(|&role| {
            let a = self.atlas(role).and_then(|atlas| atlas.fallback.as_ref());
            let b = other.atlas(role).and_then(|atlas| atlas.fallback.as_ref());
            match (a, b) {
                (None, None) => false,
                (Some(a), Some(b)) => !Arc::ptr_eq(a, b),
                _ => true,
            }
        })
    }

    pub(crate) fn display_scale(&self) -> UiScale {
        UiScale::new(self.display_scale_percent).unwrap_or_else(UiScale::default_scale)
    }

    pub(crate) fn layout(&self) -> ui_config::UiLayoutConfig {
        self.layout
    }

    pub(crate) fn atlas(&self, role: FontRole) -> Option<&GlyphAtlas> {
        self.atlases.get(&role)
    }

    pub(crate) fn clock_utc_offset_minutes(&self) -> i32 {
        self.clock_utc_offset_minutes
    }

    pub(crate) fn summary(&self) -> &str {
        &self.summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_bundle_loads_every_role() {
        let assets = bundled_assets();
        for role in FontRole::ALL {
            assert!(assets.atlas(role).is_some(), "{role:?} has no atlas");
        }
        assert!(assets.atlas(FontRole::Terminal).unwrap().monospace);
        assert!(!assets.atlas(FontRole::UiMedium).unwrap().monospace);
        assert_eq!(assets.summary(), "bundled build-time atlases");
    }

    #[test]
    fn build_time_and_runtime_atlases_have_identical_geometry_and_pixels() {
        let runtime = UiAssets::load(&repo_bundle_config()).expect("shipped runtime bundle");
        let bundled = bundled_assets();
        assert_eq!(
            bundled.clock_utc_offset_minutes(),
            runtime.clock_utc_offset_minutes()
        );
        for role in FontRole::ALL {
            let a = bundled.atlas(role).unwrap();
            let b = runtime.atlas(role).unwrap();
            assert_eq!(a.glyphs, b.glyphs, "{role:?} geometry");
            assert_eq!(a.alpha, b.alpha, "{role:?} pixels");
            assert_eq!(
                (a.line_height, a.cell_width, a.monospace),
                (b.line_height, b.cell_width, b.monospace)
            );
            assert!(matches!(a.alpha, std::borrow::Cow::Borrowed(_)));
            assert!(matches!(a.glyphs, std::borrow::Cow::Borrowed(_)));
        }
    }

    #[test]
    fn the_shipped_runtime_bundle_rasterizes_hangul_captions() {
        let runtime = UiAssets::load(&repo_bundle_config()).expect("shipped runtime bundle");
        for role in [FontRole::UiMedium, FontRole::UiLarge] {
            let atlas = runtime.atlas(role).unwrap();
            let fallback = atlas.fallback.as_ref().expect("Hangul fallback configured");
            for ch in ['가', '카', '톡', '힣', 'ㅋ'] {
                let glyph = fallback.glyph(ch).unwrap_or_else(|| panic!("{role:?} has no {ch}"));
                assert!(glyph.metrics.width > 0 && glyph.metrics.height == atlas.line_height);
                assert!(glyph.alpha.iter().any(|a| *a != 0), "{ch} has no ink");
            }
            assert!(fallback.glyph('A').is_some(), "ASCII subset is present");
            assert!(fallback.glyph('\u{1F600}').is_none(), "emoji is outside the subset");
        }
        assert!(runtime.atlas(FontRole::Terminal).unwrap().fallback.is_none());
        let rescaled = runtime.rescaled(UiScale::new(100).unwrap()).expect("rescale");
        assert!(rescaled.atlas(FontRole::UiMedium).unwrap().fallback.is_some());
    }

    #[test]
    fn identical_assets_without_non_ascii_skip_cache_invalidation() {
        let store = AssetStore::new();
        let mut desktop = DesktopSurfaceCache {
            background_valid: true,
            chrome_valid: true,
            clock_checked: Some(Instant::now()),
            ..DesktopSurfaceCache::default()
        };
        let mut windows = [ConsoleWindow::new(
            7,
            "Shell".into(),
            crate::canvas::Rect {
                x: 10,
                y: 10,
                width: 200,
                height: 100,
            },
            0,
        )];
        windows[0].surface_cache.valid = true;
        windows[0].terminal_dirty = false;
        let runtime = UiAssets::load(&repo_bundle_config()).expect("shipped runtime bundle");
        assert!(runtime.same_ascii_state(bundled_assets()));
        assert!(runtime.fallback_differs(bundled_assets()));
        assert!(!store.promote_with_visibility(runtime, &mut desktop, &mut windows, false));
        assert_eq!(store.revision.load(Ordering::Acquire), 1);
        assert!(desktop.chrome_valid);
        assert!(windows[0].surface_cache.valid);
        assert!(!windows[0].terminal_dirty);
        assert!(
            store
                .assets()
                .atlas(FontRole::UiMedium)
                .unwrap()
                .fallback
                .is_some(),
            "fallback face is still retained for future non-ASCII text"
        );
    }

    #[test]
    fn fallback_change_with_non_ascii_text_invalidates_caches() {
        let store = AssetStore::new();
        let mut desktop = DesktopSurfaceCache {
            background_valid: true,
            chrome_valid: true,
            ..DesktopSurfaceCache::default()
        };
        let runtime = UiAssets::load(&repo_bundle_config()).expect("shipped runtime bundle");
        assert!(store.promote_with_visibility(runtime, &mut desktop, &mut [], true));
        assert_eq!(store.revision.load(Ordering::Acquire), 2);
        assert!(!desktop.chrome_valid);
    }

    #[test]
    fn only_ui_loop_promotion_changes_revision_and_invalidates_caches_once() {
        let store = AssetStore::new();
        let mut desktop = DesktopSurfaceCache {
            background_valid: true,
            chrome_valid: true,
            clock_checked: Some(Instant::now()),
            ..DesktopSurfaceCache::default()
        };
        let mut windows = [ConsoleWindow::new(
            7,
            "Shell".into(),
            crate::canvas::Rect {
                x: 10,
                y: 10,
                width: 200,
                height: 100,
            },
            0,
        )];
        windows[0].surface_cache.valid = true;
        windows[0].terminal_dirty = false;
        let mut loaded = make_bundled_assets();
        loaded.clock_utc_offset_minutes = -300;
        // Loader completion/queued assets are not publication.
        assert_eq!(store.revision.load(Ordering::Acquire), 1);
        assert_eq!(
            store.assets().clock_utc_offset_minutes(),
            bundled_assets().clock_utc_offset_minutes()
        );
        assert!(desktop.chrome_valid && windows[0].surface_cache.valid);
        assert!(store.promote(loaded, &mut desktop, &mut windows));
        assert_eq!(store.revision.load(Ordering::Acquire), 2);
        assert_eq!(store.assets().clock_utc_offset_minutes(), -300);
        assert!(!desktop.chrome_valid);
        assert!(
            desktop.background_valid,
            "font changes do not discard wallpaper"
        );
        assert!(desktop.clock_checked.is_none());
        assert!(!windows[0].surface_cache.valid);
        assert!(windows[0].terminal_dirty);
        desktop.chrome_valid = true;
        windows[0].surface_cache.valid = true;
        windows[0].terminal_dirty = false;
        assert!(!store.promote(make_bundled_assets(), &mut desktop, &mut windows));
        assert_eq!(store.revision.load(Ordering::Acquire), 2);
        assert!(desktop.chrome_valid && windows[0].surface_cache.valid);
        assert!(!windows[0].terminal_dirty);
    }

    #[test]
    fn custom_fonts_and_timezone_are_preserved_at_explicit_handoff() {
        let bytes = std::fs::read(
            repo_bundle_config()
                .parent()
                .unwrap()
                .join("fonts/MapleMono-Regular.ttf"),
        )
        .unwrap();
        let dir = scratch_bundle("custom-font", "[clock]\nutc_offset_minutes = -300\n[font.terminal]\nfile = bad.ttf\nsize = 24\nline_height = 30\nmonospace = true\n", &bytes);
        let loaded =
            UiAssets::load(&dir.join("ui.conf")).unwrap_or_else(|error| panic!("{error:?}"));
        std::fs::remove_dir_all(dir).unwrap();
        let bundled = bundled_assets().atlas(FontRole::Terminal).unwrap();
        let custom = loaded.atlas(FontRole::Terminal).unwrap();
        assert!(custom.cell_width > bundled.cell_width);
        // Default display scale is 200%, so logical line_height=30 rasterizes at 60px.
        assert_eq!(custom.line_height, 60);
        // Dynamic rescaling to 100% re-rasterizes from cached font faces to 30px.
        let rescaled = loaded
            .rescaled(UiScale::new(100).unwrap())
            .expect("dynamic rescale");
        assert_eq!(rescaled.atlas(FontRole::Terminal).unwrap().line_height, 30);
        let store = AssetStore::new();
        assert!(store.promote(loaded, &mut DesktopSurfaceCache::default(), &mut []));
        assert_eq!(store.assets().clock_utc_offset_minutes(), -300);
        assert_eq!(
            store
                .assets()
                .atlas(FontRole::Terminal)
                .unwrap()
                .line_height,
            60
        );
    }

    #[test]
    fn a_missing_config_is_an_io_error_worth_retrying() {
        let missing = Path::new(env!("CARGO_MANIFEST_DIR")).join("no-such-ui.conf");
        match UiAssets::load(&missing) {
            Err(LoadError::Io(message)) => assert!(message.contains("cannot read"), "{message}"),
            other => panic!("expected an I/O error, got {:?}", other.err()),
        }
    }

    fn scratch_bundle(name: &str, conf: &str, font: &[u8]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("uiserver-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("bad.ttf"), font).unwrap();
        std::fs::write(dir.join("ui.conf"), conf).unwrap();
        dir
    }

    #[test]
    fn the_asset_loader_has_no_sleep_between_reads() {
        // Inline test helpers can occur before the actual production reader.
        let (production, _) = include_str!("ui_assets.rs")
            .split_once("\n#[cfg(test)]\nmod tests {")
            .expect("asset unit-test module");
        for forbidden in ["thread::sleep", "retry_transient", "retry_interval"] {
            assert!(!production.contains(forbidden), "{forbidden} reintroduces the read retry timer");
        }
        assert!(production.contains("boot_volume::read_when_ready(&mut watch"));
    }

    #[test]
    fn a_font_file_that_is_not_a_font_is_invalid_not_retryable() {
        let dir = scratch_bundle(
            "badfont",
            "[font.ui_medium]\nfile = bad.ttf\nsize = 15\n",
            b"not a font",
        );
        let result = UiAssets::load(&dir.join("ui.conf"));
        std::fs::remove_dir_all(&dir).unwrap();
        match result {
            Err(LoadError::Invalid(message)) => {
                assert!(message.contains("cannot parse font"), "{message}")
            }
            other => panic!("expected an invalid-asset error, got {:?}", other.err()),
        }
    }

    #[test]
    fn a_malformed_config_is_invalid_and_names_its_line() {
        let dir = scratch_bundle("badconf", "[clock]\nzone = 1\n", b"");
        let result = UiAssets::load(&dir.join("ui.conf"));
        std::fs::remove_dir_all(&dir).unwrap();
        match result {
            Err(LoadError::Invalid(message)) => assert!(message.contains("line 2"), "{message}"),
            other => panic!("expected an invalid-asset error, got {:?}", other.err()),
        }
    }

}
