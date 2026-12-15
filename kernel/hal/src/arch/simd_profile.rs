//! Pure core-only SIMD feature-mask selection, BSP one-time profile
//! publication, and AP compatibility validation protocol.
//!
//! - **Owner:** `simd` owns hardware CR0/CR4/XCR0/CPUID/XSAVE instructions;
//!   this module owns the atomic publication state machine and validation
//!   invariants.
//! - **Boundary:** `core` only, so Loom, Shuttle, and Kani execute this exact
//!   source unchanged.
//! - **Concurrency:** BSP claims one-time publication via
//!   `UNINITIALIZED -> PUBLISHING` (`AcqRel` CAS), writes all payload fields,
//!   Release-publishes `mode` (for direct `save_state`/`restore_state` readers),
//!   then Release-publishes `state = READY` (for AP validation readers).

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

pub(super) const CPUID_FEATURE_XSAVE: u32 = 1 << 26;
pub(super) const CPUID_FEATURE_AVX: u32 = 1 << 28;
pub(super) const CPUID_EXT_FEATURE_AVX2: u32 = 1 << 5;
pub(super) const CPUID_EXT_FEATURE_AVX512F: u32 = 1 << 16;
pub(super) const CPUID_XSAVEOPT: u32 = 1 << 0;
pub(super) const CPUID_XGETBV1: u32 = 1 << 2;

pub(super) const XFEATURE_X87: u64 = 1 << 0;
pub(super) const XFEATURE_SSE: u64 = 1 << 1;
pub(super) const XFEATURE_YMM: u64 = 1 << 2;
pub(super) const XFEATURE_OPMASK: u64 = 1 << 5;
pub(super) const XFEATURE_ZMM_HI256: u64 = 1 << 6;
pub(super) const XFEATURE_HI16_ZMM: u64 = 1 << 7;
pub(super) const XFEATURE_BASE: u64 = XFEATURE_X87 | XFEATURE_SSE;
pub(super) const XFEATURE_AVX512: u64 = XFEATURE_OPMASK | XFEATURE_ZMM_HI256 | XFEATURE_HI16_ZMM;
pub(super) const XFEATURE_WIDE: u64 = XFEATURE_YMM | XFEATURE_AVX512;
pub(super) const XFEATURE_ADMITTED: u64 = XFEATURE_BASE | XFEATURE_WIDE;

pub(super) const SIMD_MODE_FXSAVE: u8 = 1;
pub(super) const SIMD_MODE_XSAVE: u8 = 2;

pub(super) const SIMD_PROFILE_UNINITIALIZED: u8 = 0;
pub(super) const SIMD_PROFILE_PUBLISHING: u8 = 1;
pub(super) const SIMD_PROFILE_READY: u8 = 2;

pub(super) const SIMD_STATE_BYTES: usize = 4096;
pub(super) const FXSAVE_STATE_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SimdProfileError {
    Avx512WithoutXstate,
    AlreadyPublished,
    InvalidConfig,
    ProfileNotPublished,
    Avx512AdvertisementMismatch,
    MalformedFxsaveProfile,
    UnknownMode,
    MissingXsave,
    MissingXcr0Components,
    MissingAvx,
    MissingAvx2,
    MissingXsaveopt,
    MissingXgetbv1,
    StateExceedsBuffer,
    ByteLayoutMismatch,
    ComponentLayoutMismatch,
}

impl SimdProfileError {
    pub(super) const fn message(self) -> &'static str {
        match self {
            Self::Avx512WithoutXstate => {
                "SIMD invariant: CPUID advertises AVX512F without its required XSTATE components"
            }
            Self::AlreadyPublished => "SIMD invariant: profile published more than once",
            Self::InvalidConfig => "SIMD invariant: malformed BSP XSAVE profile configuration",
            Self::ProfileNotPublished => {
                "SIMD invariant: AP initialized before BSP profile publication"
            }
            Self::Avx512AdvertisementMismatch => {
                "SIMD invariant: CPU AVX512F advertisement differs from BSP"
            }
            Self::MalformedFxsaveProfile => "SIMD invariant: malformed FXSAVE profile",
            Self::UnknownMode => "SIMD invariant: unknown published state mode",
            Self::MissingXsave => "SIMD invariant: CPU lacks BSP-required XSAVE",
            Self::MissingXcr0Components => {
                "SIMD invariant: CPU lacks BSP-required XCR0 components"
            }
            Self::MissingAvx => "SIMD invariant: CPU lacks BSP-required AVX",
            Self::MissingAvx2 => "SIMD invariant: CPU lacks BSP-required AVX2",
            Self::MissingXsaveopt => "SIMD invariant: CPU lacks BSP-required XSAVEOPT",
            Self::MissingXgetbv1 => "SIMD invariant: CPU lacks BSP-required XGETBV1",
            Self::StateExceedsBuffer => {
                "SIMD invariant: CPU XSAVE state exceeds fixed task buffer"
            }
            Self::ByteLayoutMismatch => "SIMD invariant: CPU XSAVE byte layout differs from BSP",
            Self::ComponentLayoutMismatch => {
                "SIMD invariant: CPU XSTATE component layout differs from BSP"
            }
        }
    }
}

/// Fallible XSTATE mask selection from CPUID and hardware-supported XCR0 bits.
pub(super) const fn try_select_xstate_mask(
    leaf1_ecx: u32,
    leaf7_ebx: u32,
    supported: u64,
) -> Result<Option<u64>, SimdProfileError> {
    let has_base = (supported & XFEATURE_BASE) == XFEATURE_BASE;
    let has_avx =
        has_base && (leaf1_ecx & CPUID_FEATURE_AVX) != 0 && (supported & XFEATURE_YMM) != 0;
    // CPUID.7 is readable at CPL3. Don't silently publish an AVX2 profile on
    // a broken CPU model that advertises AVX512F but can't enable its state.
    let has_avx512 = (leaf7_ebx & CPUID_EXT_FEATURE_AVX512F) != 0;
    if has_avx512 && !(has_avx && (supported & XFEATURE_AVX512) == XFEATURE_AVX512) {
        return Err(SimdProfileError::Avx512WithoutXstate);
    }
    if !has_base {
        return Ok(None);
    }
    let mut mask = XFEATURE_BASE;
    if has_avx {
        mask |= XFEATURE_YMM;
    }
    if has_avx512 {
        mask |= XFEATURE_AVX512;
    }
    Ok(Some(mask))
}

/// Panicking wrapper used by BSP initialization.
pub(super) const fn select_xstate_mask(
    leaf1_ecx: u32,
    leaf7_ebx: u32,
    supported: u64,
) -> Option<u64> {
    match try_select_xstate_mask(leaf1_ecx, leaf7_ebx, supported) {
        Ok(mask) => mask,
        Err(_) => panic!(
            "SIMD invariant: CPUID advertises AVX512F without its required XSTATE components"
        ),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct XsaveProfileConfig {
    pub xstate_mask: u64,
    pub required_bytes: usize,
    pub layout_fingerprint: u64,
    pub avx_enabled: bool,
    pub avx2_enabled: bool,
    pub xsaveopt_enabled: bool,
    pub xgetbv1_enabled: bool,
}

impl XsaveProfileConfig {
    pub(super) const fn is_valid(&self) -> bool {
        let base_ok = (self.xstate_mask & XFEATURE_BASE) == XFEATURE_BASE;
        let admitted_only = (self.xstate_mask & !XFEATURE_ADMITTED) == 0;
        let avx_bits_match = ((self.xstate_mask & XFEATURE_YMM) != 0) == self.avx_enabled;
        let avx2_implies_avx = !self.avx2_enabled || self.avx_enabled;
        let avx512_bits = self.xstate_mask & XFEATURE_AVX512;
        let avx512_atomic =
            avx512_bits == 0 || (avx512_bits == XFEATURE_AVX512 && self.avx_enabled);
        let bytes_ok =
            self.required_bytes >= FXSAVE_STATE_BYTES && self.required_bytes <= SIMD_STATE_BYTES;
        base_ok && admitted_only && avx_bits_match && avx2_implies_avx && avx512_atomic && bytes_ok
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PublishedSimdProfile {
    pub mode: u8,
    pub xstate_mask: u64,
    pub required_bytes: usize,
    pub layout_fingerprint: u64,
    pub avx_enabled: bool,
    pub avx2_enabled: bool,
    pub xsaveopt_enabled: bool,
    pub xgetbv1_enabled: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ApCpuidPre {
    pub max_leaf: u32,
    pub leaf1_ecx: u32,
    pub leaf7_ebx: u32,
    pub supported_xcr0: u64,
    pub leafd1_eax: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ApPreDecision {
    Fxsave,
    EnableXsave(PublishedSimdProfile),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SaveDispatch {
    Fxsave,
    Xsave(u64),
    XsaveOpt(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RestoreDispatch {
    Fxrstor,
    Xrstor(u64),
}

/// Process-global immutable SIMD migration profile published once by the BSP.
pub(super) struct SimdProfileTable {
    state: AtomicU8,
    mode: AtomicU8,
    xstate_mask: AtomicU64,
    required_bytes: AtomicUsize,
    layout_fingerprint: AtomicU64,
    avx_enabled: AtomicBool,
    avx2_enabled: AtomicBool,
    xsaveopt_enabled: AtomicBool,
    xgetbv1_enabled: AtomicBool,
}

impl SimdProfileTable {
    pub(super) const fn new() -> Self {
        Self {
            state: AtomicU8::new(SIMD_PROFILE_UNINITIALIZED),
            mode: AtomicU8::new(SIMD_MODE_FXSAVE),
            xstate_mask: AtomicU64::new(XFEATURE_BASE),
            required_bytes: AtomicUsize::new(FXSAVE_STATE_BYTES),
            layout_fingerprint: AtomicU64::new(0),
            avx_enabled: AtomicBool::new(false),
            avx2_enabled: AtomicBool::new(false),
            xsaveopt_enabled: AtomicBool::new(false),
            xgetbv1_enabled: AtomicBool::new(false),
        }
    }

    pub(super) fn is_ready(&self) -> bool {
        // ORDERING: Acquire pairs with the BSP's Release publication of READY.
        self.state.load(Ordering::Acquire) == SIMD_PROFILE_READY
    }

    /// One-time BSP publication of an XSAVE profile.
    pub(super) fn try_publish_xsave(
        &self,
        config: XsaveProfileConfig,
    ) -> Result<(), SimdProfileError> {
        if !config.is_valid() {
            return Err(SimdProfileError::InvalidConfig);
        }
        // ORDERING: AcqRel claims sole publication authority so a competing
        // initializer can never overwrite payload fields concurrently.
        if self
            .state
            .compare_exchange(
                SIMD_PROFILE_UNINITIALIZED,
                SIMD_PROFILE_PUBLISHING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return Err(SimdProfileError::AlreadyPublished);
        }
        self.xstate_mask
            .store(config.xstate_mask, Ordering::Relaxed);
        self.required_bytes
            .store(config.required_bytes, Ordering::Relaxed);
        self.layout_fingerprint
            .store(config.layout_fingerprint, Ordering::Relaxed);
        self.avx_enabled
            .store(config.avx_enabled, Ordering::Relaxed);
        self.avx2_enabled
            .store(config.avx2_enabled, Ordering::Relaxed);
        self.xsaveopt_enabled
            .store(config.xsaveopt_enabled, Ordering::Relaxed);
        self.xgetbv1_enabled
            .store(config.xgetbv1_enabled, Ordering::Relaxed);
        // ORDERING: Release publishes XSTATE_MASK, XSAVEOPT_ENABLED and feature
        // flags to direct Acquire readers of `mode` (`save_state`/`restore_state`/`mode_name`).
        self.mode.store(SIMD_MODE_XSAVE, Ordering::Release);
        // ORDERING: Release publishes the complete immutable SIMD migration
        // contract before any AP may validate or enable scheduling.
        self.state.store(SIMD_PROFILE_READY, Ordering::Release);
        Ok(())
    }

    /// One-time BSP publication of the FXSAVE baseline profile.
    pub(super) fn try_publish_fxsave(&self) -> Result<(), SimdProfileError> {
        // ORDERING: AcqRel claims sole publication authority.
        if self
            .state
            .compare_exchange(
                SIMD_PROFILE_UNINITIALIZED,
                SIMD_PROFILE_PUBLISHING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return Err(SimdProfileError::AlreadyPublished);
        }
        self.xstate_mask.store(XFEATURE_BASE, Ordering::Relaxed);
        self.required_bytes
            .store(FXSAVE_STATE_BYTES, Ordering::Relaxed);
        self.layout_fingerprint.store(0, Ordering::Relaxed);
        self.avx_enabled.store(false, Ordering::Relaxed);
        self.avx2_enabled.store(false, Ordering::Relaxed);
        self.xsaveopt_enabled.store(false, Ordering::Relaxed);
        self.xgetbv1_enabled.store(false, Ordering::Relaxed);
        self.mode.store(SIMD_MODE_FXSAVE, Ordering::Release);
        // ORDERING: Release publishes the complete FXSAVE profile to APs.
        self.state.store(SIMD_PROFILE_READY, Ordering::Release);
        Ok(())
    }

    /// Loads the complete published profile, or `None` before BSP publication.
    pub(super) fn load_published(&self) -> Option<PublishedSimdProfile> {
        // ORDERING: Acquire pairs with the BSP's Release store of READY so all
        // payload loads below observe the complete immutable profile.
        if self.state.load(Ordering::Acquire) != SIMD_PROFILE_READY {
            return None;
        }
        Some(PublishedSimdProfile {
            mode: self.mode.load(Ordering::Relaxed),
            xstate_mask: self.xstate_mask.load(Ordering::Relaxed),
            required_bytes: self.required_bytes.load(Ordering::Relaxed),
            layout_fingerprint: self.layout_fingerprint.load(Ordering::Relaxed),
            avx_enabled: self.avx_enabled.load(Ordering::Relaxed),
            avx2_enabled: self.avx2_enabled.load(Ordering::Relaxed),
            xsaveopt_enabled: self.xsaveopt_enabled.load(Ordering::Relaxed),
            xgetbv1_enabled: self.xgetbv1_enabled.load(Ordering::Relaxed),
        })
    }

    /// AP validation prior to writing CR4.OSXSAVE and XCR0.
    pub(super) fn validate_ap_pre_xsetbv(
        &self,
        cpuid: ApCpuidPre,
    ) -> Result<ApPreDecision, SimdProfileError> {
        let profile = self
            .load_published()
            .ok_or(SimdProfileError::ProfileNotPublished)?;
        // Reject a CPU that would change the userspace-visible AVX512F contract
        // in either direction, even when the BSP chose FXSAVE or AVX2.
        let ap_avx512 = (cpuid.leaf7_ebx & CPUID_EXT_FEATURE_AVX512F) != 0;
        let bsp_avx512 = (profile.xstate_mask & XFEATURE_AVX512) == XFEATURE_AVX512;
        if ap_avx512 != bsp_avx512 {
            return Err(SimdProfileError::Avx512AdvertisementMismatch);
        }
        if profile.mode == SIMD_MODE_FXSAVE {
            if profile.required_bytes != FXSAVE_STATE_BYTES {
                return Err(SimdProfileError::MalformedFxsaveProfile);
            }
            return Ok(ApPreDecision::Fxsave);
        }
        if profile.mode != SIMD_MODE_XSAVE {
            return Err(SimdProfileError::UnknownMode);
        }
        if cpuid.max_leaf < 0xD || (cpuid.leaf1_ecx & CPUID_FEATURE_XSAVE) == 0 {
            return Err(SimdProfileError::MissingXsave);
        }
        if (cpuid.supported_xcr0 & profile.xstate_mask) != profile.xstate_mask {
            return Err(SimdProfileError::MissingXcr0Components);
        }
        if profile.avx_enabled && (cpuid.leaf1_ecx & CPUID_FEATURE_AVX) == 0 {
            return Err(SimdProfileError::MissingAvx);
        }
        if profile.avx2_enabled && (cpuid.leaf7_ebx & CPUID_EXT_FEATURE_AVX2) == 0 {
            return Err(SimdProfileError::MissingAvx2);
        }
        if profile.xsaveopt_enabled && (cpuid.leafd1_eax & CPUID_XSAVEOPT) == 0 {
            return Err(SimdProfileError::MissingXsaveopt);
        }
        if profile.xgetbv1_enabled && (cpuid.leafd1_eax & CPUID_XGETBV1) == 0 {
            return Err(SimdProfileError::MissingXgetbv1);
        }
        Ok(ApPreDecision::EnableXsave(profile))
    }

    /// AP validation after enabling XCR0 to confirm identical state byte size
    /// and component layout fingerprint.
    pub(super) const fn validate_ap_post_xsetbv(
        published: &PublishedSimdProfile,
        required_bytes: usize,
        layout_fingerprint: u64,
    ) -> Result<(), SimdProfileError> {
        if required_bytes > SIMD_STATE_BYTES {
            return Err(SimdProfileError::StateExceedsBuffer);
        }
        if required_bytes != published.required_bytes {
            return Err(SimdProfileError::ByteLayoutMismatch);
        }
        if layout_fingerprint != published.layout_fingerprint {
            return Err(SimdProfileError::ComponentLayoutMismatch);
        }
        Ok(())
    }

    pub(super) fn save_dispatch(&self) -> SaveDispatch {
        // ORDERING: Acquire pairs with `mode.store(..., Release)` in BSP publication.
        match self.mode.load(Ordering::Acquire) {
            SIMD_MODE_XSAVE => {
                let mask = self.xstate_mask.load(Ordering::Relaxed);
                if self.xsaveopt_enabled.load(Ordering::Relaxed) {
                    SaveDispatch::XsaveOpt(mask)
                } else {
                    SaveDispatch::Xsave(mask)
                }
            }
            _ => SaveDispatch::Fxsave,
        }
    }

    pub(super) fn restore_dispatch(&self) -> RestoreDispatch {
        // ORDERING: Acquire pairs with `mode.store(..., Release)` in BSP publication.
        match self.mode.load(Ordering::Acquire) {
            SIMD_MODE_XSAVE => RestoreDispatch::Xrstor(self.xstate_mask.load(Ordering::Relaxed)),
            _ => RestoreDispatch::Fxrstor,
        }
    }

    pub(super) fn mode_name(&self) -> &'static str {
        // ORDERING: Acquire pairs with `mode.store(..., Release)` in BSP publication.
        match self.mode.load(Ordering::Acquire) {
            SIMD_MODE_XSAVE => {
                if (self.xstate_mask.load(Ordering::Relaxed) & XFEATURE_AVX512) == XFEATURE_AVX512 {
                    "xsave-avx512"
                } else if self.avx2_enabled.load(Ordering::Relaxed) {
                    "xsave-avx2"
                } else if self.avx_enabled.load(Ordering::Relaxed) {
                    "xsave-avx"
                } else {
                    "xsave-sse"
                }
            }
            _ => "fxsave-sse",
        }
    }

    pub(super) fn avx_enabled(&self) -> bool {
        self.avx_enabled.load(Ordering::Acquire)
    }

    pub(super) fn avx2_enabled(&self) -> bool {
        self.avx2_enabled.load(Ordering::Acquire)
    }

    pub(super) fn avx512_enabled(&self) -> bool {
        (self.xstate_mask.load(Ordering::Acquire) & XFEATURE_AVX512) == XFEATURE_AVX512
    }

    pub(super) fn xsaveopt_enabled(&self) -> bool {
        self.xsaveopt_enabled.load(Ordering::Acquire)
    }

    pub(super) fn xgetbv1_enabled(&self) -> bool {
        self.xgetbv1_enabled.load(Ordering::Relaxed)
    }
}
