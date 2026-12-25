use core::arch::asm;
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::{__cpuid, __cpuid_count};

use super::simd_profile::{
    ApCpuidPre, ApPreDecision, CPUID_EXT_FEATURE_AVX2, CPUID_FEATURE_XSAVE, CPUID_XGETBV1,
    CPUID_XSAVEOPT, FXSAVE_STATE_BYTES, RestoreDispatch, SIMD_STATE_BYTES, SaveDispatch,
    SimdProfileTable, XFEATURE_BASE, XFEATURE_SSE, XFEATURE_WIDE, XFEATURE_YMM,
    XsaveProfileConfig, select_xstate_mask,
};
#[cfg(test)]
use super::simd_profile::{
    CPUID_EXT_FEATURE_AVX512F, CPUID_FEATURE_AVX, XFEATURE_AVX512, XFEATURE_OPMASK,
};

const CR0_MONITOR_COPROCESSOR: u64 = 1 << 1;
const CR0_EMULATION: u64 = 1 << 2;
const CR4_OSFXSR: u64 = 1 << 9;
const CR4_OSXMMEXCPT: u64 = 1 << 10;
const CR4_OSXSAVE: u64 = 1 << 18;

const XMM_COPY_THRESHOLD_BYTES: usize = 256;
/// A wide copy has to move enough to pay for its own custody.
///
/// Both kernel entry paths save `xmm0`-`xmm15` and nothing else, so the wide
/// path can only run inside a `WideSimdSection`, and that section moves 512
/// bytes of lane data across the two halves of the bracket. At the old 256-byte
/// threshold the bracket moved twice what the copy did. Both `copy_fast` callers
/// chunk by page, so a page is the size at which whole-page copies take the wide
/// path and partial-page tails do not.
const YMM_COPY_THRESHOLD_BYTES: usize = 4096;
/// Bytes of `ymm` upper-half state a wide-SIMD section takes custody of.
const YMM_UPPER_HALF_BYTES: usize = 16 * 16;

static SIMD_PROFILE: SimdProfileTable = SimdProfileTable::new();

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct SimdState {
    bytes: [u8; SIMD_STATE_BYTES],
}

const _: () = assert!(SIMD_STATE_BYTES >= 520);

impl SimdState {
    pub const fn new() -> Self {
        let mut bytes = [0u8; SIMD_STATE_BYTES];
        // Default x87 control word and MXCSR state for a fresh task.
        bytes[0] = 0x7f;
        bytes[1] = 0x03;
        bytes[24] = 0x80;
        bytes[25] = 0x1f;
        Self { bytes }
    }

    pub fn raw_bytes_mut(&mut self) -> &mut [u8; 512] {
        // SAFETY: the compile-time assertion above guarantees `SIMD_STATE_BYTES >= 520`,
        // `[u8; 512]` has alignment 1, and `&mut self` grants exclusive access for the returned lifetime.
        unsafe { &mut *self.bytes.as_mut_ptr().cast::<[u8; 512]>() }
    }

    #[inline]
    pub fn xstate_bv(&self) -> u64 {
        u64::from_le_bytes([
            self.bytes[512],
            self.bytes[513],
            self.bytes[514],
            self.bytes[515],
            self.bytes[516],
            self.bytes[517],
            self.bytes[518],
            self.bytes[519],
        ])
    }

    /// Marks the legacy x87 and SSE components present in `XSTATE_BV` after an
    /// external writer modifies the 512-byte FXSAVE prefix directly (so
    /// `XRSTOR` applies the edit even when the task previously held init state).
    pub fn mark_fxsave_prefix_dirty(&mut self) {
        let bv = self.xstate_bv() | XFEATURE_BASE;
        self.bytes[512..520].copy_from_slice(&bv.to_le_bytes());
    }
}

#[cfg(all(target_arch = "x86_64", rustos_boot_image))]
const DEFAULT_DR6: u64 = 0xffff_0ff0;
#[cfg(all(target_arch = "x86_64", rustos_boot_image))]
const DEFAULT_DR7: u64 = 0x0400;
static LAST_ACTIVE_DR7: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];

/// Synchronizes hardware debug registers `DR0..DR3, DR6, DR7` on switch-in only
/// when the incoming task or the CPU's previous task armed breakpoints (`DR7 & 0xFF != 0`),
/// avoiding any cost on ordinary task switches.
pub fn sync_debug_registers_for_cpu(cpu: usize, regs: &[u64; 6]) {
    let slot = cpu.min(LAST_ACTIVE_DR7.len() - 1);
    let active = (regs[5] & 0x00ff) != 0;
    let prev_active = LAST_ACTIVE_DR7[slot].load(Ordering::Relaxed) != 0;
    if !active && !prev_active {
        return;
    }
    LAST_ACTIVE_DR7[slot].store(if active { regs[5] } else { 0 }, Ordering::Relaxed);
    #[cfg(all(target_arch = "x86_64", rustos_boot_image))]
    unsafe {
        if active {
            asm!(
                "mov dr0, {d0}",
                "mov dr1, {d1}",
                "mov dr2, {d2}",
                "mov dr3, {d3}",
                "mov dr6, {d6}",
                "mov dr7, {d7}",
                d0 = in(reg) regs[0],
                d1 = in(reg) regs[1],
                d2 = in(reg) regs[2],
                d3 = in(reg) regs[3],
                d6 = in(reg) regs[4],
                d7 = in(reg) regs[5],
                options(nostack),
            );
        } else {
            asm!(
                "mov dr7, {d7}",
                "mov dr6, {d6}",
                d6 = in(reg) DEFAULT_DR6,
                d7 = in(reg) DEFAULT_DR7,
                options(nostack),
            );
        }
    }
    #[cfg(not(all(target_arch = "x86_64", rustos_boot_image)))]
    let _ = regs;
}

/// Disables hardware debug registers on `cpu` if the previously executing task
/// armed breakpoints (`LAST_ACTIVE_DR7[cpu] != 0`), without reading the
/// incoming task's `debug_regs` array.
#[inline]
pub fn clear_debug_registers_if_active_for_cpu(cpu: usize) {
    let slot = cpu.min(LAST_ACTIVE_DR7.len() - 1);
    if LAST_ACTIVE_DR7[slot].load(Ordering::Relaxed) == 0 {
        return;
    }
    sync_debug_registers_for_cpu(cpu, &[0, 0, 0, 0, 0xffff_0ff0, 0x0400]);
}

impl Default for SimdState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_arch = "x86_64")]
fn cpuid7_ebx(max_leaf: u32) -> u32 {
    if max_leaf >= 7 {
        __cpuid_count(7, 0).ebx
    } else {
        0
    }
}

pub fn init() {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        enable_sse_baseline();

        // The BSP selects one migration-safe profile before AP startup. APs
        // configure exactly that profile or fail closed; changing process-
        // global mode atomics from an AP would let a task be saved with one
        // instruction/layout and restored with another after migration.
        if nucleus_core::util::lockdep::current_cpu_index() != 0 || SIMD_PROFILE.is_ready() {
            configure_published_profile();
            return;
        }

        let max_leaf = __cpuid(0).eax;
        let leaf1 = __cpuid(1);
        let leaf7_ebx = cpuid7_ebx(max_leaf);
        let supported_xcr0 = if max_leaf >= 0xD && leaf1.ecx & CPUID_FEATURE_XSAVE != 0 {
            let xsave_leaf = __cpuid_count(0xD, 0);
            u64::from(xsave_leaf.eax) | (u64::from(xsave_leaf.edx) << 32)
        } else {
            0
        };
        let Some(requested_mask) = select_xstate_mask(leaf1.ecx, leaf7_ebx, supported_xcr0) else {
            publish_fxsave_profile();
            return;
        };
        let avx_enabled = requested_mask & XFEATURE_YMM != 0;
        let avx2_enabled = avx_enabled && leaf7_ebx & CPUID_EXT_FEATURE_AVX2 != 0;

        write_cr4(read_cr4() | CR4_OSXSAVE);
        xsetbv0(requested_mask);

        // CPUID.0Dh:0.EBX is the byte count for the features currently
        // enabled in XCR0. EAX/EDX are a feature bitmap, never a size.
        let xsave_leaf = __cpuid_count(0xD, 0);
        let required_bytes = (xsave_leaf.ebx as usize).max(FXSAVE_STATE_BYTES);
        if required_bytes > SIMD_STATE_BYTES {
            panic!(
                "SIMD xsave state requires {} bytes but buffer is only {} bytes",
                required_bytes, SIMD_STATE_BYTES,
            );
        }
        let xsave_leaf1 = __cpuid_count(0xD, 1);
        let xsaveopt_enabled = (xsave_leaf1.eax & CPUID_XSAVEOPT) != 0;
        let xgetbv1_enabled = (xsave_leaf1.eax & CPUID_XGETBV1) != 0;
        let layout_fingerprint = xstate_layout_fingerprint(requested_mask);

        if let Err(err) = SIMD_PROFILE.try_publish_xsave(XsaveProfileConfig {
            xstate_mask: requested_mask,
            required_bytes,
            layout_fingerprint,
            avx_enabled,
            avx2_enabled,
            xsaveopt_enabled,
            xgetbv1_enabled,
        }) {
            panic!("{}", err.message());
        }
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn publish_fxsave_profile() {
    if let Err(err) = SIMD_PROFILE.try_publish_fxsave() {
        panic!("{}", err.message());
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn configure_published_profile() {
    let max_leaf = __cpuid(0).eax;
    let leaf1 = __cpuid(1);
    let leaf7_ebx = cpuid7_ebx(max_leaf);
    let (supported_xcr0, leafd1_eax) = if max_leaf >= 0xD && (leaf1.ecx & CPUID_FEATURE_XSAVE) != 0
    {
        let xsave_leaf = __cpuid_count(0xD, 0);
        let xsave_leaf1 = __cpuid_count(0xD, 1);
        (
            u64::from(xsave_leaf.eax) | (u64::from(xsave_leaf.edx) << 32),
            xsave_leaf1.eax,
        )
    } else {
        (0, 0)
    };
    let decision = match SIMD_PROFILE.validate_ap_pre_xsetbv(ApCpuidPre {
        max_leaf,
        leaf1_ecx: leaf1.ecx,
        leaf7_ebx,
        supported_xcr0,
        leafd1_eax,
    }) {
        Ok(decision) => decision,
        Err(err) => panic!("{}", err.message()),
    };
    let published = match decision {
        ApPreDecision::Fxsave => return,
        ApPreDecision::EnableXsave(profile) => profile,
    };

    unsafe {
        write_cr4(read_cr4() | CR4_OSXSAVE);
        xsetbv0(published.xstate_mask);
    }
    let enabled_leaf = __cpuid_count(0xD, 0);
    let required_bytes = (enabled_leaf.ebx as usize).max(FXSAVE_STATE_BYTES);
    let layout_fingerprint = unsafe { xstate_layout_fingerprint(published.xstate_mask) };
    if let Err(err) =
        SimdProfileTable::validate_ap_post_xsetbv(&published, required_bytes, layout_fingerprint)
    {
        panic!("{}", err.message());
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn xstate_layout_fingerprint(mask: u64) -> u64 {
    // FNV-1a over every enabled extended component's architectural CPUID
    // descriptor. Equal total byte counts alone do not make XRSTOR images
    // migration-compatible when component offsets or format flags differ.
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    let mut component = 2u32;
    while component < 64 {
        if mask & (1u64 << component) != 0 {
            let leaf = __cpuid_count(0xD, component);
            for value in [component, leaf.eax, leaf.ebx, leaf.ecx, leaf.edx] {
                hash ^= u64::from(value);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        component += 1;
    }
    hash
}

pub fn mode_name() -> &'static str {
    SIMD_PROFILE.mode_name()
}

/// Enabled AVX, AVX2, XSAVEOPT and AVX-512 (bits 0..=3), and the raw
/// `CPUID.7.0:EBX` CPU capability bits, for boot evidence.
pub fn feature_summary() -> (u64, u64) {
    let bits = u64::from(avx_enabled())
        | (u64::from(avx2_enabled()) << 1)
        | (u64::from(SIMD_PROFILE.xsaveopt_enabled()) << 2)
        | (u64::from(avx512_enabled()) << 3);
    #[cfg(target_arch = "x86_64")]
    let leaf7_ebx = u64::from(cpuid7_ebx(__cpuid(0).eax));
    #[cfg(not(target_arch = "x86_64"))]
    let leaf7_ebx = 0;
    (bits, leaf7_ebx)
}

pub fn avx_enabled() -> bool {
    SIMD_PROFILE.avx_enabled()
}

pub fn avx2_enabled() -> bool {
    SIMD_PROFILE.avx2_enabled()
}

fn avx512_enabled() -> bool {
    SIMD_PROFILE.avx512_enabled()
}

#[inline]
const fn compute_xsave_mask(mask: u64, xinuse: u64, saved_bv: u64) -> u64 {
    mask & (xinuse | saved_bv)
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn xgetbv1() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!(
            "xgetbv",
            in("ecx") 1_u32,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
    u64::from(lo) | (u64::from(hi) << 32)
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn xsave_mask_for_area(area: &SimdState, mask: u64) -> u64 {
    if SIMD_PROFILE.xgetbv1_enabled() {
        // Non-compacted XSAVE format: components with XINUSE[c] == 0 and
        // XSTATE_BV[c] == 0 are already in architectural init state in both
        // hardware and `area`, so clearing them from the requested mask leaves
        // both unchanged.
        compute_xsave_mask(mask, unsafe { xgetbv1() }, area.xstate_bv())
    } else {
        mask
    }
}

#[inline]
/// # Safety
///
/// `area` must be writable, 64-byte aligned storage for the active SIMD mode.
pub unsafe fn save_state(area: &mut SimdState) {
    match SIMD_PROFILE.save_dispatch() {
        SaveDispatch::XsaveOpt(mask) => {
            let save_mask = unsafe { xsave_mask_for_area(area, mask) };
            if save_mask != 0 {
                unsafe { xsaveopt(area, save_mask) };
            }
        }
        SaveDispatch::Xsave(mask) => {
            let save_mask = unsafe { xsave_mask_for_area(area, mask) };
            if save_mask != 0 {
                unsafe { xsave(area, save_mask) };
            }
        }
        SaveDispatch::Fxsave => unsafe { fxsave(area) },
    }
}

#[inline]
/// # Safety
///
/// `area` must contain state saved for the active SIMD mode on this CPU.
pub unsafe fn restore_state(area: &SimdState) {
    match SIMD_PROFILE.restore_dispatch() {
        RestoreDispatch::Xrstor(mask) => {
            let rstor_mask = unsafe { xsave_mask_for_area(area, mask) };
            if rstor_mask != 0 {
                unsafe { xrstor(area, rstor_mask) };
            }
        }
        RestoreDispatch::Fxrstor => unsafe { fxrstor(area) },
    }
}

/// Destroy all user-visible FP/vector data at an opt-in register-IPC return.
/// FNINIT leaves physical x87/MMX data untouched: overwrite all eight
/// physical registers before emptying the stack.
///
/// # Safety
/// IRQs must be masked. The caller restores the entering MXCSR/control word
/// afterwards, and must not use any entering FP/vector data across this call.
#[inline(never)]
pub unsafe extern "C" fn clear_ipc_registers() {
    unsafe {
        // The x87/MMX state is almost always in its init configuration: the XINUSE
        // bitmap (`XGETBV`, ECX = 1) clears bit 0 exactly then, and what `FNINIT`
        // would write is what is already there. A set bit (or no XGETBV1) takes the
        // full overwrite below; the bitmap is conservative, never wrongly clear.
        if SIMD_PROFILE.xgetbv1_enabled() {
            let inuse: u32;
            core::arch::asm!(
                "xgetbv",
                in("ecx") 1_u32,
                out("eax") inuse,
                out("edx") _,
                options(nomem, nostack, preserves_flags),
            );
            if inuse & 1 == 0 {
                clear_vector_registers();
                return;
            }
        }
        // The first FNINIT only guaranteed that the eight pushes below could
        // neither find a pending exception nor overflow a live stack, and an
        // FNINIT costs ~90 ticks. A non-waiting FNSTSW reads the error summary
        // (FNCLEX, also non-waiting, only if it is set), EMMS empties the tag
        // word, and FLDZ then overwrites all eight physical registers whatever
        // the entering control word. The closing FNINIT still resets the control,
        // status, tag and instruction/data pointers.
        core::arch::asm!(
            "fnstsw ax",
            "test ax, 0x80",
            "jz 2f",
            "fnclex",
            "2:",
            "emms",
            "fldz",
            "fldz",
            "fldz",
            "fldz",
            "fldz",
            "fldz",
            "fldz",
            "fldz",
            "fninit",
            out("ax") _,
            clobber_abi("C"),
            options(nostack),
        );
        clear_vector_registers();
    }
}

/// Zero every enabled vector register, including all AVX-512 state.
#[inline(always)]
unsafe fn clear_vector_registers() {
    unsafe {
        if avx512_enabled() {
            clear_avx512_vector_registers();
        } else if avx_enabled() {
            core::arch::asm!("vzeroall", clobber_abi("C"), options(nostack));
        } else {
            core::arch::asm!(
                "pxor xmm0, xmm0",
                "pxor xmm1, xmm1",
                "pxor xmm2, xmm2",
                "pxor xmm3, xmm3",
                "pxor xmm4, xmm4",
                "pxor xmm5, xmm5",
                "pxor xmm6, xmm6",
                "pxor xmm7, xmm7",
                "pxor xmm8, xmm8",
                "pxor xmm9, xmm9",
                "pxor xmm10, xmm10",
                "pxor xmm11, xmm11",
                "pxor xmm12, xmm12",
                "pxor xmm13, xmm13",
                "pxor xmm14, xmm14",
                "pxor xmm15, xmm15",
                clobber_abi("C"),
                options(nostack),
            );
        }
    }
}

/// A zero XSTATE_BV makes XRSTOR initialize the selected vector components,
/// including opmask and ZMM16-31 which VZEROALL does not touch. x87 is excluded;
/// the IPC epilogue restores the caller's MXCSR after sanitizing the data.
#[inline(always)]
unsafe fn clear_avx512_vector_registers() {
    static INIT: SimdState = SimdState::new();
    unsafe {
        asm!(
            "xrstor64 [{ptr}]",
            ptr = in(reg) &INIT,
            in("eax") (XFEATURE_SSE | XFEATURE_WIDE) as u32,
            in("edx") 0u32,
            clobber_abi("C"),
            options(nostack, readonly, preserves_flags),
        );
    }
}

/// The sixteen `ymm` upper halves, in register order.
#[repr(C, align(32))]
struct YmmUpperHalves([u8; YMM_UPPER_HALF_BYTES]);

/// Runs kernel wide SIMD under custody of the vector state the legacy XMM
/// entry save omits. A VEX write can zero destination bits above 256 too;
/// on AVX-512 boots we preserve YMM, both ZMM components and opmask state.
///
/// Nesting and ordinary preemption/migration are safe: each snapshot lives on
/// its own kernel stack and task switching retains the full register file.
/// An IPC lane switch that elides the task image must not suspend the section.
/// The linked-image audit rejects VEX/EVEX outside the covered symbols.
#[inline]
pub fn wide_simd_section<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(target_arch = "x86_64")]
    if avx512_enabled() {
        // SAFETY: this boot installed the full mask and matching layouts on
        // all CPUs. Only this branch needs the larger scratch image.
        return unsafe { wide_avx512_section(f) };
    } else if avx_enabled() {
        let mut saved = YmmUpperHalves([0u8; YMM_UPPER_HALF_BYTES]);
        // SAFETY: all CPUs on this boot admit YMM, and `saved` has exactly
        // the layout required by the save/restore pair.
        unsafe { save_ymm_upper_halves(&mut saved) };
        let result = f();
        unsafe { restore_ymm_upper_halves(&saved) };
        return result;
    }
    f()
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
unsafe fn wide_avx512_section<R>(f: impl FnOnce() -> R) -> R {
    let mut saved = SimdState::new();
    // Use plain XSAVE for a fresh image: XSAVEOPT could skip unmodified
    // components restored from a different buffer. Exclude XMM/x87, which
    // are not part of the bracket; YMM in the mask also saves/restores MXCSR.
    unsafe { xsave(&mut saved, XFEATURE_WIDE) };
    let result = f();
    unsafe { xrstor(&saved, XFEATURE_WIDE) };
    result
}

#[inline]
/// # Safety
///
/// `src` and `dst` must be valid for `len` bytes. Overlap is permitted.
pub unsafe fn copy_fast(src: *const u8, dst: *mut u8, len: usize) {
    if len == 0 || src == dst {
        return;
    }

    if avx_enabled() && len >= YMM_COPY_THRESHOLD_BYTES {
        wide_simd_section(|| unsafe { copy_ymm(src, dst, len) });
        return;
    }

    if len >= XMM_COPY_THRESHOLD_BYTES {
        unsafe {
            copy_xmm(src, dst, len);
        }
        return;
    }

    unsafe {
        if regions_overlap(src, dst, len) {
            ptr::copy(src, dst, len);
        } else {
            ptr::copy_nonoverlapping(src, dst, len);
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
/// # Safety
///
/// `src` and `dst` must be valid for `len` bytes. Overlap is permitted.
pub unsafe fn copy_xmm(src: *const u8, dst: *mut u8, len: usize) {
    use core::arch::x86_64::*;

    if len == 0 || src == dst {
        return;
    }

    if regions_overlap(src, dst, len) {
        unsafe {
            ptr::copy(src, dst, len);
        }
        return;
    }

    let mut i = 0usize;
    unsafe {
        while i + 64 <= len {
            let a = _mm_loadu_si128(src.add(i) as *const __m128i);
            let b = _mm_loadu_si128(src.add(i + 16) as *const __m128i);
            let c = _mm_loadu_si128(src.add(i + 32) as *const __m128i);
            let d = _mm_loadu_si128(src.add(i + 48) as *const __m128i);

            _mm_storeu_si128(dst.add(i) as *mut __m128i, a);
            _mm_storeu_si128(dst.add(i + 16) as *mut __m128i, b);
            _mm_storeu_si128(dst.add(i + 32) as *mut __m128i, c);
            _mm_storeu_si128(dst.add(i + 48) as *mut __m128i, d);
            i += 64;
        }

        if i < len {
            ptr::copy_nonoverlapping(src.add(i), dst.add(i), len - i);
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx")]
/// # Safety
///
/// `src` and `dst` must be valid for `len` bytes. Overlap is permitted.
pub unsafe fn copy_ymm(src: *const u8, dst: *mut u8, len: usize) {
    use core::arch::x86_64::*;

    if len == 0 || src == dst {
        return;
    }

    if regions_overlap(src, dst, len) {
        unsafe {
            ptr::copy(src, dst, len);
        }
        return;
    }

    let mut i = 0usize;
    unsafe {
        while i + 128 <= len {
            let a = _mm256_loadu_si256(src.add(i) as *const __m256i);
            let b = _mm256_loadu_si256(src.add(i + 32) as *const __m256i);
            let c = _mm256_loadu_si256(src.add(i + 64) as *const __m256i);
            let d = _mm256_loadu_si256(src.add(i + 96) as *const __m256i);

            _mm256_storeu_si256(dst.add(i) as *mut __m256i, a);
            _mm256_storeu_si256(dst.add(i + 32) as *mut __m256i, b);
            _mm256_storeu_si256(dst.add(i + 64) as *mut __m256i, c);
            _mm256_storeu_si256(dst.add(i + 96) as *mut __m256i, d);
            i += 128;
        }

        if i < len {
            ptr::copy_nonoverlapping(src.add(i), dst.add(i), len - i);
        }
        _mm256_zeroupper();
    }
}

/// Copies the sixteen `ymm` upper halves out to `area`.
///
/// # Safety
///
/// XCR0 must admit the YMM component on this CPU.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx")]
unsafe fn save_ymm_upper_halves(area: &mut YmmUpperHalves) {
    unsafe {
        asm!(
            "vextractf128 [{ptr} + 0x00], ymm0, 1",
            "vextractf128 [{ptr} + 0x10], ymm1, 1",
            "vextractf128 [{ptr} + 0x20], ymm2, 1",
            "vextractf128 [{ptr} + 0x30], ymm3, 1",
            "vextractf128 [{ptr} + 0x40], ymm4, 1",
            "vextractf128 [{ptr} + 0x50], ymm5, 1",
            "vextractf128 [{ptr} + 0x60], ymm6, 1",
            "vextractf128 [{ptr} + 0x70], ymm7, 1",
            "vextractf128 [{ptr} + 0x80], ymm8, 1",
            "vextractf128 [{ptr} + 0x90], ymm9, 1",
            "vextractf128 [{ptr} + 0xA0], ymm10, 1",
            "vextractf128 [{ptr} + 0xB0], ymm11, 1",
            "vextractf128 [{ptr} + 0xC0], ymm12, 1",
            "vextractf128 [{ptr} + 0xD0], ymm13, 1",
            "vextractf128 [{ptr} + 0xE0], ymm14, 1",
            "vextractf128 [{ptr} + 0xF0], ymm15, 1",
            ptr = in(reg) area.0.as_mut_ptr(),
            options(nostack, preserves_flags),
        );
    }
}

/// Puts the sixteen `ymm` upper halves in `area` back, leaving every low half
/// alone.
///
/// `vinsertf128` takes bits 127:0 from its first source, which is the same
/// register, so this restores exactly the half the entry stubs cannot.
///
/// # Safety
///
/// `area` must hold halves saved by `save_ymm_upper_halves` on a CPU whose XCR0
/// admits the YMM component.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx")]
unsafe fn restore_ymm_upper_halves(area: &YmmUpperHalves) {
    unsafe {
        asm!(
            "vinsertf128 ymm0, ymm0, [{ptr} + 0x00], 1",
            "vinsertf128 ymm1, ymm1, [{ptr} + 0x10], 1",
            "vinsertf128 ymm2, ymm2, [{ptr} + 0x20], 1",
            "vinsertf128 ymm3, ymm3, [{ptr} + 0x30], 1",
            "vinsertf128 ymm4, ymm4, [{ptr} + 0x40], 1",
            "vinsertf128 ymm5, ymm5, [{ptr} + 0x50], 1",
            "vinsertf128 ymm6, ymm6, [{ptr} + 0x60], 1",
            "vinsertf128 ymm7, ymm7, [{ptr} + 0x70], 1",
            "vinsertf128 ymm8, ymm8, [{ptr} + 0x80], 1",
            "vinsertf128 ymm9, ymm9, [{ptr} + 0x90], 1",
            "vinsertf128 ymm10, ymm10, [{ptr} + 0xA0], 1",
            "vinsertf128 ymm11, ymm11, [{ptr} + 0xB0], 1",
            "vinsertf128 ymm12, ymm12, [{ptr} + 0xC0], 1",
            "vinsertf128 ymm13, ymm13, [{ptr} + 0xD0], 1",
            "vinsertf128 ymm14, ymm14, [{ptr} + 0xE0], 1",
            "vinsertf128 ymm15, ymm15, [{ptr} + 0xF0], 1",
            ptr = in(reg) area.0.as_ptr(),
            options(nostack, readonly, preserves_flags),
        );
    }
}

#[inline]
fn regions_overlap(src: *const u8, dst: *mut u8, len: usize) -> bool {
    let src_addr = src as usize;
    let dst_addr = dst as usize;
    match (src_addr.checked_add(len), dst_addr.checked_add(len)) {
        (Some(src_end), Some(dst_end)) => src_addr < dst_end && dst_addr < src_end,
        _ => true,
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn enable_sse_baseline() {
    let cr0 = (read_cr0() | CR0_MONITOR_COPROCESSOR) & !CR0_EMULATION;
    unsafe {
        write_cr0(cr0);
    }

    let cr4 = read_cr4() | CR4_OSFXSR | CR4_OSXMMEXCPT;
    unsafe {
        write_cr4(cr4);
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn fxsave(area: &mut SimdState) {
    unsafe {
        asm!(
            "fxsave64 [{ptr}]",
            ptr = in(reg) area,
            options(nostack, preserves_flags),
        );
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn fxrstor(area: &SimdState) {
    unsafe {
        asm!(
            "fxrstor64 [{ptr}]",
            ptr = in(reg) area,
            options(nostack, preserves_flags),
        );
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn xsave(area: &mut SimdState, mask: u64) {
    unsafe {
        asm!(
            "xsave64 [{ptr}]",
            ptr = in(reg) area,
            in("eax") mask as u32,
            in("edx") (mask >> 32) as u32,
            options(nostack, preserves_flags),
        );
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn xsaveopt(area: &mut SimdState, mask: u64) {
    unsafe {
        asm!(
            "xsaveopt64 [{ptr}]",
            ptr = in(reg) area,
            in("eax") mask as u32,
            in("edx") (mask >> 32) as u32,
            options(nostack, preserves_flags),
        );
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn xrstor(area: &SimdState, mask: u64) {
    unsafe {
        asm!(
            "xrstor64 [{ptr}]",
            ptr = in(reg) area,
            in("eax") mask as u32,
            in("edx") (mask >> 32) as u32,
            options(nostack, preserves_flags),
        );
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn xsetbv0(value: u64) {
    unsafe {
        asm!(
            "xsetbv",
            in("ecx") 0_u32,
            in("eax") value as u32,
            in("edx") (value >> 32) as u32,
            options(nostack, preserves_flags),
        );
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn read_cr0() -> u64 {
    let value: u64;
    unsafe {
        asm!(
            "mov {value}, cr0",
            value = out(reg) value,
            options(nomem, nostack, preserves_flags),
        );
    }
    value
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn write_cr0(value: u64) {
    unsafe {
        asm!(
            "mov cr0, {value}",
            value = in(reg) value,
            options(nostack, preserves_flags),
        );
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn read_cr4() -> u64 {
    let value: u64;
    unsafe {
        asm!(
            "mov {value}, cr4",
            value = out(reg) value,
            options(nomem, nostack, preserves_flags),
        );
    }
    value
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn write_cr4(value: u64) {
    unsafe {
        asm!(
            "mov cr4, {value}",
            value = in(reg) value,
            options(nostack, preserves_flags),
        );
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn xstate_selection_keeps_avx512_atomic_and_leaves_unrelated_state_disabled() {
        assert_eq!(select_xstate_mask(0, 0, 0), None);
        let avx = CPUID_FEATURE_AVX;
        let baseline = XFEATURE_BASE | XFEATURE_YMM;
        let full = baseline | XFEATURE_AVX512;
        let supported = full | (1 << 9);
        assert_eq!(select_xstate_mask(0, 0, supported), Some(XFEATURE_BASE));
        assert_eq!(select_xstate_mask(avx, 0, supported), Some(baseline));
        assert_eq!(
            select_xstate_mask(avx, CPUID_EXT_FEATURE_AVX512F, supported),
            Some(full)
        );
    }

    #[test]
    #[should_panic(expected = "CPUID advertises AVX512F without its required XSTATE components")]
    fn an_avx512_advertisement_with_missing_opmask_is_rejected() {
        select_xstate_mask(
            CPUID_FEATURE_AVX,
            CPUID_EXT_FEATURE_AVX512F,
            (XFEATURE_BASE | XFEATURE_WIDE) & !XFEATURE_OPMASK,
        );
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn avx512_hardware_round_trip_and_ipc_reset_cover_zmm_and_opmask() {
        let leaf1 = __cpuid(1);
        if cpuid7_ebx(__cpuid(0).eax) & CPUID_EXT_FEATURE_AVX512F == 0
            || leaf1.ecx & (1 << 27) == 0
            || unsafe { core::arch::x86_64::_xgetbv(0) } & 0xe7 != 0xe7
        {
            std::eprintln!("skipped AVX-512 hardware test: host OS does not enable it");
            return;
        }

        unsafe {
            asm!(
                "vpternlogd zmm15, zmm15, zmm15, 255",
                "vpternlogd zmm31, zmm31, zmm31, 255",
                "kxnorw k7, k7, k7",
                clobber_abi("C"), options(nostack),
            );
            wide_avx512_section(|| {
                asm!(
                    "vzeroupper", // Kernel AVX can clobber YMM and ZMM0–15 upper bits.
                    "vpxord zmm31, zmm31, zmm31",
                    "kxorw k7, k7, k7",
                    clobber_abi("C"), options(nostack),
                );
            });
            let mut restored = [0u8; 130];
            asm!(
                "vmovdqu64 [{ptr}], zmm15",
                "vmovdqu64 [{ptr} + 64], zmm31",
                "kmovw [{ptr} + 128], k7",
                ptr = in(reg) restored.as_mut_ptr(), options(nostack),
            );
            clear_avx512_vector_registers();
            let mut cleared = [0xffu8; 130];
            asm!(
                "vmovdqu64 [{ptr}], zmm15",
                "vmovdqu64 [{ptr} + 64], zmm31",
                "kmovw [{ptr} + 128], k7",
                ptr = in(reg) cleared.as_mut_ptr(), options(nostack),
            );
            assert_eq!(restored[16..], [0xff; 114]);
            assert_eq!(cleared, [0; 130]);
        }
    }

    #[test]
    fn a_wide_simd_section_covers_every_register_the_entry_stubs_leave_behind() {
        // The syscall stub and the interrupt stubs each save sixteen XMM
        // registers with legacy `movdqu`, which preserves ymm bits 255:128
        // rather than restoring them. So the bracket owes the caller all
        // sixteen upper halves, not the four `copy_ymm` happens to name.
        let source = include_str!("simd.rs");
        let save = source
            .split("unsafe fn save_ymm_upper_halves")
            .nth(1)
            .and_then(|rest| rest.split("\n}").next())
            .expect("upper-half save");
        let restore = source
            .split("unsafe fn restore_ymm_upper_halves")
            .nth(1)
            .and_then(|rest| rest.split("\n}").next())
            .expect("upper-half restore");
        assert_eq!(save.matches("vextractf128 [{ptr}").count(), 16);
        assert_eq!(restore.matches("vinsertf128 ymm").count(), 16);
        for register in 0..16 {
            let mut save_operand = alloc::format!(", ymm{register}, 1");
            assert!(save.contains(&save_operand), "save ymm{register}");
            save_operand = alloc::format!("vinsertf128 ymm{register}, ymm{register}, ");
            assert!(restore.contains(&save_operand), "restore ymm{register}");
        }
        assert_eq!(YMM_UPPER_HALF_BYTES, 16 * 16);
    }

    #[test]
    fn the_section_is_inert_until_a_boot_publishes_avx() {
        // `avx_enabled()` is false until the BSP admits the YMM component into
        // XCR0. Executing `vextractf128` before that is #UD, so the guard has
        // to take the inert path rather than trust the caller to check.
        assert!(!avx_enabled());
        assert!(!avx512_enabled());
        assert_eq!(wide_simd_section(|| 7), 7);
    }

    #[test]
    fn the_wide_copy_threshold_pays_for_its_own_bracket() {
        // The bracket moves 512 bytes of lane data across its two halves. A
        // wide copy below several times that is a net loss, which is what the
        // old 256-byte threshold was.
        assert!(YMM_COPY_THRESHOLD_BYTES >= 4 * 2 * YMM_UPPER_HALF_BYTES);
        assert!(YMM_COPY_THRESHOLD_BYTES > XMM_COPY_THRESHOLD_BYTES);
    }

    #[test]
    fn compute_xsave_mask_skips_components_init_in_both_hardware_and_buffer() {
        let mask = XFEATURE_BASE | XFEATURE_YMM;
        assert_eq!(compute_xsave_mask(mask, 0, 0), 0);
        assert_eq!(compute_xsave_mask(mask, 1 << 9, 1 << 10), 0);
        assert_eq!(compute_xsave_mask(mask, XFEATURE_SSE, 0), XFEATURE_SSE);
        assert_eq!(compute_xsave_mask(mask, 0, XFEATURE_YMM), XFEATURE_YMM);
        assert_eq!(
            compute_xsave_mask(mask, XFEATURE_SSE, XFEATURE_YMM),
            XFEATURE_SSE | XFEATURE_YMM
        );
        let mut state = SimdState::new();
        assert_eq!(state.xstate_bv(), 0);
        state.mark_fxsave_prefix_dirty();
        assert_eq!(state.xstate_bv(), XFEATURE_BASE);
    }
}
