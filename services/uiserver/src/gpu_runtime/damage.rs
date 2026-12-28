//! GPU atlas damage diffing, streaming copyout, and damage rectangle accumulation.
//!
//! - **Owner:** `uiserver::gpu_runtime` owns atlas diffing, bounded incremental
//!   reconstruction, write-combining row copies, and per-slot damage tracking.
//! - **Boundary:** Atlas bounds, source/destination lengths, and incoming damage
//!   rects are validated before any streaming copy or damage merge.
//! - **Lifecycle:** Diff rebuilt atlas against private mirror within budget,
//!   copy damaged spans into the mapped slot using AVX2/SSE2 streaming stores,
//!   issue `_mm_sfence`, and record accumulated damage for unsubmitted slots.
//! - **Concurrency:** Pure UI-thread pixel operations; `finish_atlas_streaming_stores`
//!   fences non-temporal stores prior to cross-domain submission.
//! - **Failure:** Out-of-bounds damage or over-budget rebuild falls back to
//!   explicit full-atlas damage or returns `EINVAL`.
//! - **Forbidden:** No un-fenced non-temporal store visibility, no unchecked
//!   raw pointer copy, and no full-atlas reallocation per frame.
//! - **Evidence:** `gpu-frame-lifecycle` and `check-performance-contracts.sh`.

use super::*;

pub(super) fn rebind_layers(layers: &mut [GpuSceneLayer], capability: GpuTextureCapability) {
    for layer in layers {
        if let GpuLayerKind::Texture { region } = &mut layer.kind {
            region.atlas = capability;
        }
    }
}

pub(super) fn sync_retained_region_versions(
    regions: &mut [AtlasRegionEntry],
    state: &AppState,
    dock_signature: u64,
) {
    for entry in regions {
        match entry.kind {
            AtlasRegionKind::WaylandCsd { surface_id }
            | AtlasRegionKind::WaylandSsd { surface_id, .. } => {
                if let Some(window) = state
                    .wayland_windows
                    .iter()
                    .find(|window| window.surface_id == surface_id)
                {
                    entry.content_version = window.content_version;
                }
            }
            AtlasRegionKind::Console { session_handle, .. } => {
                if let Some(window) = state
                    .console_windows
                    .iter()
                    .find(|window| window.session_handle == session_handle)
                {
                    entry.content_version = window.surface_cache.content_version;
                }
            }
            AtlasRegionKind::Dock => {
                entry.content_version = dock_signature;
            }
            AtlasRegionKind::Desktop | AtlasRegionKind::Cursor { .. } => {}
        }
    }
}

pub(super) fn push_damage_span(
    damage: &mut Vec<DvmGpuAtlasDamage>,
    bounds: &mut Rect,
    collapsed: &mut bool,
    y: usize,
    first: usize,
    last: usize,
) {
    let limit = driver_domain_protocol::DVM_GPU_ATLAS_MAX_DAMAGE_RECTS as usize;
    push_damage_span_within(damage, 0, limit, bounds, collapsed, y, first, last);
}

#[allow(clippy::too_many_arguments)]
pub(super) fn push_damage_span_within(
    damage: &mut Vec<DvmGpuAtlasDamage>,
    region_start: usize,
    region_limit: usize,
    bounds: &mut Rect,
    collapsed: &mut bool,
    y: usize,
    first: usize,
    last: usize,
) {
    let changed = Rect {
        x: first,
        y,
        width: last + 1 - first,
        height: 1,
    };
    *bounds = bounds.union(changed);
    if *collapsed {
        damage[region_start] = damage_from_rect(*bounds);
        return;
    }
    if damage.len() > region_start {
        if let Some(band) = damage.last_mut() {
            if band.x as usize == changed.x
                && band.width as usize == changed.width
                && band.y as usize + band.height as usize == y
            {
                band.height += 1;
                return;
            }
        }
    }
    if damage.len() - region_start >= region_limit {
        damage.truncate(region_start);
        damage.push(damage_from_rect(*bounds));
        *collapsed = true;
    } else {
        damage.push(damage_from_rect(changed));
    }
}

/// Commit only the regions modified during an incremental scene rebuild into
/// `atlas` and record their exact disjoint damage bands. Regions unchanged from
/// the retained atlas and unused pixels outside the new layout stay untouched
/// in `atlas` (and therefore remain identical to every GPU backing slot).
#[allow(clippy::too_many_arguments)]
pub(super) fn diff_and_commit_incremental_rebuild(
    atlas: &mut [u32],
    scratch: &[u32],
    atlas_width: usize,
    atlas_height: usize,
    stride: usize,
    changed_outer_rects: &[Rect],
    border_only_rects: &[Rect],
    damage: &mut Vec<DvmGpuAtlasDamage>,
) -> Result<(), i32> {
    damage.clear();
    if atlas.len() != scratch.len()
        || atlas_width == 0
        || atlas_height == 0
        || stride < atlas_width
        || u32::try_from(atlas_width).is_err()
        || u32::try_from(atlas_height).is_err()
        || (atlas_height - 1)
            .checked_mul(stride)
            .and_then(|row| row.checked_add(atlas_width))
            .is_none_or(|required| required > atlas.len())
    {
        return Err(EINVAL);
    }
    let limit = driver_domain_protocol::DVM_GPU_ATLAS_MAX_DAMAGE_RECTS as usize;
    let outer_count = changed_outer_rects.iter().filter(|r| !r.is_empty()).count();
    let has_borders = border_only_rects.iter().any(|r| !r.is_empty());
    let total_regions = outer_count + usize::from(has_borders);
    let per_region = total_regions <= limit;

    let mut global_bounds = Rect::empty();
    let mut global_collapsed = false;
    let mut completed_regions = 0_usize;

    for &outer in changed_outer_rects {
        if outer.is_empty() {
            continue;
        }
        if outer.x.checked_add(outer.width).is_none_or(|end| end > atlas_width)
            || outer.y.checked_add(outer.height).is_none_or(|end| end > atlas_height)
        {
            return Err(EINVAL);
        }
        if per_region {
            let region_start = damage.len();
            let remaining_after = total_regions - 1 - completed_regions;
            let region_limit = limit.saturating_sub(damage.len() + remaining_after).max(1);
            let mut region_bounds = Rect::empty();
            let mut region_collapsed = false;
            crate::simd::diff_and_commit_rect_u32(
                atlas,
                scratch,
                outer.x,
                outer.y,
                outer.width,
                outer.height,
                stride,
                |y, first, last| {
                    push_damage_span_within(
                        damage,
                        region_start,
                        region_limit,
                        &mut region_bounds,
                        &mut region_collapsed,
                        y,
                        first,
                        last,
                    );
                },
            );
            completed_regions += 1;
        } else {
            crate::simd::diff_and_commit_rect_u32(
                atlas,
                scratch,
                outer.x,
                outer.y,
                outer.width,
                outer.height,
                stride,
                |y, first, last| {
                    push_damage_span(
                        damage,
                        &mut global_bounds,
                        &mut global_collapsed,
                        y,
                        first,
                        last,
                    );
                },
            );
        }
    }
    if has_borders {
        let region_start = if per_region { damage.len() } else { 0 };
        let region_limit = if per_region {
            limit.saturating_sub(damage.len()).max(1)
        } else {
            limit
        };
        let mut border_bounds = Rect::empty();
        let mut border_collapsed = false;
        let (bounds_ref, collapsed_ref) = if per_region {
            (&mut border_bounds, &mut border_collapsed)
        } else {
            (&mut global_bounds, &mut global_collapsed)
        };
        for &inner in border_only_rects {
            if inner.is_empty() {
                continue;
            }
            if inner.x == 0
                || inner.y == 0
                || inner.x + inner.width >= atlas_width
                || inner.y + inner.height >= atlas_height
            {
                return Err(EINVAL);
            }
            let outer_x = inner.x - 1;
            let outer_y = inner.y - 1;
            let outer_w = inner.width + 2;
            let outer_right = inner.x + inner.width;
            let outer_bottom = inner.y + inner.height;

            // Top and bottom 1-px padding rows.
            for row_y in [outer_y, outer_bottom] {
                let start = row_y * stride + outer_x;
                let row = &mut atlas[start..start + outer_w];
                if let Some(first) = row.iter().position(|&p| p != 0) {
                    let last = row.iter().rposition(|&p| p != 0).unwrap_or(first);
                    row[first..=last].fill(0);
                    push_damage_span_within(
                        damage,
                        region_start,
                        region_limit,
                        bounds_ref,
                        collapsed_ref,
                        row_y,
                        outer_x + first,
                        outer_x + last,
                    );
                }
            }
            // Left and right 1-px padding columns (between top and bottom rows).
            for col_x in [outer_x, outer_right] {
                for row_y in inner.y..inner.y + inner.height {
                    let idx = row_y * stride + col_x;
                    if atlas[idx] != 0 {
                        atlas[idx] = 0;
                        push_damage_span_within(
                            damage,
                            region_start,
                            region_limit,
                            bounds_ref,
                            collapsed_ref,
                            row_y,
                            col_x,
                            col_x,
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

/// Diff a full non-incremental rebuild directly into `atlas` while recording
/// disjoint damage bands in the same cache-warm pass, avoiding a separate
/// full-atlas `copy_from_slice` over direct DVM-shared memory.
pub(super) fn diff_and_commit_full_rebuild(
    atlas: &mut [u32],
    scratch: &[u32],
    width: usize,
    height: usize,
    stride: usize,
    damage: &mut Vec<DvmGpuAtlasDamage>,
) -> Result<(), i32> {
    damage.clear();
    if atlas.len() != scratch.len()
        || width == 0
        || height == 0
        || stride < width
        || u32::try_from(width).is_err()
        || u32::try_from(height).is_err()
        || (height - 1)
            .checked_mul(stride)
            .and_then(|row| row.checked_add(width))
            .is_none_or(|required| required > atlas.len())
    {
        return Err(EINVAL);
    }
    let mut bounds = Rect::empty();
    let mut collapsed = false;
    crate::simd::diff_and_commit_rect_u32(
        atlas,
        scratch,
        0,
        0,
        width,
        height,
        stride,
        |y, first, last| push_damage_span(damage, &mut bounds, &mut collapsed, y, first, last),
    );
    Ok(())
}

/// Compare owned atlases without turning distant changed rows into one large
/// upload. Equal horizontal spans merge only across adjacent changed rows;
/// each resulting band has a disjoint Y range. If fragmentation exceeds the
/// wire limit, one conservative bounding rectangle covers every changed pixel.
pub(super) fn difference_damage_into(
    previous: &[u32],
    next: &[u32],
    width: usize,
    height: usize,
    stride: usize,
    damage: &mut Vec<DvmGpuAtlasDamage>,
) -> Result<(), i32> {
    damage.clear();
    if previous.len() != next.len()
        || width == 0
        || height == 0
        || stride < width
        || u32::try_from(width).is_err()
        || u32::try_from(height).is_err()
        || (height - 1).checked_mul(stride)
            .and_then(|row| row.checked_add(width)).is_none()
    {
        return Err(EINVAL);
    }
    let mut bounds = Rect::empty();
    let mut collapsed = false;
    crate::simd::for_each_diff_row_u32(
        previous,
        next,
        0,
        0,
        width,
        height,
        stride,
        |y, first, last| push_damage_span(damage, &mut bounds, &mut collapsed, y, first, last),
    );
    Ok(())
}

/// Keep exact bounding-box expectations readable in existing regression
/// cases while exercising the same band extraction used by real submissions.
#[cfg(test)]
pub(super) fn difference_bounds(
    previous: &[u32],
    next: &[u32],
    width: usize,
    height: usize,
    stride: usize,
) -> Option<Rect> {
    let mut damage = Vec::new();
    difference_damage_into(previous, next, width, height, stride, &mut damage).ok()?;
    let mut bounds = Rect::empty();
    for band in damage {
        bounds = bounds.union(Rect {
            x: band.x as usize,
            y: band.y as usize,
            width: band.width as usize,
            height: band.height as usize,
        });
    }
    (!bounds.is_empty()).then_some(bounds)
}

pub(super) fn damage_from_rect(rect: Rect) -> DvmGpuAtlasDamage {
    DvmGpuAtlasDamage {
        x: rect.x as u32,
        y: rect.y as u32,
        width: rect.width as u32,
        height: rect.height as u32,
    }
}

pub(super) fn damage_pixel_count(damage: &[DvmGpuAtlasDamage]) -> u64 {
    damage.iter().fold(0_u64, |total, rect| {
        total.saturating_add(u64::from(rect.width) * u64::from(rect.height))
    })
}

pub(super) fn reconstruction_damage_within_budget(pixels: u64, atlas_width: u32, atlas_height: u32) -> bool {
    let atlas_pixels = u64::from(atlas_width).saturating_mul(u64::from(atlas_height));
    pixels.saturating_mul(MAX_RECONSTRUCTION_DAMAGE_DENOMINATOR)
        <= atlas_pixels.saturating_mul(MAX_RECONSTRUCTION_DAMAGE_NUMERATOR)
}

/// Rebase an equal-sized private atlas using checked transport damage from
/// snapshot_damage_for_slot_into. The source mapping is only read here.
pub(super) fn rebase_private_atlas(
    destination: &mut [u32],
    source: &[u32],
    stride: usize,
    damage: &[DvmGpuAtlasDamage],
) {
    for rect in damage {
        let start = rect.y as usize * stride + rect.x as usize;
        let width = rect.width as usize;
        if width == stride {
            let range = start..start + width * rect.height as usize;
            destination[range.clone()].copy_from_slice(&source[range]);
        } else {
            for y in 0..rect.height as usize {
                let at = start + y * stride;
                destination[at..at + width].copy_from_slice(&source[at..at + width]);
            }
        }
    }
}

pub(super) fn copy_atlas_damage_to_slot(
    destination: &mut [u32],
    source: &[u32],
    stride_pixels: usize,
    damage: &[DvmGpuAtlasDamage],
    atlas_width: u32,
    atlas_height: u32,
) -> Result<(), i32> {
    let required = stride_pixels
        .checked_mul(atlas_height as usize)
        .ok_or(EINVAL)?;
    if stride_pixels < atlas_width as usize
        || destination.len() < required
        || source.len() < required
    {
        return Err(EINVAL);
    }
    if !driver_domain_protocol::dvm_gpu_atlas_damage_is_valid(
        damage,
        atlas_width,
        atlas_height,
        false,
    ) {
        return Err(EINVAL);
    }
    for rect in damage {
        let width = rect.width as usize;
        let x = rect.x as usize;
        // The complete geometry and every rectangle were checked before any
        // stores. Every offset below is bounded by `required`, including the
        // final row; no fallible branch may bypass the publication fence.
        let start = rect.y as usize * stride_pixels + x;
        if width == stride_pixels {
            let end = start + rect.height as usize * stride_pixels;
            copy_row_to_atlas(
                &mut destination[start..end],
                &source[start..end],
            );
            continue;
        }
        for row in 0..rect.height as usize {
            let row_start = start + row * stride_pixels;
            let row_end = row_start + width;
            copy_row_to_atlas(
                &mut destination[row_start..row_end],
                &source[row_start..row_end],
            );
        }
    }
    finish_atlas_streaming_stores(!damage.is_empty());
    Ok(())
}

pub(super) fn copy_row_to_atlas(destination: &mut [u32], source: &[u32]) {
    debug_assert_eq!(destination.len(), source.len());
    #[cfg(target_arch = "x86_64")]
    {
        // SSE2 is mandatory on x86-64. Streaming stores avoid the read-for-
        // ownership traffic and cache pollution on a large shared WB target.
        // Keep tiny damage on the compiler's ordinary copy path.
        const STREAMING_STORE_MIN_PIXELS: usize = 64;
        if destination.len() >= 256 && crate::simd::avx2_enabled() {
            // SAFETY: The runtime feature probe verifies OS XSAVE support.
            // The helper aligns only the destination prefix and bounds each
            // unrolled write; publication remains the caller's single sfence.
            unsafe { copy_wc_avx2(destination, source) };
            return;
        }
        if destination.len() >= STREAMING_STORE_MIN_PIXELS {
            use core::arch::x86_64::{__m128i, _mm_loadu_si128, _mm_stream_si128};

            let alignment_pixels =
                ((16 - (destination.as_mut_ptr() as usize & 15)) & 15) / size_of::<u32>();
            let prefix = alignment_pixels.min(destination.len());
            destination[..prefix].copy_from_slice(&source[..prefix]);

            let mut index = prefix;
            while index + 16 <= destination.len() {
                // SAFETY: a whole 64-byte block is in both slices. Each
                // destination is 16-byte aligned after the prefix above;
                // source reads permit unaligned addresses.
                unsafe {
                    let source_ptr = source.as_ptr().add(index).cast::<__m128i>();
                    let destination_ptr = destination.as_mut_ptr().add(index).cast::<__m128i>();
                    let a = _mm_loadu_si128(source_ptr);
                    let b = _mm_loadu_si128(source_ptr.add(1));
                    let c = _mm_loadu_si128(source_ptr.add(2));
                    let d = _mm_loadu_si128(source_ptr.add(3));
                    _mm_stream_si128(destination_ptr, a);
                    _mm_stream_si128(destination_ptr.add(1), b);
                    _mm_stream_si128(destination_ptr.add(2), c);
                    _mm_stream_si128(destination_ptr.add(3), d);
                }
                index += 16;
            }
            while index + 4 <= destination.len() {
                // SAFETY: `index + 4` is bounded above. The source load may be
                // unaligned; the destination prefix makes every streaming
                // store 16-byte aligned as required by `_mm_stream_si128`.
                unsafe {
                    let value = _mm_loadu_si128(source.as_ptr().add(index).cast::<__m128i>());
                    _mm_stream_si128(destination.as_mut_ptr().add(index).cast::<__m128i>(), value);
                }
                index += 4;
            }
            destination[index..].copy_from_slice(&source[index..]);
            return;
        }
    }

    destination.copy_from_slice(source);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub(super) unsafe fn copy_wc_avx2(destination: &mut [u32], source: &[u32]) {
    use core::arch::x86_64::{__m256i, _mm256_loadu_si256, _mm256_stream_si256};

    let prefix = (((32 - (destination.as_mut_ptr() as usize & 31)) & 31)
        / size_of::<u32>()).min(destination.len());
    destination[..prefix].copy_from_slice(&source[..prefix]);
    let mut i = prefix;
    while i + 32 <= destination.len() {
        // SAFETY: Four vectors are in both ranges; the destination is aligned
        // to 32 bytes and source loads explicitly allow unaligned addresses.
        unsafe {
            let from = source.as_ptr().add(i).cast::<__m256i>();
            let to = destination.as_mut_ptr().add(i).cast::<__m256i>();
            let a = _mm256_loadu_si256(from);
            let b = _mm256_loadu_si256(from.add(1));
            let c = _mm256_loadu_si256(from.add(2));
            let d = _mm256_loadu_si256(from.add(3));
            _mm256_stream_si256(to, a);
            _mm256_stream_si256(to.add(1), b);
            _mm256_stream_si256(to.add(2), c);
            _mm256_stream_si256(to.add(3), d);
        }
        i += 32;
    }
    destination[i..].copy_from_slice(&source[i..]);
}

pub(super) fn finish_atlas_streaming_stores(wrote_pixels: bool) {
    #[cfg(target_arch = "x86_64")]
    if wrote_pixels {
        // SAFETY: SSE2 is part of the x86-64 baseline. The fence makes all
        // slot writes globally visible before the commit ioctl publishes the
        // generation and signals the DVM. Small scalar tails also target a
        // same destination, so keep the one publication fence.
        unsafe {
            core::arch::x86_64::_mm_sfence();
        }
    }
}

#[cfg(test)]
pub(super) fn snapshot_damage_for_slot(
    retained_epoch: u64,
    current_epoch: u64,
    requested: &[DvmGpuAtlasDamage],
    history: &VecDeque<AtlasDamageEpoch>,
    atlas_width: u32,
    atlas_height: u32,
) -> Result<Vec<DvmGpuAtlasDamage>, i32> {
    let mut damage = Vec::new();
    snapshot_damage_for_slot_into(
        retained_epoch,
        current_epoch,
        requested,
        history,
        atlas_width,
        atlas_height,
        &mut damage,
    )?;
    Ok(damage)
}

pub(super) fn snapshot_damage_for_slot_into(
    retained_epoch: u64,
    current_epoch: u64,
    requested: &[DvmGpuAtlasDamage],
    history: &VecDeque<AtlasDamageEpoch>,
    atlas_width: u32,
    atlas_height: u32,
    accumulated: &mut Vec<DvmGpuAtlasDamage>,
) -> Result<(), i32> {
    accumulated.clear();
    let predecessor = current_epoch.checked_sub(1).ok_or(EINVAL)?;
    if atlas_width == 0 || atlas_height == 0 {
        return Err(EINVAL);
    }
    validate_damage(requested, atlas_width, atlas_height)?;
    if retained_epoch != 0 && retained_epoch == predecessor {
        // The wire rejects overlapping damage even for an exact predecessor.
        // Normalizing here also avoids copying the same texels repeatedly.
        if !accumulate_damage(accumulated, requested, atlas_width, atlas_height)? {
            full_atlas_damage(accumulated, atlas_width, atlas_height);
        }
        return Ok(());
    }
    if retained_epoch == 0 {
        full_atlas_damage(accumulated, atlas_width, atlas_height);
        return Ok(());
    }
    if retained_epoch >= current_epoch {
        debug_line(&format!(
            "uiserver: gpu damage epoch rejected retained={retained_epoch} current={current_epoch}"
        ));
        return Err(EINVAL);
    }

    let mut expected_epoch = retained_epoch.checked_add(1).ok_or(EINVAL)?;
    for entry in history {
        if entry.epoch < expected_epoch {
            continue;
        }
        if entry.epoch >= current_epoch {
            break;
        }
        if entry.epoch != expected_epoch {
            full_atlas_damage(accumulated, atlas_width, atlas_height);
            return Ok(());
        }
        if !accumulate_damage(
            accumulated,
            entry.damage.as_slice(),
            atlas_width,
            atlas_height,
        )? {
            full_atlas_damage(accumulated, atlas_width, atlas_height);
            return Ok(());
        }
        expected_epoch = expected_epoch.checked_add(1).ok_or(EINVAL)?;
    }
    if expected_epoch != current_epoch {
        full_atlas_damage(accumulated, atlas_width, atlas_height);
        return Ok(());
    }
    if !accumulate_damage(accumulated, requested, atlas_width, atlas_height)? {
        full_atlas_damage(accumulated, atlas_width, atlas_height);
    }
    Ok(())
}

pub(super) fn full_atlas_damage(
    damage: &mut Vec<DvmGpuAtlasDamage>,
    atlas_width: u32,
    atlas_height: u32,
) {
    damage.clear();
    damage.push(DvmGpuAtlasDamage {
        x: 0,
        y: 0,
        width: atlas_width,
        height: atlas_height,
    });
}

pub(super) fn validate_damage(
    damage: &[DvmGpuAtlasDamage],
    atlas_width: u32,
    atlas_height: u32,
) -> Result<(), i32> {
    for rect in damage {
        let right = rect.x.checked_add(rect.width).ok_or(EINVAL)?;
        let bottom = rect.y.checked_add(rect.height).ok_or(EINVAL)?;
        if rect.width == 0 || rect.height == 0 || right > atlas_width || bottom > atlas_height {
            debug_line(&format!(
                "uiserver: gpu damage rejected rect={},{} {}x{} atlas={}x{}",
                rect.x, rect.y, rect.width, rect.height, atlas_width, atlas_height
            ));
            return Err(EINVAL);
        }
    }
    Ok(())
}

pub(super) fn accumulate_damage(
    accumulated: &mut Vec<DvmGpuAtlasDamage>,
    damage: &[DvmGpuAtlasDamage],
    atlas_width: u32,
    atlas_height: u32,
) -> Result<bool, i32> {
    validate_damage(damage, atlas_width, atlas_height)?;
    for rect in damage {
        let mut merged = *rect;
        let mut index = 0;
        while index < accumulated.len() {
            if accumulated[index].overlaps(merged) {
                merged = damage_union(accumulated.swap_remove(index), merged)?;
                // The larger union may now overlap an earlier rectangle.
                index = 0;
            } else {
                index += 1;
            }
        }
        accumulated.push(merged);
        if accumulated.len() > driver_domain_protocol::DVM_GPU_ATLAS_MAX_DAMAGE_RECTS as usize {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn damage_union(
    left: DvmGpuAtlasDamage,
    right: DvmGpuAtlasDamage,
) -> Result<DvmGpuAtlasDamage, i32> {
    let left_right = left.x.checked_add(left.width).ok_or(EINVAL)?;
    let left_bottom = left.y.checked_add(left.height).ok_or(EINVAL)?;
    let right_right = right.x.checked_add(right.width).ok_or(EINVAL)?;
    let right_bottom = right.y.checked_add(right.height).ok_or(EINVAL)?;
    let x = left.x.min(right.x);
    let y = left.y.min(right.y);
    Ok(DvmGpuAtlasDamage {
        x,
        y,
        width: left_right.max(right_right).checked_sub(x).ok_or(EINVAL)?,
        height: left_bottom.max(right_bottom).checked_sub(y).ok_or(EINVAL)?,
    })
}
