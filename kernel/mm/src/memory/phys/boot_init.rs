//! Early-boot physical-memory map validation, asset reservation, and
//! one-time initialization of the allocator bitmap and descriptor catalog.
//!
//! - **Owner:** `kernel-mm::phys` owns boot-time sizing and reservation of
//!   bitmaps, free-run indices, frame descriptors, and COW mapping records.
//! - **Boundary:** Firmware memory-map entries are untrusted and may overlap;
//!   every usable entry is clipped to `DIRECT_MAP_PHYS_LIMIT`, excludes page
//!   zero, and splits around every non-usable entry.
//! - **Lifecycle:** Runs once under `PHYS_POOL.state` lock before any dynamic
//!   allocation; repeat calls are no-ops once `initialized` is true.
//! - **Concurrency:** Single-CPU early boot under `irq_safe` and central lock.
//! - **Failure:** Missing usable memory, sizing overflow, or insufficient
//!   contiguous backing panics explicitly before any partial publication.
//! - **Forbidden:** No lending physical page zero, no overlapping usable
//!   spans, and no publishing the allocator before descriptors are installed.
//! - **Evidence:** `physical-frame-lifecycle` and
//!   `usable_region_spans_exclude_overlapping_withheld_ranges`.

use core::ptr;

use boot_protocol::{BootInfo, BootMemoryKind, BootMemoryRegion};

use crate::memory::kernel_vm::{DIRECT_MAP_PHYS_LIMIT, higher_half_addr};

use super::allocator_state::PhysAllocatorState;
use super::bitmap::{BitmapView, MAX_USABLE_RANGES, UsableFrameRange, align_down, align_up};
use super::frame_cache::{MAX_PHYS_SHARDS, PHYS_POOL, PHYS_SHARD_ALIGN_FRAMES, frame_cache_params};
use super::frame_descriptor_ledger::{CowMappingRecord, FRAME_DESCRIPTORS, FrameDescriptorRecord};
use super::free_word_index::FreeRunIndex;
use super::{BITS_PER_WORD, PAGE_SIZE, irq_safe, min_free_for};

pub fn init(boot_info_ptr: *const BootInfo) {
    irq_safe(|| {
        let mut state = PHYS_POOL.init_lock();
        if state.initialized {
            return;
        }

        let boot_info = boot_info_from_ptr(boot_info_ptr);
        let memory_map = boot_memory_map(boot_info);

        let max_phys_end = usable_region_spans(memory_map)
            .filter_map(|(start_phys, page_count)| {
                (page_count as u64)
                    .checked_mul(PAGE_SIZE)
                    .and_then(|bytes| start_phys.checked_add(bytes))
            })
            .max()
            .unwrap_or(0);
        if max_phys_end == 0 {
            panic!("boot memory map did not expose usable physical memory");
        }

        let frame_count = (max_phys_end / PAGE_SIZE) as usize;
        let bitmap_words = frame_count.div_ceil(BITS_PER_WORD);
        let Some(used_bitmap_bytes) = bitmap_words.checked_mul(core::mem::size_of::<u64>()) else {
            panic!("physical allocator bitmap size overflow: bitmap_words={bitmap_words}");
        };
        // Compute disjoint 16 MiB-aligned shard geometry so bitmap words and
        // 2 MiB huge blocks never straddle a shard boundary.
        let (shard_count, shard_step) = if frame_count >= 2 * PHYS_SHARD_ALIGN_FRAMES {
            let max_by_align = (frame_count / PHYS_SHARD_ALIGN_FRAMES).min(MAX_PHYS_SHARDS);
            let step = (frame_count.div_ceil(max_by_align))
                .div_ceil(PHYS_SHARD_ALIGN_FRAMES)
                * PHYS_SHARD_ALIGN_FRAMES;
            let count = frame_count.div_ceil(step).max(1).min(MAX_PHYS_SHARDS);
            (count, step)
        } else {
            (1, frame_count)
        };
        let mut free_index_words = 0_usize;
        for s in 0..shard_count {
            let s_start = s * shard_step;
            let s_end = (s_start + shard_step).min(frame_count);
            let s_words = s_end.saturating_sub(s_start).div_ceil(BITS_PER_WORD);
            let Some(words) = FreeRunIndex::backing_words(s_words) else {
                panic!(
                    "physical free-word index exceeds direct-map geometry: shard={s} bitmap_words={s_words}"
                );
            };
            let Some(sum) = free_index_words.checked_add(words) else {
                panic!("physical free-word index total size overflow");
            };
            free_index_words = sum;
        }
        let Some(free_index_bytes) = free_index_words.checked_mul(core::mem::size_of::<u64>())
        else {
            panic!("physical free-word index size overflow: free_index_words={free_index_words}");
        };
        let Some(bitmap_bytes) = used_bitmap_bytes
            .checked_mul(2)
            .and_then(|bytes| bytes.checked_add(free_index_bytes))
        else {
            panic!(
                "physical allocator bitmap size overflow: used_bitmap_bytes={used_bitmap_bytes} free_index_bytes={free_index_bytes}"
            );
        };
        let bitmap_pages = bitmap_bytes.div_ceil(PAGE_SIZE as usize);
        let Some(frame_descriptor_bytes) =
            frame_count.checked_mul(core::mem::size_of::<FrameDescriptorRecord>())
        else {
            panic!("frame descriptor size overflow: frame_count={frame_count}");
        };
        let frame_descriptor_pages = frame_descriptor_bytes.div_ceil(PAGE_SIZE as usize);
        let cow_mapping_count = frame_count;
        let Some(cow_mapping_bytes) =
            cow_mapping_count.checked_mul(core::mem::size_of::<CowMappingRecord>())
        else {
            panic!("COW mapping record size overflow: cow_mapping_count={cow_mapping_count}");
        };
        let cow_mapping_pages = cow_mapping_bytes.div_ceil(PAGE_SIZE as usize);
        let image_start = align_down(boot_info.nucleus_image.phys_start, PAGE_SIZE);
        let image_end = boot_info
            .nucleus_image
            .phys_start
            .checked_add(boot_info.nucleus_image.size)
            .and_then(|end| align_up(end, PAGE_SIZE))
            .unwrap_or(DIRECT_MAP_PHYS_LIMIT)
            .min(DIRECT_MAP_PHYS_LIMIT);
        let early_system = boot_info.early_system_image;
        let early_system_start = if early_system.is_present() {
            align_down(early_system.ptr, PAGE_SIZE)
        } else {
            0
        };
        let early_system_end = if early_system.is_present() {
            early_system
                .ptr
                .checked_add(early_system.len)
                .and_then(|end| align_up(end, PAGE_SIZE))
                .unwrap_or(0)
                .min(DIRECT_MAP_PHYS_LIMIT)
        } else {
            0
        };

        let Some(bitmap_phys) = find_usable_span_excluding_ranges(
            memory_map,
            bitmap_pages,
            &[
                (image_start, image_end),
                (early_system_start, early_system_end),
                (
                    nucleus_core::ap_trampoline::TRAMPOLINE_PHYS,
                    nucleus_core::ap_trampoline::TRAMPOLINE_PHYS
                        + nucleus_core::ap_trampoline::RESERVED_BYTES,
                ),
            ],
        ) else {
            panic!("failed to reserve physical allocator bitmap");
        };

        let bitmap_ptr = higher_half_addr(bitmap_phys) as *mut u64;
        // SAFETY: `bitmap_phys` was just reserved from usable memory outside
        // the kernel image, early-system image, and AP trampoline, spans
        // `bitmap_bytes`, and is reached through the direct map. `init` runs
        // once before any allocation, so nothing else references the region.
        unsafe {
            ptr::write_bytes(bitmap_ptr.cast::<u8>(), 0, bitmap_bytes);
            ptr::write_bytes(bitmap_ptr.cast::<u8>(), 0xff, used_bitmap_bytes);
        }

        let Some(frame_descriptor_phys) = find_usable_span_excluding_ranges(
            memory_map,
            frame_descriptor_pages,
            &[
                (image_start, image_end),
                (early_system_start, early_system_end),
                (
                    nucleus_core::ap_trampoline::TRAMPOLINE_PHYS,
                    nucleus_core::ap_trampoline::TRAMPOLINE_PHYS
                        + nucleus_core::ap_trampoline::RESERVED_BYTES,
                ),
                (bitmap_phys, bitmap_phys + bitmap_pages as u64 * PAGE_SIZE),
            ],
        ) else {
            panic!("failed to reserve physical frame descriptors");
        };
        let Some(cow_mapping_phys) = find_usable_span_excluding_ranges(
            memory_map,
            cow_mapping_pages,
            &[
                (image_start, image_end),
                (early_system_start, early_system_end),
                (
                    nucleus_core::ap_trampoline::TRAMPOLINE_PHYS,
                    nucleus_core::ap_trampoline::TRAMPOLINE_PHYS
                        + nucleus_core::ap_trampoline::RESERVED_BYTES,
                ),
                (bitmap_phys, bitmap_phys + bitmap_pages as u64 * PAGE_SIZE),
                (
                    frame_descriptor_phys,
                    frame_descriptor_phys + frame_descriptor_pages as u64 * PAGE_SIZE,
                ),
            ],
        ) else {
            panic!("failed to reserve COW mapping records");
        };
        let frame_descriptor_ptr =
            higher_half_addr(frame_descriptor_phys) as *mut FrameDescriptorRecord;
        let cow_mapping_ptr = higher_half_addr(cow_mapping_phys) as *mut CowMappingRecord;
        // SAFETY: `find_usable_span_excluding_ranges` selected this complete,
        // direct-mapped boot span; it is reserved before normal allocation and
        // covers exactly `frame_descriptor_bytes` zero-initialized descriptors.
        unsafe {
            ptr::write_bytes(frame_descriptor_ptr.cast::<u8>(), 0, frame_descriptor_bytes);
            ptr::write_bytes(cow_mapping_ptr.cast::<u8>(), 0, cow_mapping_bytes);
        }
        FRAME_DESCRIPTORS.install(
            frame_descriptor_ptr,
            frame_count,
            cow_mapping_ptr,
            cow_mapping_count,
        );

        let mut global_geo = super::bitmap::Geometry::new();
        global_geo.frame_count = frame_count;
        global_geo.used = BitmapView::from_raw(bitmap_ptr, bitmap_words);
        // SAFETY: the allocation spans both bitmaps and all shard indices,
        // zeroed above except `used`, whose initially-full words mark no free frames.
        global_geo.cached =
            BitmapView::from_raw(unsafe { bitmap_ptr.add(bitmap_words) }, bitmap_words);
        global_geo.bitmap_phys_start = bitmap_phys;
        global_geo.bitmap_page_count = bitmap_pages;

        for (start_phys, page_count) in usable_region_spans(memory_map) {
            let start_frame = (start_phys / PAGE_SIZE) as usize;
            if global_geo.usable_range_count >= MAX_USABLE_RANGES {
                panic!("boot memory map has too many usable ranges");
            }
            global_geo.usable_ranges[global_geo.usable_range_count] = UsableFrameRange {
                start_frame,
                page_count,
            };
            global_geo.usable_range_count += 1;
        }
        global_geo.sort_and_merge_usable_ranges();

        let mut total_usable = 0_usize;
        let mut total_free_pre_reserve = 0_usize;
        let mut shards: [PhysAllocatorState; MAX_PHYS_SHARDS] =
            [const { PhysAllocatorState::new() }; MAX_PHYS_SHARDS];
        let mut index_offset = bitmap_words * 2;
        for s in 0..shard_count {
            let s_start = s * shard_step;
            let s_end = (s_start + shard_step).min(frame_count);
            let s_frames = s_end - s_start;
            let s_start_word = s_start / BITS_PER_WORD;
            let s_words = s_frames.div_ceil(BITS_PER_WORD);
            let st = &mut shards[s];
            st.frame_base = s_start;
            st.geo.frame_count = s_frames;
            // SAFETY: shard spans are disjoint, word-aligned prefixes inside the
            // reserved bitmap backing.
            st.geo.used =
                BitmapView::from_raw(unsafe { bitmap_ptr.add(s_start_word) }, s_words);
            st.geo.cached = BitmapView::from_raw(
                unsafe { bitmap_ptr.add(bitmap_words + s_start_word) },
                s_words,
            );
            let s_idx_words = FreeRunIndex::backing_words(s_words).unwrap();
            st.free_words =
                unsafe { FreeRunIndex::from_raw(bitmap_ptr.add(index_offset), s_words) };
            index_offset += s_idx_words;

            // Clip the bitmap backing reservation into this shard's local coordinates.
            let bmp_start_f = (bitmap_phys / PAGE_SIZE) as usize;
            let bmp_end_f = bmp_start_f + bitmap_pages;
            let ov_start = bmp_start_f.max(s_start);
            let ov_end = bmp_end_f.min(s_end);
            if ov_end > ov_start {
                st.geo.bitmap_phys_start = (ov_start - s_start) as u64 * PAGE_SIZE;
                st.geo.bitmap_page_count = ov_end - ov_start;
            }

            for range_index in 0..global_geo.usable_range_count {
                let range = global_geo.usable_ranges[range_index];
                let r_start = range.start_frame.max(s_start);
                let r_end = range.end_frame().min(s_end);
                if r_end <= r_start {
                    continue;
                }
                let local_start = r_start - s_start;
                let local_pages = r_end - r_start;
                st.geo.usable_ranges[st.geo.usable_range_count] = UsableFrameRange {
                    start_frame: local_start,
                    page_count: local_pages,
                };
                st.geo.usable_range_count += 1;
                st.mark_range_free(local_start, local_pages);
                st.usable_frames = st
                    .usable_frames
                    .checked_add(local_pages)
                    .expect("usable frame count overflow");
                st.free_frames = st
                    .free_frames
                    .checked_add(local_pages)
                    .expect("free frame count overflow");
            }
            st.reserve_phys_range(
                boot_info.nucleus_image.phys_start,
                boot_info.nucleus_image.size,
            );
            if early_system_start < early_system_end {
                st.reserve_phys_range(early_system.ptr, early_system.len);
            }
            st.reserve_phys_range(bitmap_phys, bitmap_pages as u64 * PAGE_SIZE);
            st.reserve_phys_range(
                frame_descriptor_phys,
                frame_descriptor_pages as u64 * PAGE_SIZE,
            );
            st.reserve_phys_range(cow_mapping_phys, cow_mapping_pages as u64 * PAGE_SIZE);
            total_usable = total_usable
                .checked_add(st.usable_frames)
                .expect("global usable frame count overflow");
            total_free_pre_reserve = total_free_pre_reserve
                .checked_add(st.free_frames)
                .expect("global free frame count overflow");
        }
        let global_min_free = min_free_for(total_free_pre_reserve);
        (global_geo.cache_batch, global_geo.cache_high) = frame_cache_params(total_usable);
        let mut assigned_min_free = 0_usize;
        for s in 0..shard_count {
            let st = &mut shards[s];
            let share = if s + 1 == shard_count {
                global_min_free.saturating_sub(assigned_min_free)
            } else if total_free_pre_reserve == 0 {
                0
            } else {
                ((st.free_frames as u128 * global_min_free as u128)
                    / total_free_pre_reserve as u128) as usize
            };
            st.min_free_frames = share.min(st.free_frames);
            assigned_min_free = assigned_min_free.saturating_add(st.min_free_frames);
            st.geo.cache_batch = global_geo.cache_batch;
            st.geo.cache_high = global_geo.cache_high;
            st.initialized = true;
        }

        PHYS_POOL.install_shards_locked(&mut state, global_geo, shard_step, shards, shard_count);
    });
}

fn boot_info_from_ptr(boot_info_ptr: *const BootInfo) -> &'static BootInfo {
    // SAFETY: the pointer is the one the boot handoff gave the kernel entry.
    // `from_ptr` rejects a null, misaligned, or invalidly encoded block; that
    // the block is mapped and not concurrently written is the handoff's
    // contract, stated in `BootInfo::from_ptr`'s safety section.
    match unsafe { BootInfo::from_ptr(boot_info_ptr) } {
        Ok(boot_info) => boot_info,
        Err(error) => panic!("{}", error.as_str()),
    }
}

fn boot_memory_map(boot_info: &BootInfo) -> &'static [BootMemoryRegion] {
    // SAFETY: `boot_info` passed `BootInfo::validate`, which requires a
    // non-null, aligned `entries_ptr` and a non-zero `entry_count`, and the
    // handoff keeps the memory-map array resident and unmodified for the life
    // of the kernel.
    unsafe {
        core::slice::from_raw_parts(
            boot_info.memory_map.entries_ptr as *const BootMemoryRegion,
            boot_info.memory_map.entry_count as usize,
        )
    }
}

pub(super) fn usable_region_spans<'a>(
    regions: &'a [BootMemoryRegion],
) -> impl Iterator<Item = (u64, usize)> + 'a {
    regions
        .iter()
        .flat_map(move |region| usable_region_pieces(regions, usable_region_bounds(region)))
}

fn usable_region_bounds(region: &BootMemoryRegion) -> Option<(u64, u64)> {
    if region.kind != BootMemoryKind::Usable || region.page_count == 0 {
        return None;
    }

    let start = align_up(region.phys_start, PAGE_SIZE)?.clamp(PAGE_SIZE, DIRECT_MAP_PHYS_LIMIT);
    let end = region
        .page_count
        .checked_mul(PAGE_SIZE)
        .and_then(|bytes| region.phys_start.checked_add(bytes))
        .map(|end| align_down(end, PAGE_SIZE))
        .unwrap_or(0)
        .min(DIRECT_MAP_PHYS_LIMIT);
    (end > start).then_some((start, end))
}

fn usable_region_pieces<'a>(
    regions: &'a [BootMemoryRegion],
    bounds: Option<(u64, u64)>,
) -> impl Iterator<Item = (u64, usize)> + 'a {
    let (mut cursor, end) = bounds.unwrap_or((0, 0));
    core::iter::from_fn(move || {
        while cursor < end {
            let blocker = regions
                .iter()
                .filter(|other| other.kind != BootMemoryKind::Usable && other.page_count != 0)
                .filter_map(|other| {
                    let blocker_start = align_down(other.phys_start, PAGE_SIZE);
                    let blocker_end = other
                        .page_count
                        .checked_mul(PAGE_SIZE)
                        .and_then(|bytes| other.phys_start.checked_add(bytes))
                        .and_then(|end| align_up(end, PAGE_SIZE))
                        .unwrap_or(u64::MAX);
                    (blocker_start < end && blocker_end > cursor)
                        .then_some((blocker_start.max(cursor), blocker_end))
                })
                .min_by_key(|&(blocker_start, _)| blocker_start);
            let (piece_end, resume) = match blocker {
                Some((blocker_start, blocker_end)) => (blocker_start, blocker_end),
                None => (end, end),
            };
            let piece_start = cursor;
            cursor = resume;
            if piece_end > piece_start {
                return Some((
                    piece_start,
                    ((piece_end - piece_start) / PAGE_SIZE) as usize,
                ));
            }
        }
        None
    })
}

pub(super) fn find_usable_span_excluding_ranges(
    regions: &[BootMemoryRegion],
    required_pages: usize,
    reserved_ranges: &[(u64, u64)],
) -> Option<u64> {
    if required_pages == 0 {
        return None;
    }

    let required_bytes = required_pages as u64 * PAGE_SIZE;
    for (span_start, page_count) in usable_region_spans(regions) {
        let span_end = span_start + page_count as u64 * PAGE_SIZE;
        let mut candidate = span_start;
        loop {
            let candidate_end = candidate.checked_add(required_bytes)?;
            if candidate_end > span_end {
                break;
            }
            let next_candidate = reserved_ranges
                .iter()
                .filter_map(|&(reserved_start, reserved_end)| {
                    (reserved_start < reserved_end
                        && candidate < reserved_end
                        && reserved_start < candidate_end)
                        .then_some(reserved_end)
                })
                .max();
            let Some(next_candidate) = next_candidate else {
                return Some(candidate);
            };
            candidate = align_up(next_candidate, PAGE_SIZE)?;
        }
    }

    None
}

#[cfg(test)]
pub(super) fn find_usable_span_excluding_range(
    regions: &[BootMemoryRegion],
    required_pages: usize,
    reserved_start: u64,
    reserved_end: u64,
) -> Option<u64> {
    find_usable_span_excluding_ranges(regions, required_pages, &[(reserved_start, reserved_end)])
}
