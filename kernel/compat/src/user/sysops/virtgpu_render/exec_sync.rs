//! Which mapped shadow bytes one `EXECBUFFER` must publish to the DVM before
//! submission and fetch back after its fence.
//!
//! - **Owner:** pure planning over a copied command stream; the caller does
//!   every channel transfer.
//! - **Why:** the host only touches a resource's guest backing (the bytes a
//!   shadow mirrors) while executing a few virgl commands. Copying every
//!   mapped, listed object both ways on every submit moved ~920 MB/s for 4K
//!   video and kept Chrome's GPU thread inside `EXECBUFFER` 85% of the time.
//! - **Rule (virglrenderer `vrend_decode.c`/`vrend_renderer.c`):** guest
//!   backing is accessed only by `TRANSFER3D` (a GL buffer's
//!   `[data_offset, +width)`; anything else whole), `COPY_TRANSFER3D` (source, or
//!   destination of a host readback), `RESOURCE_INLINE_WRITE` and
//!   `RESOURCE_COPY_REGION` on guest-memory storage, query results written
//!   into `VIRGL_BIND_CUSTOM` objects (possibly asynchronously),
//!   `GET_MEMORY_INFO`, `GET_PIPE_RESOURCE_LAYOUT` and the video commands.
//! - **Failure:** nothing is guessed. A command outside the audited table, a
//!   malformed stream, an object whose bind is unknown (imported) or custom,
//!   or a transfer whose extent cannot be computed falls back to the previous
//!   whole-object upload and readback for exactly the objects concerned (all
//!   listed objects for an unknown command).
//! - **Invariant:** preserving readbacks compare against the exact uploaded bytes.
//!   Only audited tight 2D render-target writes into otherwise untouched staging
//!   backing can skip that upload and publish the exact fenced output span.

use alloc::vec::Vec;

const VIRGL_CCMD_NOP: u32 = 0;
const VIRGL_CCMD_RESOURCE_INLINE_WRITE: u32 = 9;
const VIRGL_CCMD_RESOURCE_COPY_REGION: u32 = 17;
const VIRGL_CCMD_TRANSFER3D: u32 = 43;
const VIRGL_CCMD_COPY_TRANSFER3D: u32 = 45;
const VIRGL_CCMD_SEND_STRING_MARKER: u32 = 51;
const VIRGL_CCMD_LINK_SHADER: u32 = 52;
const VIRGL_CCMD_CLEAR_SURFACE: u32 = 62;

const VIRGL_COPY_TRANSFER3D_FLAGS_READ_FROM_HOST: u32 = 1 << 1;
const VIRGL_TRANSFER_TO_HOST: u32 = 1;
const VIRGL_TRANSFER_FROM_HOST: u32 = 2;
pub(super) const VIRGL_BIND_CUSTOM: u32 = 1 << 17;
pub(super) const VIRGL_BIND_STAGING: u32 = 1 << 19;
const PIPE_BUFFER: u32 = 0;

/// Commands audited to never read or write any resource's guest backing.
fn command_is_backing_free(command: u32) -> bool {
    match command {
        // CREATE/BIND/DESTROY_OBJECT .. CLEAR, DRAW_VBO.
        VIRGL_CCMD_NOP..=8 => true,
        // SET_SAMPLER_VIEWS .. BLIT.
        10..=16 => true,
        // BIND_SAMPLER_STATES, BEGIN/END_QUERY, GET_QUERY_RESULT (writes only
        // the query's custom object, which is always synchronized whole),
        // SET_POLYGON_STIPPLE .. SET_UNIFORM_BUFFER, SET_SUB_CTX ..
        // SET_DEBUG_FLAGS, GET_QUERY_RESULT_QBO (GL buffer target).
        18..=42 => true,
        // END_TRANSFERS.
        44 => true,
        // SET_TWEAKS, CLEAR_TEXTURE.
        46 | 47 => true,
        VIRGL_CCMD_SEND_STRING_MARKER | VIRGL_CCMD_LINK_SHADER => true,
        VIRGL_CCMD_CLEAR_SURFACE => true,
        // PIPE_RESOURCE_CREATE/SET_TYPE, GET_MEMORY_INFO, video commands,
        // GET_PIPE_RESOURCE_LAYOUT and anything newer.
        _ => false,
    }
}

/// One object listed in the submission, as the planner needs it.
#[derive(Clone, Copy, Debug)]
pub(super) struct Listed {
    pub(super) res_handle: u32,
    /// `None` for an imported object, whose creation flags this file never saw.
    pub(super) bind: Option<u32>,
    pub(super) size: u64,
    pub(super) mapped: bool,
}

/// Layout facts of any object this file knows, for transfer extents.
#[derive(Clone, Copy, Debug)]
pub(super) struct Known {
    pub(super) res_handle: u32,
    pub(super) target: u32,
    pub(super) bytes_per_element: Option<u32>,
    /// Base-level width:height packed into a u64; zero for unaudited targets.
    pub(super) tight_rgba_2d: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct Sync {
    /// Sorted, disjoint `[start, end)` ranges published before submission.
    pub(super) upload: Vec<(u64, u64)>,
    /// Sorted, disjoint ranges fetched after the fence; always inside `upload`.
    pub(super) readback: Vec<(u64, u64)>,
    /// Exact GPU-overwritten spans; no pre-submit upload or delta comparison.
    pub(super) direct_readback: Vec<(u64, u64)>,
}

impl Sync {
    fn whole(size: u64) -> Self {
        if size == 0 {
            Self::default()
        } else {
            Self { upload: alloc::vec![(0, size)], readback: alloc::vec![(0, size)], direct_readback: Vec::new() }
        }
    }
}

/// Per listed object (same order), the bytes to synchronize.
pub(super) fn plan(commands: &[u8], listed: &[Listed], known: &[Known]) -> Vec<Sync> {
    let mut upload: Vec<Vec<(u64, u64)>> = listed.iter().map(|_| Vec::new()).collect();
    let mut readback: Vec<Vec<(u64, u64)>> = listed.iter().map(|_| Vec::new()).collect();
    let mut direct: Vec<Vec<(u64, u64)>> = listed.iter().map(|_| Vec::new()).collect();
    let mut whole: Vec<bool> = listed
        .iter()
        .map(|object| object.mapped && object.bind.is_none_or(|bind| bind & VIRGL_BIND_CUSTOM != 0))
        .collect();
    let valid = visit_transfers(commands, listed, known, |index, effect| match effect {
        Effect::Whole => whole[index] = true,
        Effect::Overwrite { start, end } => direct[index].push((start, end)),
        Effect::Range { start, end, from_host } => {
            upload[index].push((start, end));
            if from_host {
                readback[index].push((start, end));
            }
        }
    });
    listed.iter().enumerate().map(|(index, object)| {
        if !object.mapped {
            Sync::default()
        } else if !valid || whole[index] {
            Sync::whole(object.size)
        } else {
            let mut up = core::mem::take(&mut upload[index]);
            let mut down = core::mem::take(&mut readback[index]);
            let mut overwrite = core::mem::take(&mut direct[index]);
            // Any other access to this staging object keeps the conservative
            // snapshot, regardless of command order. In particular a later
            // upload may read backing that an earlier command just wrote.
            if !up.is_empty() && !overwrite.is_empty() {
                up.extend_from_slice(&overwrite);
                down.append(&mut overwrite);
            }
            Sync { upload: merge(up), readback: merge(down), direct_readback: merge(overwrite) }
        }
    }).collect()
}

pub(super) enum Effect {
    Whole,
    Overwrite { start: u64, end: u64 },
    Range { start: u64, end: u64, from_host: bool },
}

/// Only records proposed ranges. On refusal, callers must discard all prior
/// effects and synchronize every mapped object in full before submission.
fn visit_transfers(
    commands: &[u8],
    listed: &[Listed],
    known: &[Known],
    mut emit: impl FnMut(usize, Effect),
) -> bool {
    if commands.len() % 4 != 0 {
        return false;
    }
    let dword = |index: usize| -> u32 {
        let at = index * 4;
        u32::from_le_bytes([commands[at], commands[at + 1], commands[at + 2], commands[at + 3]])
    };
    let total = commands.len() / 4;
    let index_of = |res_handle: u32| listed.iter().position(|object| object.res_handle == res_handle);
    let mut at = 0;
    while at < total {
        let header = dword(at);
        let command = header & 0xff;
        let len = (header >> 16) as usize;
        if at + 1 + len > total {
            return false;
        }
        let body = |field: usize| dword(at + field);
        match command {
            VIRGL_CCMD_COPY_TRANSFER3D if len == 14 => {
                let dst = body(1);
                let src = body(12);
                let from_host = body(14) & VIRGL_COPY_TRANSFER3D_FLAGS_READ_FROM_HOST != 0;
                // The destination is normally a GL resource; a guest-memory one
                // has its backing written (or read) by the host.
                if let Some(index) = index_of(dst)
                    && listed[index].bind.is_none_or(|bind| bind & (VIRGL_BIND_STAGING | VIRGL_BIND_CUSTOM) != 0)
                {
                    emit(index, Effect::Whole);
                }
                if let Some(index) = index_of(src) {
                    let size = listed[index].size;
                    let start = u64::from(body(13)).min(size);
                    let image = known.iter().find(|object| object.res_handle == dst);
                    if from_host
                        && body(14) & !3 == 0  // only SYNCHRONIZED and READ_FROM_HOST
                        && dst != src
                        && listed[index].bind == Some(VIRGL_BIND_STAGING)
                        && body(2) == 0 && body(8) == 0 && body(11) == 1
                        && let Some(image) = image.filter(|o| o.tight_rgba_2d != 0)
                        && let Some(end) = tight_readback_end(
                            start, size, ((image.tight_rgba_2d >> 32) as u32, image.tight_rgba_2d as u32),
                            (body(6), body(7), body(9), body(10)), body(4), body(5),
                        )
                    {
                        emit(index, Effect::Overwrite { start, end });
                    } else {
                        let extent = image
                            .and_then(|object| copy_extent(object, body(4), body(5), body(9), body(10), body(11)));
                        let end = extent.map_or(size, |bytes| start.saturating_add(bytes).min(size));
                        if start < end {
                            emit(index, Effect::Range { start, end, from_host });
                        }
                    }
                }
            }
            VIRGL_CCMD_COPY_TRANSFER3D => return false,
            // Mesa's DRM winsys encodes transfers of directly mapped GL
            // buffers in the stream. For a GL buffer the host touches exactly
            // `[data_offset, data_offset + width)` of its backing
            // (`vrend_renderer_transfer_{write,send}_iov`).
            VIRGL_CCMD_TRANSFER3D
                if len >= 13
                    && matches!(body(13), VIRGL_TRANSFER_TO_HOST | VIRGL_TRANSFER_FROM_HOST)
                    && index_of(body(1)).is_some_and(|index| {
                        listed[index].bind.is_some_and(|bind| bind & (VIRGL_BIND_STAGING | VIRGL_BIND_CUSTOM) == 0)
                    })
                    && known.iter().any(|object| object.res_handle == body(1) && object.target == PIPE_BUFFER) =>
            {
                let index = index_of(body(1)).unwrap_or(0);
                let size = listed[index].size;
                let start = u64::from(body(12)).min(size);
                let end = start.saturating_add(u64::from(body(9))).min(size);
                if start < end {
                    let from_host = body(13) == VIRGL_TRANSFER_FROM_HOST;
                    emit(index, Effect::Range { start, end, from_host });
                }
            }
            VIRGL_CCMD_TRANSFER3D | VIRGL_CCMD_RESOURCE_INLINE_WRITE if len >= 1 => {
                let target = body(1);
                if let Some(index) = index_of(target) {
                    let guest_memory = command == VIRGL_CCMD_TRANSFER3D
                        || listed[index].bind.is_none_or(|bind| bind & (VIRGL_BIND_STAGING | VIRGL_BIND_CUSTOM) != 0);
                    if guest_memory {
                        emit(index, Effect::Whole);
                    }
                }
            }
            VIRGL_CCMD_RESOURCE_COPY_REGION if len >= 6 => {
                // The non-renderable fallback reads the source's and writes the
                // destination's guest backing.
                for handle in [body(1), body(6)] {
                    if let Some(index) = index_of(handle) {
                        emit(index, Effect::Whole);
                    }
                }
            }
            command if command_is_backing_free(command) => {}
            _ => return false,
        }
        at += 1 + len;
    }
    true
}

/// Exact output for a packed, uncompressed, single-layer 32-bit read.
fn tight_readback_end(
    start: u64, size: u64, image: (u32, u32), rect: (u32, u32, u32, u32),
    stride: u32, layer_stride: u32,
) -> Option<u64> {
    let (x, y, width, height) = rect;
    if width == 0 || height == 0
        || x.checked_add(width)? > image.0 || y.checked_add(height)? > image.1
    {
        return None;
    }
    let row = width.checked_mul(4)?;
    if if stride == 0 { width != image.0 } else { stride != row } {
        return None; // no padding or implicit larger mip pitch
    }
    let bytes = u64::from(row) * u64::from(height);
    let end = start.checked_add(bytes)?;
    // The renderer's IOV size and computed offsets are unsigned 32-bit.
    (size <= u64::from(u32::MAX) && end <= size
        && (layer_stride == 0 || u64::from(layer_stride) >= bytes)).then_some(end)
}

/// Upper bound of guest bytes one copy transfer reads from its source offset.
fn copy_extent(dst: &Known, stride: u32, layer_stride: u32, width: u32, height: u32, depth: u32) -> Option<u64> {
    if width == 0 || height == 0 || depth == 0 {
        return Some(0);
    }
    if dst.target == PIPE_BUFFER {
        return Some(u64::from(width));
    }
    let bpe = dst.bytes_per_element.filter(|&bytes| bytes != 0)?;
    let row_bytes = u64::from(width).checked_mul(u64::from(bpe))?;
    let row = row_bytes.max(u64::from(stride));
    let layer = row.checked_mul(u64::from(height))?.max(u64::from(layer_stride));
    layer
        .checked_mul(u64::from(depth) - 1)?
        .checked_add(row.checked_mul(u64::from(height) - 1)?)?
        .checked_add(row_bytes)
}

fn merge(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let used = coalesce_sorted(&mut ranges);
    ranges.truncate(used);
    ranges
}

/// Fold sorted intervals in place; the output prefix never overtakes the reader.
fn coalesce_sorted(ranges: &mut [(u64, u64)]) -> usize {
    let mut used = 0;
    for i in 0..ranges.len() {
        let (start, end) = ranges[i];
        if start >= end {
            continue;
        }
        if used != 0 && start <= ranges[used - 1].1 {
            ranges[used - 1].1 = ranges[used - 1].1.max(end);
        } else {
            ranges[used] = (start, end);
            used += 1;
        }
    }
    used
}

#[cfg(test)]
mod tests {
    use super::*;

    const R8: u32 = 1;
    const TEXTURE_2D: u32 = 2;

    fn cmd(command: u32, body: &[u32]) -> Vec<u32> {
        let mut out = alloc::vec![command | ((body.len() as u32) << 16)];
        out.extend_from_slice(body);
        out
    }

    fn copy_transfer(dst: u32, stride: u32, layer: u32, w: u32, h: u32, src: u32, offset: u32, flags: u32) -> Vec<u32> {
        // res, level, usage, stride, layer_stride, x, y, z, w, h, d, src, offset, flags
        cmd(VIRGL_CCMD_COPY_TRANSFER3D, &[dst, 0, 0, stride, layer, 0, 0, 0, w, h, 1, src, offset, flags])
    }

    fn bytes(dwords: &[u32]) -> Vec<u8> {
        dwords.iter().flat_map(|dword| dword.to_le_bytes()).collect()
    }

    fn staging(res_handle: u32, size: u64) -> Listed {
        Listed { res_handle, bind: Some(VIRGL_BIND_STAGING), size, mapped: true }
    }

    fn texture(res_handle: u32) -> Known {
        Known { res_handle, target: TEXTURE_2D, bytes_per_element: Some(R8), tight_rgba_2d: 0 }
    }

    #[test]
    fn staged_upload_publishes_only_the_copied_rows_and_reads_nothing_back() {
        let mut stream = cmd(1, &[7, 8]); // CREATE_OBJECT
        stream.extend(copy_transfer(20, 3840, 3840 * 100, 3840, 100, 30, 4096, 1));
        stream.extend(cmd(8, &[0; 12])); // DRAW_VBO
        let listed = [staging(30, 1 << 20), Listed { res_handle: 20, bind: Some(1 << 3), size: 1 << 23, mapped: false }];
        let plan = plan(&bytes(&stream), &listed, &[texture(20)]);
        assert_eq!(plan[0], Sync { upload: alloc::vec![(4096, 4096 + 3840 * 100)], readback: Vec::new(), direct_readback: Vec::new() });
        assert_eq!(plan[1], Sync::default());
    }

    #[test]
    fn host_readback_destination_is_uploaded_and_read_back() {
        let stream = copy_transfer(20, 64, 64 * 4, 64, 4, 30, 0, VIRGL_COPY_TRANSFER3D_FLAGS_READ_FROM_HOST);
        let plan = plan(&bytes(&stream), &[staging(30, 4096)], &[texture(20)]);
        assert_eq!(plan[0], Sync { upload: alloc::vec![(0, 256)], readback: alloc::vec![(0, 256)], direct_readback: Vec::new() });
    }

    #[test]
    fn packed_readback_skips_upload_and_does_not_cover_neighbors() {
        let texture = Known {
            bytes_per_element: Some(4), tight_rgba_2d: (64_u64 << 32) | 64, ..texture(20)
        };
        let list = [staging(30, 4096)];
        let stream = copy_transfer(20, 256, 0, 64, 4, 30, 128, 2);
        let result = plan(&bytes(&stream), &list, &[texture]);
        assert_eq!(result[0].direct_readback, [(128, 1152)]);
        assert!(result[0].upload.is_empty() && result[0].readback.is_empty());

        // A second operation reads the staging object; preserve the old plan.
        let mut mixed = stream.clone();
        mixed.extend(copy_transfer(20, 256, 0, 64, 4, 30, 128, 0));
        let result = plan(&bytes(&mixed), &list, &[texture]);
        assert_eq!(result[0].upload, [(128, 1152)]);
        assert_eq!(result[0].readback, [(128, 1152)]);
        assert!(result[0].direct_readback.is_empty());

        // Stride padding, out-of-object coverage, and unknown flags never qualify.
        for (stride, offset, flags) in [(260, 128, 2), (256, 3600, 2), (256, 128, 6)] {
            let stream = copy_transfer(20, stride, 0, 64, 4, 30, offset, flags);
            let result = plan(&bytes(&stream), &list, &[texture]);
            assert!(result[0].direct_readback.is_empty());
            assert!(!result[0].upload.is_empty());
        }
    }

    #[test]
    fn unknown_layout_or_overflow_reads_to_the_end_of_the_source() {
        let stream = copy_transfer(99, 0, 0, 64, 4, 30, 100, 0);
        let plan = plan(&bytes(&stream), &[staging(30, 4096)], &[]);
        assert_eq!(plan[0].upload, alloc::vec![(100, 4096)]);
        let stream = copy_transfer(20, u32::MAX, u32::MAX, u32::MAX, u32::MAX, 30, 100, 0);
        let plan = super::plan(&bytes(&stream), &[staging(30, 4096)], &[texture(20)]);
        assert_eq!(plan[0].upload, alloc::vec![(100, 4096)]);
    }

    #[test]
    fn unaudited_or_malformed_streams_fall_back_to_whole_objects() {
        let listed = [staging(30, 4096), Listed { res_handle: 31, bind: Some(1 << 4), size: 8192, mapped: true }];
        for stream in [
            cmd(50, &[30]),                     // GET_MEMORY_INFO
            cmd(63, &[30, 0]),                  // GET_PIPE_RESOURCE_LAYOUT
            alloc::vec![1 | (5 << 16), 0],      // length past the end
        ] {
            let plan = plan(&bytes(&stream), &listed, &[]);
            assert_eq!(plan, [Sync::whole(4096), Sync::whole(8192)]);
        }
        let plan = plan(&[0, 0, 0], &listed, &[]);
        assert_eq!(plan, [Sync::whole(4096), Sync::whole(8192)]);
    }

    #[test]
    fn custom_imported_and_guest_backing_commands_sync_their_objects_whole() {
        let listed = [
            Listed { res_handle: 1, bind: Some(VIRGL_BIND_CUSTOM), size: 64, mapped: true },
            Listed { res_handle: 2, bind: None, size: 128, mapped: true },
            Listed { res_handle: 3, bind: Some(1 << 4), size: 256, mapped: true },
            Listed { res_handle: 4, bind: Some(VIRGL_BIND_STAGING), size: 512, mapped: true },
            Listed { res_handle: 5, bind: Some(1 << 4), size: 1024, mapped: true },
            Listed { res_handle: 6, bind: Some(1 << 4), size: 2048, mapped: true },
        ];
        let mut stream = cmd(VIRGL_CCMD_TRANSFER3D, &[3; 13]);
        stream.extend(cmd(VIRGL_CCMD_RESOURCE_INLINE_WRITE, &[4, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 0]));
        stream.extend(cmd(VIRGL_CCMD_RESOURCE_INLINE_WRITE, &[6, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 0]));
        stream.extend(cmd(VIRGL_CCMD_RESOURCE_COPY_REGION, &[5, 0, 0, 0, 0, 77, 0, 0, 0, 0, 1, 1, 1]));
        let plan = plan(&bytes(&stream), &listed, &[]);
        assert_eq!(plan[0], Sync::whole(64));
        assert_eq!(plan[1], Sync::whole(128));
        assert_eq!(plan[2], Sync::whole(256));
        assert_eq!(plan[3], Sync::whole(512));
        assert_eq!(plan[4], Sync::whole(1024));
        // An inline write into a GL resource never touches its guest backing.
        assert_eq!(plan[5], Sync::default());
    }

    #[test]
    fn encoded_buffer_transfers_touch_only_their_byte_range() {
        let vertex = 1 << 4;
        let listed = [Listed { res_handle: 9, bind: Some(vertex), size: 1 << 20, mapped: true }];
        let known = [Known { res_handle: 9, target: PIPE_BUFFER, bytes_per_element: None, tight_rgba_2d: 0 }];
        // res, level, usage, stride, layer_stride, x, y, z, w, h, d, data_offset, direction
        let mut stream = cmd(VIRGL_CCMD_TRANSFER3D, &[9, 0, 0, 0, 0, 4096, 0, 0, 512, 1, 1, 4096, VIRGL_TRANSFER_TO_HOST]);
        stream.extend(cmd(VIRGL_CCMD_TRANSFER3D, &[9, 0, 0, 0, 0, 0, 0, 0, 64, 1, 1, 65536, VIRGL_TRANSFER_FROM_HOST]));
        let plan = plan(&bytes(&stream), &listed, &known);
        assert_eq!(plan[0].upload, alloc::vec![(4096, 4608), (65536, 65600)]);
        assert_eq!(plan[0].readback, alloc::vec![(65536, 65600)]);
        // A texture, an unknown direction or an unknown layout stays whole.
        let texture_known = [Known { res_handle: 9, target: TEXTURE_2D, bytes_per_element: Some(4), tight_rgba_2d: 0 }];
        assert_eq!(super::plan(&bytes(&stream), &listed, &texture_known)[0], Sync::whole(1 << 20));
        let odd = cmd(VIRGL_CCMD_TRANSFER3D, &[9, 0, 0, 0, 0, 0, 0, 0, 64, 1, 1, 0, 3]);
        assert_eq!(super::plan(&bytes(&odd), &listed, &known)[0], Sync::whole(1 << 20));
        assert_eq!(super::plan(&bytes(&stream), &listed, &[])[0], Sync::whole(1 << 20));
    }

    #[test]
    fn ranges_merge_and_stay_inside_the_object() {
        let mut stream = copy_transfer(20, 16, 64, 16, 4, 30, 0, 0);
        stream.extend(copy_transfer(20, 16, 64, 16, 4, 30, 32, 0));
        stream.extend(copy_transfer(20, 16, 64, 16, 4, 30, 200, 0));
        stream.extend(copy_transfer(20, 16, 64, 16, 4, 30, 5000, 0));
        let plan = plan(&bytes(&stream), &[staging(30, 256)], &[texture(20)]);
        assert_eq!(plan[0].upload, alloc::vec![(0, 96), (200, 256)]);
    }

    #[test]
    fn audited_command_numbers_match_the_protocol() {
        assert_eq!(VIRGL_CCMD_RESOURCE_COPY_REGION, 17);
        assert_eq!(VIRGL_CCMD_TRANSFER3D, 43);
        assert_eq!(VIRGL_CCMD_COPY_TRANSFER3D, 45);
        assert_eq!(VIRGL_CCMD_LINK_SHADER, 52);
        assert_eq!(VIRGL_CCMD_CLEAR_SURFACE, 62);
        for command in [44, 46, 47, 51, 52, 62] {
            assert!(command_is_backing_free(command));
        }
        // RESOURCE_INLINE_WRITE, PIPE_RESOURCE_CREATE/SET_TYPE, GET_MEMORY_INFO,
        // the video commands 53..=61, GET_PIPE_RESOURCE_LAYOUT and later.
        for command in [VIRGL_CCMD_RESOURCE_INLINE_WRITE, 48, 49, 50, 53, 57, 59, 61, 63, 64] {
            assert!(!command_is_backing_free(command), "{command}");
        }
    }

    #[test]
    fn zero_sized_objects_never_emit_empty_ranges_and_zero_bpe_fails_closed() {
        let listed = [staging(30, 0), staging(31, 256)];
        let plan = plan(&[1, 2, 3], &listed, &[]);
        assert_eq!(plan[0], Sync::default());
        assert_eq!(plan[1], Sync::whole(256));

        let stream = copy_transfer(20, 0, 0, 16, 4, 31, 32, 0);
        let bad_known = [Known { res_handle: 20, target: TEXTURE_2D, bytes_per_element: Some(0), tight_rgba_2d: 0 }];
        let plan = super::plan(&bytes(&stream), &[staging(31, 256)], &bad_known);
        assert_eq!(plan[0].upload, alloc::vec![(32, 256)]);
    }

    #[test]
    fn zero_sized_boxes_touch_no_bytes_and_depth_uses_layer_stride() {
        // A zero-width copy reads no backing, so nothing is published.
        let stream = copy_transfer(20, 16, 64, 0, 4, 30, 32, 0);
        assert_eq!(plan(&bytes(&stream), &[staging(30, 256)], &[texture(20)])[0], Sync::default());
        // Depth 3: two full layer strides plus the last row.
        let mut deep = copy_transfer(20, 16, 64, 16, 4, 30, 0, 0);
        deep[11] = 3; // depth dword
        let up = plan(&bytes(&deep), &[staging(30, 1024)], &[texture(20)]);
        assert_eq!(up[0].upload, alloc::vec![(0, 64 * 2 + 16 * 3 + 16)]);
    }

    #[test]
    fn tight_readback_rejects_overflowing_or_out_of_image_rectangles() {
        let image = (64, 64);
        assert_eq!(tight_readback_end(128, 4096, image, (0, 0, 64, 4), 256, 0), Some(1152));
        assert_eq!(tight_readback_end(0, 4096, image, (u32::MAX, 0, 2, 1), 0, 0), None);
        assert_eq!(tight_readback_end(0, 4096, image, (0, 63, 64, 2), 256, 0), None);
        assert_eq!(tight_readback_end(0, 4096, image, (1, 0, 64, 1), 256, 0), None);
        // width * 4 overflows u32.
        assert_eq!(tight_readback_end(0, u64::MAX, (u32::MAX, 4), (0, 0, u32::MAX, 1), 0, 0), None);
        assert_eq!(tight_readback_end(0, 4096, image, (0, 0, 0, 4), 0, 0), None);
        assert_eq!(tight_readback_end(u64::MAX - 8, 4096, image, (0, 0, 64, 4), 256, 0), None);
        assert_eq!(tight_readback_end(3900, 4096, image, (0, 0, 64, 4), 256, 0), None);
        // Objects the renderer indexes with 32 bits are never narrowed.
        assert_eq!(tight_readback_end(0, 1 << 33, image, (0, 0, 64, 4), 256, 0), None);
        // A layer stride smaller than the image is not a packed layout.
        assert_eq!(tight_readback_end(0, 4096, image, (0, 0, 64, 4), 256, 512), None);
    }

    #[test]
    fn overlapping_and_adjacent_transfers_coalesce_and_readbacks_stay_inside_uploads() {
        let flags = VIRGL_COPY_TRANSFER3D_FLAGS_READ_FROM_HOST;
        let mut stream = copy_transfer(20, 16, 64, 16, 4, 30, 0, 0);
        stream.extend(copy_transfer(20, 16, 64, 16, 4, 30, 32, flags));
        stream.extend(copy_transfer(20, 16, 64, 16, 4, 30, 96, 0));
        let plan = plan(&bytes(&stream), &[staging(30, 4096)], &[texture(20)]);
        assert_eq!(plan[0].upload, alloc::vec![(0, 160)]);
        assert_eq!(plan[0].readback, alloc::vec![(32, 96)]);
        for &(start, end) in &plan[0].readback {
            assert!(plan[0].upload.iter().any(|&(a, b)| a <= start && end <= b));
        }
    }

    #[test]
    fn offsets_past_the_object_and_huge_strides_never_leave_it() {
        for offset in [4096, 5000, u32::MAX] {
            let stream = copy_transfer(20, 16, 64, 16, 4, 30, offset, 0);
            assert_eq!(plan(&bytes(&stream), &[staging(30, 4096)], &[texture(20)])[0], Sync::default());
        }
        let stream = copy_transfer(20, u32::MAX, u32::MAX, 16, 4, 30, 4000, VIRGL_COPY_TRANSFER3D_FLAGS_READ_FROM_HOST);
        let result = plan(&bytes(&stream), &[staging(30, 4096)], &[texture(20)]);
        assert_eq!(result[0].upload, alloc::vec![(4000, 4096)]);
        assert_eq!(result[0].readback, alloc::vec![(4000, 4096)]);
    }
}
