// RING3-MIGRATION-REFERENCE START: hot-path exception: devmgrd/uiserver own
// display ioctl admission, surface policy, and presentation routing. Ring0
// keeps framebuffer mapping, current-process user-copy, display surface handles,
// and hot present substrate.
use alloc::vec;
use core::convert::TryFrom;

use x86_64::VirtAddr;

use driver_domain_protocol::{
    DVM_GPU_PIXEL_FORMAT_BGRA8888, DVM_GPU_PIXEL_FORMAT_BGRX8888, DVM_GPU_PIXEL_FORMAT_RGBA8888,
    DVM_GPU_PIXEL_FORMAT_RGBX8888, DVM_GPU_RENDER_HEADER_BYTES, DVM_GPU_RENDER_MAX_BATCH_BYTES,
    DVM_GPU_RENDER_MAX_COMMANDS, DVM_GPU_RENDER_MAX_DIMENSION, DVM_GPU_RENDER_MAX_IN_FLIGHT,
    DVM_GPU_RENDER_MAX_SOURCES, DVM_GPU_RENDER_SOURCE_BYTES, DVM_GPU_SOURCE_FLAG_EXTERNAL_VIRGL,
    DVM_GPU_SOURCE_REQUIRED_FLAGS, DvmGpuRenderBatchHeader, DvmGpuRenderSource,
};

use crate::io::gui;
use crate::memory::paging;
use crate::user::abi::device::{
    self, DISPLAY_GPU_ABI_VERSION, DISPLAY_GPU_INFO_FLAG_DIRECT_DMABUF,
    DISPLAY_GPU_SUBMIT_FLAG_DIRECT_DMABUF,
    DISPLAY_INFO_FLAG_GPU_COMPOSITOR, DISPLAY_SURFACE_FLAG_GPU_ATLAS, DisplayGpuCompletionQuery,
    DisplayGpuDamage, DisplayGpuExternalSource, DisplayGpuInfo, DisplayGpuSubmitExtRequest,
    DisplayGpuSubmitRequest, DisplayInfo, DisplayPresentRectRequest, DisplayPresentRequest,
    DisplaySurfaceCreate, PIXEL_FORMAT_BGRA8888,
};
use crate::user::handles::{DisplaySurfaceHandle, KernelHandle};
use crate::user::process_state::UserProcessState;

use super::{DeviceError, read_user_struct, write_user_struct};

#[path = "display_bounds.rs"]
mod bounds;

const _: () = assert!(bounds::MAX_RENDER_DIMENSION == DVM_GPU_RENDER_MAX_DIMENSION);
const _: () = assert!(bounds::MAX_RENDER_SOURCES == DVM_GPU_RENDER_MAX_SOURCES);
const _: () = assert!(bounds::RENDER_HEADER_BYTES == DVM_GPU_RENDER_HEADER_BYTES);
const _: () = assert!(bounds::RENDER_SOURCE_BYTES == DVM_GPU_RENDER_SOURCE_BYTES);
const _: () = assert!(bounds::PIXEL_FORMAT_BGRA8888 == DVM_GPU_PIXEL_FORMAT_BGRA8888);
const _: () = assert!(bounds::PIXEL_FORMAT_BGRX8888 == DVM_GPU_PIXEL_FORMAT_BGRX8888);
const _: () = assert!(bounds::PIXEL_FORMAT_RGBA8888 == DVM_GPU_PIXEL_FORMAT_RGBA8888);
const _: () = assert!(bounds::PIXEL_FORMAT_RGBX8888 == DVM_GPU_PIXEL_FORMAT_RGBX8888);

const MAX_DISPLAY_SURFACES_PER_PROCESS: usize = 4;

pub(crate) fn prepare_ioctl(request: u64, gpu_atlas_create_slot: Option<u32>) {
    if device::display_ioctl_is_known(request) {
        // Transport discovery and MMIO publication can take the sleepable
        // MMIO registry. Run it before compat pins the process handle table;
        // the ioctl itself revalidates the fd and all generation-stamped
        // objects after this phase.
        let _ = gui::display_info();
        let _ = crate::io::dvm_display::gpu_atlas_info();
        if request == device::DISPLAY_IOCTL_CREATE_SURFACE
            && let Some(slot) = gpu_atlas_create_slot
        {
            // The argument and exact next-free slot were captured under the
            // process owner before this sleepable preflight. Map only that
            // slot; mapping all three 16 MiB apertures on the first CREATE
            // serialized UI bootstrap for many seconds under KVM.
            let _ = crate::io::dvm_display::gpu_atlas_slot_mapping(slot);
        }
    }
}

pub(crate) fn gpu_atlas_create_slot_from_user(
    process_state: &UserProcessState,
    request: u64,
    arg: u64,
) -> Option<u32> {
    if request != device::DISPLAY_IOCTL_CREATE_SURFACE {
        return None;
    }
    let create =
        read_user_struct::<DisplaySurfaceCreate>(process_state.address_space(), arg).ok()?;
    if create.flags != DISPLAY_SURFACE_FLAG_GPU_ATLAS {
        return None;
    }
    let gpu = crate::io::dvm_display::gpu_atlas_info_snapshot()?;
    (0..gpu.slot_count).find(|slot| !process_state.handles().gpu_atlas_slot_in_use(*slot))
}

fn display_info() -> Result<DisplayInfo, DeviceError> {
    let info = gui::display_info_snapshot().ok_or(DeviceError::DisplayUnavailable)?;
    let flags = if crate::io::dvm_display::gpu_atlas_info_snapshot().is_some() {
        info.flags | DISPLAY_INFO_FLAG_GPU_COMPOSITOR
    } else {
        info.flags
    };
    Ok(DisplayInfo::bgra8888(
        info.width,
        info.height,
        info.stride_bytes,
        info.bytes_per_pixel,
        info.generation,
        flags,
    ))
}

pub(crate) fn ioctl(
    process_id: u64,
    process_state: &mut UserProcessState,
    request: u64,
    arg: u64,
) -> Result<u64, DeviceError> {
    match request {
        device::DISPLAY_IOCTL_GET_INFO => {
            let info = display_info()?;
            write_user_struct(process_state.address_space(), arg, &info)?;
            Ok(0)
        }
        device::DISPLAY_IOCTL_CREATE_SURFACE => {
            let mut create =
                read_user_struct::<DisplaySurfaceCreate>(process_state.address_space(), arg)?;
            let display = display_info()?;
            if !display.is_primary_provider() {
                return Err(DeviceError::DisplayUnavailable);
            }
            if create.pixel_format != PIXEL_FORMAT_BGRA8888 || create.reserved != 0 {
                return Err(DeviceError::InvalidArgument);
            }
            if process_state.handles().display_surface_count() >= MAX_DISPLAY_SURFACES_PER_PROCESS {
                return Err(DeviceError::InvalidArgument);
            }
            let surface = if create.flags == 0 {
                if create.width != display.width || create.height != display.height {
                    return Err(DeviceError::InvalidArgument);
                }
                create_surface(
                    process_id,
                    create.width,
                    create.height,
                    create.pixel_format,
                    display,
                )
                .ok_or(DeviceError::InvalidArgument)?
            } else if create.flags == DISPLAY_SURFACE_FLAG_GPU_ATLAS {
                let gpu = crate::io::dvm_display::gpu_atlas_info_snapshot()
                    .ok_or(DeviceError::DisplayUnavailable)?;
                if create.width != gpu.width || create.height != gpu.height {
                    return Err(DeviceError::InvalidArgument);
                }
                let slot = (0..gpu.slot_count)
                    .find(|slot| !process_state.handles().gpu_atlas_slot_in_use(*slot))
                    .ok_or(DeviceError::TryAgain)?;
                create_gpu_atlas_surface(
                    create.width,
                    create.height,
                    create.pixel_format,
                    display,
                    slot,
                )
                .ok_or(DeviceError::InvalidArgument)?
            } else {
                return Err(DeviceError::InvalidArgument);
            };
            let Some(handle) = process_state
                .handles_mut()
                .install(KernelHandle::DisplaySurface(surface))
            else {
                if let Some(region) = surface.shared_region() {
                    crate::ipc::release_shared_region_descriptor(region);
                }
                return Err(DeviceError::TryAgain);
            };
            create.handle = u32::try_from(handle).map_err(|_| DeviceError::InvalidArgument)?;
            create.bytes_per_pixel = surface.bytes_per_pixel();
            create.stride_bytes = surface.stride_bytes();
            create.reserved = surface.binding_slot().unwrap_or(0);
            create.mapping_len = surface.mapping_len();
            create.generation = surface.generation();
            if let Err(error) = write_user_struct(process_state.address_space(), arg, &create) {
                let _ = process_state.handles_mut().close(handle);
                return Err(error);
            }
            Ok(0)
        }
        device::DISPLAY_IOCTL_GPU_GET_INFO => {
            let display = display_info()?;
            let gpu = crate::io::dvm_display::gpu_atlas_info_snapshot()
                .ok_or(DeviceError::DisplayUnavailable)?;
            let info = DisplayGpuInfo {
                version: DISPLAY_GPU_ABI_VERSION,
                flags: if gpu.submit_flags
                    == driver_domain_protocol::DVM_GPU_ATLAS_SUBMIT_FLAG_DIRECT_DMABUF
                {
                    DISPLAY_GPU_INFO_FLAG_DIRECT_DMABUF
                } else {
                    return Err(DeviceError::DisplayUnavailable);
                },
                atlas_width: gpu.width,
                atlas_height: gpu.height,
                atlas_stride_bytes: gpu.stride_bytes,
                slot_count: gpu.slot_count,
                max_commands: DVM_GPU_RENDER_MAX_COMMANDS,
                max_batch_bytes: DVM_GPU_RENDER_MAX_BATCH_BYTES as u32,
                generation: display.generation,
                context_id: gpu.context_id,
                context_epoch: gpu.context_epoch,
                prime_fence_value: gpu.prime_fence_value,
                prime_duration_ns: gpu.prime_duration_ns,
            };
            if info.slot_count != DVM_GPU_RENDER_MAX_IN_FLIGHT {
                return Err(DeviceError::DisplayUnavailable);
            }
            write_user_struct(process_state.address_space(), arg, &info)?;
            Ok(0)
        }
        device::DISPLAY_IOCTL_GPU_SUBMIT => {
            let request =
                read_user_struct::<DisplayGpuSubmitRequest>(process_state.address_space(), arg)?;
            handle_gpu_submit(process_state, &request, &[])
        }
        device::DISPLAY_IOCTL_GPU_SUBMIT_EXT => {
            let request =
                read_user_struct::<DisplayGpuSubmitExtRequest>(process_state.address_space(), arg)?;
            if request.reserved != 0 {
                return Err(DeviceError::InvalidArgument);
            }
            const MAX_EXT: usize = DVM_GPU_RENDER_MAX_SOURCES as usize - 1;
            let ext_count = request.external_source_count as usize;
            let bytes_len = bounds::user_array_byte_len(
                request.external_sources_ptr,
                ext_count,
                core::mem::size_of::<DisplayGpuExternalSource>(),
                MAX_EXT,
            )
            .ok_or(DeviceError::InvalidArgument)?;
            let mut ext_sources = [DisplayGpuExternalSource::default(); MAX_EXT];
            if ext_count != 0 {
                let ptr = VirtAddr::new(request.external_sources_ptr);
                process_state
                    .address_space()
                    .validate_user_read_buffer(ptr, bytes_len)?;
                // SAFETY: `DisplayGpuExternalSource` is `#[repr(C)]` (`UserDevicePod`: 32 bytes,
                // no padding, all bit patterns valid), so copying into `&mut ext_sources[..ext_count]`
                // reads exactly `bytes_len` bytes from the validated user buffer.
                let raw_bytes = unsafe {
                    core::slice::from_raw_parts_mut(
                        ext_sources.as_mut_ptr().cast::<u8>(),
                        bytes_len,
                    )
                };
                process_state.address_space().copy_from_user(ptr, raw_bytes)?;
            }
            handle_gpu_submit(process_state, &request.base, &ext_sources[..ext_count])
        }
        device::DISPLAY_IOCTL_GPU_QUERY_COMPLETION => {
            let mut query =
                read_user_struct::<DisplayGpuCompletionQuery>(process_state.address_space(), arg)?;
            if query.reserved != 0 || query.completion.iter().any(|byte| *byte != 0) {
                return Err(DeviceError::InvalidArgument);
            }
            let surface = gpu_atlas_surface(process_state, query.surface_handle)?;
            let slot = surface.binding_slot().ok_or(DeviceError::InvalidArgument)?;
            use crate::io::dvm_display::DvmGpuCompletionOutcome;
            match crate::io::dvm_display::query_gpu_atlas_completion(slot, |completion| {
                query.completion.copy_from_slice(completion);
                // This process-state borrow pins the current address-space
                // identity. The fixed-size copy uses resident translations
                // and cannot invoke a blocking pager or offload.
                write_user_struct(process_state.address_space(), arg, &query)
            }) {
                DvmGpuCompletionOutcome::Completed => Ok(0),
                DvmGpuCompletionOutcome::DeliveryFailed(error) => Err(error),
                DvmGpuCompletionOutcome::Pending => {
                    Err(DeviceError::TryAgain)
                }
                DvmGpuCompletionOutcome::Unavailable => {
                    Err(DeviceError::DisplayUnavailable)
                }
                DvmGpuCompletionOutcome::Invalid => {
                    Err(DeviceError::InvalidArgument)
                }
            }
        }
        device::DISPLAY_IOCTL_PRESENT | device::DISPLAY_IOCTL_PRESENT_RECT => {
            PinnedDisplayPresent::capture(process_state, request, arg)?.submit()
        }
        _ => Err(DeviceError::Unsupported),
    }
}

/// A full snapshot can take tens of milliseconds on the first cold mapping.
/// Copy the arguments and retain the exact backing under the process guard;
/// after unlock neither an fd number nor a userspace address is dereferenced.
/// The pin is a lifetime guarantee, not a claim that a client cannot draw.
pub struct PinnedDisplayPresent {
    surface: DisplaySurfaceHandle,
    rect: Option<DisplayPresentRectRequest>,
    _hold: crate::ipc::KernelSharedRegionMappingHold,
}

impl PinnedDisplayPresent {
    pub fn capture(state: &UserProcessState, op: u64, arg: u64) -> Result<Self, DeviceError> {
        let (fd, reserved, rect) = match op {
            device::DISPLAY_IOCTL_PRESENT => {
                let req = read_user_struct::<DisplayPresentRequest>(state.address_space(), arg)?;
                (req.surface_handle, req.reserved, None)
            }
            device::DISPLAY_IOCTL_PRESENT_RECT => {
                let req = read_user_struct::<DisplayPresentRectRequest>(state.address_space(), arg)?;
                (req.surface_handle, req.reserved, Some(req))
            }
            _ => return Err(DeviceError::Unsupported),
        };
        if reserved != 0 { return Err(DeviceError::InvalidArgument); }
        let Some(KernelHandle::DisplaySurface(surface)) = state.handles().get(u64::from(fd)) else {
            return Err(DeviceError::InvalidArgument);
        };
        let hold = surface.shared_region().and_then(crate::ipc::acquire_shared_region_mapping)
            .ok_or(DeviceError::InvalidArgument)?;
        Ok(Self { surface: *surface, rect, _hold: hold })
    }

    pub fn submit(self) -> Result<u64, DeviceError> {
        // Revalidate live provider geometry and generation at use, while the
        // region remains retained even across concurrent close and munmap.
        match self.rect {
            Some(r) => present_surface_rect(self.surface, r.x as usize, r.y as usize,
                r.width as usize, r.height as usize)?,
            None => present_surface(self.surface)?,
        }
        Ok(0)
    }
}

fn gpu_atlas_surface(
    process_state: &UserProcessState,
    surface_handle: u32,
) -> Result<DisplaySurfaceHandle, DeviceError> {
    let surface = match process_state.handles().get(u64::from(surface_handle)) {
        Some(KernelHandle::DisplaySurface(surface)) => *surface,
        Some(_) | None => return Err(DeviceError::InvalidArgument),
    };
    let display = display_info()?;
    let gpu =
        crate::io::dvm_display::gpu_atlas_info_snapshot().ok_or(DeviceError::DisplayUnavailable)?;
    if !surface.is_gpu_atlas()
        || surface.generation() != display.generation
        || surface.width() != gpu.width
        || surface.height() != gpu.height
        || surface.stride_bytes() != gpu.stride_bytes
        || surface.pixel_format() != PIXEL_FORMAT_BGRA8888
        || surface
            .binding_slot()
            .is_none_or(|slot| slot >= gpu.slot_count)
    {
        return Err(DeviceError::InvalidArgument);
    }
    Ok(surface)
}

fn surface_kernel_ptr(surface: DisplaySurfaceHandle) -> Result<(*const u8, usize), DeviceError> {
    let (src_ptr, mapped_len) = surface
        .shared_region_kernel_mapping()
        .or_else(|| {
            surface
                .shared_region()
                .and_then(crate::ipc::map_shared_region)
        })
        .ok_or(DeviceError::InvalidArgument)?;
    let frame_len =
        usize::try_from(surface.frame_len()).map_err(|_| DeviceError::InvalidArgument)?;
    if src_ptr.is_null() || mapped_len < frame_len {
        return Err(DeviceError::InvalidArgument);
    }
    Ok((src_ptr.cast_const(), mapped_len))
}

pub(crate) fn present_surface(surface: DisplaySurfaceHandle) -> Result<(), DeviceError> {
    let display = display_info()?;
    validate_surface_for_present(surface, display)?;
    let region = surface
        .mapped_region()
        .ok_or(DeviceError::InvalidArgument)?;
    validate_surface_mapping(surface, region)?;
    let (ptr, _) = surface_kernel_ptr(surface)?;
    match gui::present_userspace_frame_from_kernel_bgra8888(
        ptr,
        surface.width() as usize,
        surface.height() as usize,
        surface.stride_bytes() as usize,
    ) {
        gui::GuiPresentOutcome::Presented => Ok(()),
        gui::GuiPresentOutcome::Backpressured => Err(DeviceError::TryAgain),
        gui::GuiPresentOutcome::Unavailable => Err(DeviceError::DisplayUnavailable),
    }
}

pub(crate) fn present_surface_rect(
    surface: DisplaySurfaceHandle,
    x: usize,
    y: usize,
    width: usize,
    height: usize,
) -> Result<(), DeviceError> {
    let display = display_info()?;
    validate_surface_for_present(surface, display)?;
    match bounds::validate_present_rect(x, y, width, height, surface.width(), surface.height()) {
        bounds::PresentRect::Empty => return Ok(()),
        bounds::PresentRect::Invalid => return Err(DeviceError::InvalidArgument),
        bounds::PresentRect::Valid { .. } => {}
    }
    let region = surface
        .mapped_region()
        .ok_or(DeviceError::InvalidArgument)?;
    validate_surface_mapping(surface, region)?;
    let (ptr, _) = surface_kernel_ptr(surface)?;
    match gui::present_userspace_frame_rect_from_kernel_bgra8888(
        gui::KernelBgraFrame {
            src_ptr: ptr,
            width: surface.width() as usize,
            height: surface.height() as usize,
            stride_bytes: surface.stride_bytes() as usize,
        },
        gui::GuiDamageRect {
            x,
            y,
            width,
            height,
        },
    ) {
        gui::GuiPresentOutcome::Presented => Ok(()),
        gui::GuiPresentOutcome::Backpressured => Err(DeviceError::TryAgain),
        gui::GuiPresentOutcome::Unavailable => Err(DeviceError::DisplayUnavailable),
    }
}

fn create_surface(
    process_id: u64,
    width: u32,
    height: u32,
    pixel_format: u32,
    display: DisplayInfo,
) -> Option<DisplaySurfaceHandle> {
    if width != display.width || height != display.height || pixel_format != display.pixel_format {
        return None;
    }
    let mut surface = DisplaySurfaceHandle::new_with_stride(
        width,
        height,
        display.stride_bytes,
        pixel_format,
        display.generation,
    )?;
    let region =
        crate::ipc::create_shared_region_for_process(process_id, surface.mapping_len() as usize)
            .ok()?;
    surface.set_shared_region(region);
    Some(surface)
}

fn create_gpu_atlas_surface(
    width: u32,
    height: u32,
    pixel_format: u32,
    display: DisplayInfo,
    binding_slot: u32,
) -> Option<DisplaySurfaceHandle> {
    let gpu = crate::io::dvm_display::gpu_atlas_info_snapshot()?;
    if width != gpu.width
        || height != gpu.height
        || pixel_format != display.pixel_format
        || binding_slot >= gpu.slot_count
    {
        return None;
    }
    let mut surface = DisplaySurfaceHandle::new_gpu_atlas(
        width,
        height,
        pixel_format,
        display.generation,
        binding_slot,
    )?;
    if surface.stride_bytes() != gpu.stride_bytes {
        return None;
    }
    let (phys_start, kernel_mapping, mapping_len) =
        crate::io::dvm_display::gpu_atlas_slot_mapping(binding_slot)?;
    if mapping_len != surface.mapping_len() as usize
        || !surface.set_external_physical_mapping(phys_start, kernel_mapping as u64, mapping_len)
    {
        return None;
    }
    Some(surface)
}

fn validate_surface_for_present(
    surface: DisplaySurfaceHandle,
    display: DisplayInfo,
) -> Result<(), DeviceError> {
    if surface.generation() != display.generation {
        return Err(DeviceError::StaleSurface);
    }
    if surface.width() != display.width
        || surface.height() != display.height
        || surface.bytes_per_pixel() != display.bytes_per_pixel
        || surface.stride_bytes() != display.stride_bytes
        || surface.pixel_format() != display.pixel_format
    {
        return Err(DeviceError::InvalidArgument);
    }
    let (expected_frame_len, expected_mapping_len) = bounds::surface_frame_and_mapping_len(
        display.width,
        display.height,
        display.stride_bytes,
        display.bytes_per_pixel,
    )
    .ok_or(DeviceError::InvalidArgument)?;
    if surface.frame_len() != expected_frame_len || surface.mapping_len() != expected_mapping_len {
        return Err(DeviceError::InvalidArgument);
    }
    Ok(())
}

fn validate_surface_mapping(
    surface: DisplaySurfaceHandle,
    region: paging::UserRegion,
) -> Result<(), DeviceError> {
    if !bounds::user_mapping_covers_surface(
        region.start.as_u64(),
        region.page_count,
        surface.mapping_len(),
    ) {
        return Err(DeviceError::InvalidArgument);
    }
    Ok(())
}

/// Virgl resource format numbers from `virgl_hw.h`. An XRGB/XBGR view may
/// discard alpha, but cannot invent it or swap the red/blue byte lanes.
fn prime_scanout_format_matches(virgl_format: u32, pixel_format: u32) -> bool {
    bounds::prime_scanout_format_matches(virgl_format, pixel_format)
}

fn handle_gpu_submit(
    process_state: &UserProcessState,
    request: &DisplayGpuSubmitRequest,
    external_sources: &[DisplayGpuExternalSource],
) -> Result<u64, DeviceError> {
    if request.flags != DISPLAY_GPU_SUBMIT_FLAG_DIRECT_DMABUF
        || request.reserved != 0
        || request.batch_ptr == 0
        || request.batch_len == 0
        || request.batch_len as usize > DVM_GPU_RENDER_MAX_BATCH_BYTES
        || request.damage_count > driver_domain_protocol::DVM_GPU_ATLAS_MAX_DAMAGE_RECTS
        || (request.damage_count != 0) != (request.damage_ptr != 0)
        || external_sources.len() >= DVM_GPU_RENDER_MAX_SOURCES as usize
    {
        return Err(DeviceError::InvalidArgument);
    }
    let surface = gpu_atlas_surface(process_state, request.surface_handle)?;
    let region = surface
        .mapped_region()
        .ok_or(DeviceError::InvalidArgument)?;
    validate_surface_mapping(surface, region)?;
    const STACK_BATCH_BYTES: usize = 4096;
    const MAX_DAMAGE_RECTS: usize =
        driver_domain_protocol::DVM_GPU_ATLAS_MAX_DAMAGE_RECTS as usize;
    let batch_len = request.batch_len as usize;
    process_state
        .address_space()
        .validate_user_read_buffer(VirtAddr::new(request.batch_ptr), batch_len)?;
    let mut stack_batch = [0_u8; STACK_BATCH_BYTES];
    let mut heap_batch;
    let batch: &mut [u8] = if batch_len <= STACK_BATCH_BYTES {
        &mut stack_batch[..batch_len]
    } else {
        heap_batch = vec![0_u8; batch_len];
        &mut heap_batch
    };
    process_state
        .address_space()
        .copy_from_user(VirtAddr::new(request.batch_ptr), batch)?;

    let mut prime_holds = vec::Vec::new();
    if !external_sources.is_empty() {
        let header_bytes: [u8; DVM_GPU_RENDER_HEADER_BYTES] = batch
            .get(..DVM_GPU_RENDER_HEADER_BYTES)
            .and_then(|slice| slice.try_into().ok())
            .ok_or(DeviceError::InvalidArgument)?;
        let header =
            DvmGpuRenderBatchHeader::decode(&header_bytes).ok_or(DeviceError::InvalidArgument)?;
        let expected_sources = 1_u32 + external_sources.len() as u32;
        if header.source_count != expected_sources
            || header.encoded_batch_len() != Some(batch.len())
        {
            return Err(DeviceError::InvalidArgument);
        }
        let active_generation =
            crate::io::dvm_gpu_rpc::generation().ok_or(DeviceError::InvalidArgument)?;
        for (index, ext) in external_sources.iter().enumerate() {
            if ext.reserved != 0 || ext.fd < 0 || ext.source_index != index as u32 + 1 {
                return Err(DeviceError::InvalidArgument);
            }
            let required_bytes = bounds::external_source_required_bytes(
                ext.width,
                ext.height,
                ext.stride_bytes,
            )
            .ok_or(DeviceError::InvalidArgument)?;
            let prime = match process_state.handles().get(ext.fd as u64) {
                Some(KernelHandle::VirtgpuPrime(prime)) => prime.clone(),
                _ => return Err(DeviceError::InvalidArgument),
            };
            let is_native_byte_prime = prime.width() == 0
                && prime.height() == 0
                && prime.stride() == 0
                && prime.virgl_format() == 0;
            let layout_matches = if is_native_byte_prime {
                bounds::native_prime_scanout_format_valid(ext.pixel_format)
            } else {
                (ext.width, ext.height, ext.stride_bytes)
                    == (prime.width(), prime.height(), prime.stride())
                    && prime_scanout_format_matches(prime.virgl_format(), ext.pixel_format)
            };
            if prime.provider_generation() != active_generation || !layout_matches {
                return Err(DeviceError::InvalidArgument);
            }
            if required_bytes > prime.size_bytes() {
                return Err(DeviceError::InvalidArgument);
            }
            let encoded = DvmGpuRenderSource {
                token: prime.export_id(),
                generation: prime.provider_generation(),
                acquire_value: 0,
                width: ext.width,
                height: ext.height,
                stride_bytes: ext.stride_bytes,
                pixel_format: ext.pixel_format,
                flags: DVM_GPU_SOURCE_REQUIRED_FLAGS | DVM_GPU_SOURCE_FLAG_EXTERNAL_VIRGL,
                binding_slot: 0,
                content_epoch: 0,
            }
            .encode();
            let (start, end) = bounds::external_source_batch_span(
                ext.source_index,
                header.source_count,
                batch.len(),
            )
            .ok_or(DeviceError::InvalidArgument)?;
            batch[start..end].copy_from_slice(&encoded);
            prime_holds.push(prime);
        }
    }

    let damage_count = request.damage_count as usize;
    let mut raw_damage = [DisplayGpuDamage::default(); MAX_DAMAGE_RECTS];
    let mut damage = [driver_domain_protocol::DvmGpuAtlasDamage {
        x: 0,
        y: 0,
        width: 0,
        height: 0,
    }; MAX_DAMAGE_RECTS];
    if damage_count != 0 {
        let damage_bytes_len = bounds::user_array_byte_len(
            request.damage_ptr,
            damage_count,
            core::mem::size_of::<DisplayGpuDamage>(),
            MAX_DAMAGE_RECTS,
        )
        .ok_or(DeviceError::InvalidArgument)?;
        let damage_ptr = VirtAddr::new(request.damage_ptr);
        process_state
            .address_space()
            .validate_user_read_buffer(damage_ptr, damage_bytes_len)?;
        let raw_damage_bytes = unsafe {
            core::slice::from_raw_parts_mut(
                raw_damage.as_mut_ptr().cast::<u8>(),
                damage_bytes_len,
            )
        };
        process_state
            .address_space()
            .copy_from_user(damage_ptr, raw_damage_bytes)?;
        for (dst, src) in damage[..damage_count]
            .iter_mut()
            .zip(raw_damage[..damage_count].iter())
        {
            *dst = driver_domain_protocol::DvmGpuAtlasDamage {
                x: src.x,
                y: src.y,
                width: src.width,
                height: src.height,
            };
        }
    }
    let slot = surface.binding_slot().ok_or(DeviceError::InvalidArgument)?;
    match crate::io::dvm_display::try_submit_gpu_atlas(
        u64::from(request.surface_handle),
        slot,
        surface.width(),
        surface.height(),
        surface.stride_bytes(),
        &damage[..damage_count],
        batch,
        prime_holds,
    ) {
        crate::io::dvm_display::DvmGpuSubmitOutcome::Submitted => Ok(0),
        crate::io::dvm_display::DvmGpuSubmitOutcome::Backpressured => Err(DeviceError::TryAgain),
        crate::io::dvm_display::DvmGpuSubmitOutcome::Unavailable => {
            Err(DeviceError::DisplayUnavailable)
        }
        crate::io::dvm_display::DvmGpuSubmitOutcome::Invalid => Err(DeviceError::InvalidArgument),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prime_scanout_can_discard_alpha_but_not_reinterpret_channels() {
        assert!(prime_scanout_format_matches(100, DVM_GPU_PIXEL_FORMAT_BGRA8888));
        assert!(prime_scanout_format_matches(100, DVM_GPU_PIXEL_FORMAT_BGRX8888));
        assert!(prime_scanout_format_matches(67, DVM_GPU_PIXEL_FORMAT_RGBX8888));
        assert!(!prime_scanout_format_matches(134, DVM_GPU_PIXEL_FORMAT_RGBA8888));
        assert!(!prime_scanout_format_matches(1, DVM_GPU_PIXEL_FORMAT_RGBA8888));
        assert!(!prime_scanout_format_matches(0, DVM_GPU_PIXEL_FORMAT_BGRA8888));
        assert!(bounds::native_prime_scanout_format_valid(DVM_GPU_PIXEL_FORMAT_BGRA8888));
        assert!(bounds::native_prime_scanout_format_valid(DVM_GPU_PIXEL_FORMAT_BGRX8888));
        assert!(bounds::native_prime_scanout_format_valid(DVM_GPU_PIXEL_FORMAT_RGBA8888));
        assert!(bounds::native_prime_scanout_format_valid(DVM_GPU_PIXEL_FORMAT_RGBX8888));
        assert!(!bounds::native_prime_scanout_format_valid(0));
        assert!(!bounds::native_prime_scanout_format_valid(5));
    }

    #[test]
    fn display_surface_capacity_covers_primary_and_exact_gpu_slots() {
        assert_eq!(MAX_DISPLAY_SURFACES_PER_PROCESS, 4);
    }
}
// RING3-MIGRATION-REFERENCE END: devmgrd/uiserver-owned display ioctl substrate exception.
