//! Private scene-to-GPU contract compiler.
//!
//! This module intentionally stops before the application-visible graphics
//! ABI and before the RustOS-to-DVM submit transport. It gives `uiserver` one
//! bounded, validated representation for desktop composition so the next ABI
//! slice cannot smuggle raw shaders, GPU addresses, or unbounded command data
//! into the display DVM.

use std::vec::Vec;

use driver_domain_protocol::{
    dvm_gpu_render_batch_is_valid, DvmGpuPresentCompletion, DvmGpuPrimeCompletion,
    DvmGpuRenderBatchHeader, DvmGpuRenderCommand, DvmGpuRenderCommandKind, DvmGpuRenderCompletion,
    DvmGpuRenderCompletionStatus, DvmGpuRenderSource, DvmGpuTimeline, DvmGpuTimelineError,
    DVM_GPU_BLEND_REPLACE, DVM_GPU_BLEND_SOURCE_OVER, DVM_GPU_COMMAND_FLAG_CLIP_OUTPUT,
    DVM_GPU_FIXED_ONE, DVM_GPU_NO_SOURCE, DVM_GPU_PIXEL_FORMAT_BGRA8888,
    DVM_GPU_RENDER_FLAG_PRESENT_ON_COMPLETE, DVM_GPU_RENDER_MAX_BUDGET_US,
    DVM_GPU_RENDER_MAX_COMMANDS, DVM_GPU_RENDER_MAX_IN_FLIGHT, DVM_GPU_RENDER_MAX_SOURCES,
    DVM_GPU_SOURCE_FLAG_EXTERNAL_VIRGL, DVM_GPU_SOURCE_REQUIRED_FLAGS,
};

use crate::canvas::Rect;

const DEFAULT_FRAME_TIMEOUT_US: u32 = DVM_GPU_RENDER_MAX_BUDGET_US;
const BOOT_CONTEXT_ID: u32 = 1;
const BOOT_CONTEXT_EPOCH: u32 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GpuLayerTransform {
    pub(crate) depth: i32,
    pub(crate) rotation: i32,
    pub(crate) tilt_x: i32,
    pub(crate) tilt_y: i32,
    pub(crate) perspective: i32,
}

impl GpuLayerTransform {
    pub(crate) const fn flat() -> Self {
        Self {
            depth: 0,
            rotation: 0,
            tilt_x: 0,
            tilt_y: 0,
            perspective: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GpuTextureCapability {
    pub(crate) token: u64,
    pub(crate) generation: u64,
    pub(crate) content_epoch: u64,
    /// Physical member of the immutable three-atlas pool. This is not a
    /// command source index; one batch always refers to descriptor index zero.
    pub(crate) binding_slot: u32,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) stride_bytes: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GpuTextureRegion {
    pub(crate) atlas: GpuTextureCapability,
    pub(crate) source_rect: Rect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GpuExternalVirglRegion {
    pub(crate) token: u64,
    pub(crate) generation: u64,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) stride_bytes: u32,
    pub(crate) pixel_format: u32,
    pub(crate) source_rect: Rect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GpuLayerKind {
    Solid { rgba: u32 },
    Texture { region: GpuTextureRegion },
    ExternalVirgl { region: GpuExternalVirglRegion },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GpuSceneLayer {
    pub(crate) destination: Rect,
    pub(crate) opacity: u8,
    pub(crate) source_over: bool,
    pub(crate) transform: GpuLayerTransform,
    pub(crate) kind: GpuLayerKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct GpuSceneBatch {
    pub(crate) header: DvmGpuRenderBatchHeader,
    pub(crate) sources: Vec<DvmGpuRenderSource>,
    pub(crate) commands: Vec<DvmGpuRenderCommand>,
    output_width: u32,
    output_height: u32,
}

impl GpuSceneBatch {
    /// Reusable staging storage. The zero output/timeline values deliberately
    /// fail wire validation until a successful compilation replaces them.
    pub(crate) fn empty() -> Self {
        Self {
            header: DvmGpuRenderBatchHeader {
                command_count: 0,
                context_id: 0,
                context_epoch: 0,
                submit_value: 0,
                acquire_value: 0,
                budget_us: 0,
                source_count: 0,
                flags: 0,
            },
            sources: Vec::new(),
            commands: Vec::new(),
            output_width: 0,
            output_height: 0,
        }
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, GpuSceneError> {
        let mut bytes = Vec::new();
        self.encode_into(&mut bytes)?;
        Ok(bytes)
    }

    /// Preserve the allocation across submissions without weakening the wire
    /// validation performed for every new batch.
    pub(crate) fn encode_into(&self, bytes: &mut Vec<u8>) -> Result<(), GpuSceneError> {
        bytes.clear();
        let expected = self
            .header
            .encoded_batch_len()
            .ok_or(GpuSceneError::InvalidContract)?;
        if !dvm_gpu_render_batch_is_valid(
            self.header,
            &self.sources,
            &self.commands,
            self.output_width,
            self.output_height,
        ) {
            return Err(GpuSceneError::InvalidContract);
        }
        bytes.reserve(expected);
        bytes.extend_from_slice(&self.header.encode());
        for source in &self.sources {
            bytes.extend_from_slice(&source.encode());
        }
        for command in &self.commands {
            bytes.extend_from_slice(&command.encode());
        }
        if bytes.len() != expected {
            return Err(GpuSceneError::InvalidContract);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GpuSceneError {
    SceneNotReady,
    InvalidContext,
    InvalidOutput,
    InvalidLayer,
    InvalidContract,
    TokenRebound,
    AtlasFull,
    SourceLimit,
    CommandLimit,
    Timeline(DvmGpuTimelineError),
}

impl From<DvmGpuTimelineError> for GpuSceneError {
    fn from(value: DvmGpuTimelineError) -> Self {
        Self::Timeline(value)
    }
}

/// Pure-geometry rectangle packer matching [`GpuAtlasPacker`] identically.
/// Planning layout before copying pixels lets a full-scene candidate fail
/// fast with `AtlasFull` in microseconds instead of copying 20+ MiB of
/// desktop pixels and then zero-filling the atlas to retry as cropped.
pub(crate) struct AtlasLayoutPacker {
    width: usize,
    height: usize,
    used_height: usize,
    free: Vec<Rect>,
}

impl AtlasLayoutPacker {
    pub(crate) const PADDING: usize = 1;

    pub(crate) fn new(width: usize, height: usize) -> Result<Self, GpuSceneError> {
        if width == 0 || height == 0 {
            return Err(GpuSceneError::InvalidLayer);
        }
        Ok(Self {
            width,
            height,
            used_height: 0,
            free: vec![Rect {
                x: 0,
                y: 0,
                width,
                height,
            }],
        })
    }

    pub(crate) fn used_height(&self) -> usize {
        self.used_height
    }

    fn best_free_rect(&self, width: usize, height: usize) -> Option<(usize, Rect)> {
        self.free
            .iter()
            .copied()
            .enumerate()
            .filter(|(_, free)| free.width >= width && free.height >= height)
            .min_by_key(|(_, free)| {
                let (spare_w, spare_h) = (free.width - width, free.height - height);
                (spare_w.min(spare_h), spare_w.max(spare_h), free.y, free.x)
            })
    }

    fn carve_free_rect(&mut self, index: usize, free: Rect, width: usize, height: usize) {
        self.free.swap_remove(index);
        let (spare_w, spare_h) = (free.width - width, free.height - height);
        let beside = |rect_height: usize| Rect {
            x: free.x + width,
            y: free.y,
            width: spare_w,
            height: rect_height,
        };
        let below = |rect_width: usize| Rect {
            x: free.x,
            y: free.y + height,
            width: rect_width,
            height: spare_h,
        };
        let area = |rect: Rect| rect.width * rect.height;
        let wide_below = (beside(height), below(free.width));
        let tall_beside = (beside(free.height), below(width));
        let largest = |(a, b): (Rect, Rect)| area(a).max(area(b));
        let (right, bottom) = if largest(wide_below) >= largest(tall_beside) {
            wide_below
        } else {
            tall_beside
        };
        for rect in [right, bottom] {
            if !rect.is_empty() {
                self.free.push(rect);
            }
        }
    }

    pub(crate) fn largest_available_crop(
        &self,
        width: usize,
        height: usize,
    ) -> Option<(usize, usize)> {
        self.free
            .iter()
            .filter_map(|free| {
                let width = width.min(free.width.checked_sub(2 * Self::PADDING)?);
                let height = height.min(free.height.checked_sub(2 * Self::PADDING)?);
                (width != 0 && height != 0).then_some((width, height))
            })
            .max_by_key(|&(width, height)| (width * height, width.min(height)))
    }

    pub(crate) fn reserve(&mut self, width: usize, height: usize) -> Result<Rect, GpuSceneError> {
        if width == 0 || height == 0 {
            return Err(GpuSceneError::InvalidLayer);
        }
        let padding = Self::PADDING;
        let outer_width = width
            .checked_add(padding * 2)
            .ok_or(GpuSceneError::AtlasFull)?;
        let outer_height = height
            .checked_add(padding * 2)
            .ok_or(GpuSceneError::AtlasFull)?;
        if outer_width > self.width || outer_height > self.height {
            return Err(GpuSceneError::AtlasFull);
        }

        let (free_index, free) = self
            .best_free_rect(outer_width, outer_height)
            .ok_or(GpuSceneError::AtlasFull)?;
        let (outer_x, outer_y) = (free.x, free.y);
        let destination = Rect {
            x: outer_x + padding,
            y: outer_y + padding,
            width,
            height,
        };
        self.used_height = self.used_height.max(outer_y + outer_height);
        self.carve_free_rect(free_index, free, outer_width, outer_height);
        Ok(destination)
    }
}

/// Deterministic rectangle packer for one immutable atlas generation. It copies
/// independently rasterized source surfaces into isolated regions; it never
/// paints their final destination positions or performs z-order composition.
/// One transparent texel around each region prevents nearest-sample bleed.
pub(crate) struct GpuAtlasPacker<'a> {
    pixels: &'a mut [u32],
    width: usize,
    height: usize,
    stride_pixels: usize,
    layout: AtlasLayoutPacker,
}

impl<'a> GpuAtlasPacker<'a> {
    const PADDING: usize = AtlasLayoutPacker::PADDING;

    pub(crate) fn new(
        pixels: &'a mut [u32],
        width: usize,
        height: usize,
        stride_pixels: usize,
    ) -> Result<Self, GpuSceneError> {
        let required = height
            .checked_sub(1)
            .and_then(|rows| rows.checked_mul(stride_pixels))
            .and_then(|prefix| prefix.checked_add(width));
        if width == 0
            || height == 0
            || stride_pixels < width
            || required.is_none_or(|required| required > pixels.len())
        {
            return Err(GpuSceneError::InvalidLayer);
        }
        Ok(Self {
            pixels,
            width,
            height,
            stride_pixels,
            layout: AtlasLayoutPacker::new(width, height)?,
        })
    }

    pub(crate) fn used_height(&self) -> usize {
        self.layout.used_height()
    }

    /// The atlas pixels and their stride, so a region that was just written can
    /// be post-processed in place (the window alpha pass).
    pub(crate) fn pixels_mut(&mut self) -> (&mut [u32], usize) {
        (&mut *self.pixels, self.stride_pixels)
    }

    #[cfg(test)]
    pub(crate) fn place_bgra(
        &mut self,
        source: &[u32],
        width: usize,
        height: usize,
        stride_pixels: usize,
    ) -> Result<Rect, GpuSceneError> {
        self.place(source, width, height, stride_pixels, false)
    }

    /// Place an opaque XRGB cache into the premultiplied-alpha atlas.
    #[cfg(test)]
    pub(crate) fn place_xrgb(
        &mut self,
        source: &[u32],
        width: usize,
        height: usize,
        stride_pixels: usize,
    ) -> Result<Rect, GpuSceneError> {
        self.place(source, width, height, stride_pixels, true)
    }

    pub(crate) fn write_bgra_at(
        &mut self,
        destination: Rect,
        source: &[u32],
        stride_pixels: usize,
    ) -> Result<(), GpuSceneError> {
        self.write_at(destination, source, stride_pixels, false)
    }

    pub(crate) fn write_xrgb_at(
        &mut self,
        destination: Rect,
        source: &[u32],
        stride_pixels: usize,
    ) -> Result<(), GpuSceneError> {
        self.write_at(destination, source, stride_pixels, true)
    }

    fn write_at(
        &mut self,
        destination: Rect,
        source: &[u32],
        stride_pixels: usize,
        force_opaque: bool,
    ) -> Result<(), GpuSceneError> {
        let source_required = destination
            .height
            .checked_sub(1)
            .and_then(|rows| rows.checked_mul(stride_pixels))
            .and_then(|prefix| prefix.checked_add(destination.width));
        if destination.is_empty()
            || stride_pixels < destination.width
            || source_required.is_none_or(|required| required > source.len())
            || destination.x == 0
            || destination.y == 0
            || destination
                .x
                .checked_add(destination.width)
                .is_none_or(|end| end >= self.width)
            || destination
                .y
                .checked_add(destination.height)
                .is_none_or(|end| end >= self.height)
        {
            return Err(GpuSceneError::InvalidLayer);
        }
        self.zero_padding_border(destination)?;
        self.layout.used_height = self
            .layout
            .used_height
            .max(destination.y + destination.height + Self::PADDING);
        for row in 0..destination.height {
            let source_start = row
                .checked_mul(stride_pixels)
                .ok_or(GpuSceneError::InvalidLayer)?;
            let source_end = source_start
                .checked_add(destination.width)
                .ok_or(GpuSceneError::InvalidLayer)?;
            let destination_start = (destination.y + row)
                .checked_mul(self.stride_pixels)
                .and_then(|offset| offset.checked_add(destination.x))
                .ok_or(GpuSceneError::InvalidLayer)?;
            let destination_end = destination_start
                .checked_add(destination.width)
                .ok_or(GpuSceneError::InvalidLayer)?;
            let source_row = source
                .get(source_start..source_end)
                .ok_or(GpuSceneError::InvalidLayer)?;
            let destination_row = self
                .pixels
                .get_mut(destination_start..destination_end)
                .ok_or(GpuSceneError::InvalidLayer)?;
            if force_opaque {
                copy_xrgb_opaque_row(destination_row, source_row);
            } else {
                crate::simd::copy_u32s(source_row, destination_row);
            }
        }
        Ok(())
    }

    #[cfg(test)]
    fn place(
        &mut self,
        source: &[u32],
        width: usize,
        height: usize,
        stride_pixels: usize,
        force_opaque: bool,
    ) -> Result<Rect, GpuSceneError> {
        let source_required = height
            .checked_sub(1)
            .and_then(|rows| rows.checked_mul(stride_pixels))
            .and_then(|prefix| prefix.checked_add(width));
        if width == 0
            || height == 0
            || stride_pixels < width
            || source_required.is_none_or(|required| required > source.len())
        {
            return Err(GpuSceneError::InvalidLayer);
        }
        let destination = self.reserve(width, height)?;

        for row in 0..height {
            let source_start = row
                .checked_mul(stride_pixels)
                .ok_or(GpuSceneError::InvalidLayer)?;
            let source_end = source_start
                .checked_add(width)
                .ok_or(GpuSceneError::InvalidLayer)?;
            let destination_start = (destination.y + row)
                .checked_mul(self.stride_pixels)
                .and_then(|offset| offset.checked_add(destination.x))
                .ok_or(GpuSceneError::InvalidLayer)?;
            let destination_end = destination_start
                .checked_add(width)
                .ok_or(GpuSceneError::InvalidLayer)?;
            let source_row = source
                .get(source_start..source_end)
                .ok_or(GpuSceneError::InvalidLayer)?;
            let destination_row = self
                .pixels
                .get_mut(destination_start..destination_end)
                .ok_or(GpuSceneError::InvalidLayer)?;
            if force_opaque {
                copy_xrgb_opaque_row(destination_row, source_row);
            } else {
                crate::simd::copy_u32s(source_row, destination_row);
            }
        }

        Ok(destination)
    }

    /// Largest top-left crop of a requested region that fits remaining padded
    /// storage. The caller splits source/destination rectangles identically;
    /// no resampling or composition is introduced by allocator fragmentation.
    #[cfg(test)]
    pub(crate) fn largest_available_crop(
        &self,
        width: usize,
        height: usize,
    ) -> Option<(usize, usize)> {
        self.layout.largest_available_crop(width, height)
    }

    /// Reserve padded source storage without rasterizing it. Fragment planning
    /// must prove the complete scene fits before copying any layer pixels.
    pub(crate) fn reserve(&mut self, width: usize, height: usize) -> Result<Rect, GpuSceneError> {
        let destination = self.layout.reserve(width, height)?;
        self.zero_padding_border(destination)?;
        Ok(destination)
    }

    pub(crate) fn zero_padding_border(&mut self, destination: Rect) -> Result<(), GpuSceneError> {
        let outer_x = destination
            .x
            .checked_sub(Self::PADDING)
            .ok_or(GpuSceneError::InvalidLayer)?;
        let outer_y = destination
            .y
            .checked_sub(Self::PADDING)
            .ok_or(GpuSceneError::InvalidLayer)?;
        let outer_width = destination
            .width
            .checked_add(Self::PADDING * 2)
            .ok_or(GpuSceneError::InvalidLayer)?;
        let outer_height = destination
            .height
            .checked_add(Self::PADDING * 2)
            .ok_or(GpuSceneError::InvalidLayer)?;
        let top_start = outer_y
            .checked_mul(self.stride_pixels)
            .and_then(|offset| offset.checked_add(outer_x))
            .ok_or(GpuSceneError::InvalidLayer)?;
        let top_end = top_start
            .checked_add(outer_width)
            .ok_or(GpuSceneError::InvalidLayer)?;
        self.pixels
            .get_mut(top_start..top_end)
            .ok_or(GpuSceneError::InvalidLayer)?
            .fill(0);
        let bottom_start = (outer_y + outer_height - 1)
            .checked_mul(self.stride_pixels)
            .and_then(|offset| offset.checked_add(outer_x))
            .ok_or(GpuSceneError::InvalidLayer)?;
        let bottom_end = bottom_start
            .checked_add(outer_width)
            .ok_or(GpuSceneError::InvalidLayer)?;
        self.pixels
            .get_mut(bottom_start..bottom_end)
            .ok_or(GpuSceneError::InvalidLayer)?
            .fill(0);
        let right_offset = outer_width - 1;
        for row in destination.y..destination.y + destination.height {
            let left_idx = row
                .checked_mul(self.stride_pixels)
                .and_then(|offset| offset.checked_add(outer_x))
                .ok_or(GpuSceneError::InvalidLayer)?;
            let right_idx = left_idx
                .checked_add(right_offset)
                .ok_or(GpuSceneError::InvalidLayer)?;
            *self
                .pixels
                .get_mut(left_idx)
                .ok_or(GpuSceneError::InvalidLayer)? = 0;
            *self
                .pixels
                .get_mut(right_idx)
                .ok_or(GpuSceneError::InvalidLayer)? = 0;
        }
        Ok(())
    }
}

/// Convert one XRGB row to the compositor's opaque BGRA atlas format.
///
/// Desktop and window topology rebuilds copy several million pixels before
/// the first interactive frame. Keeping the conversion as a per-pixel
/// iterator made that one-time rebuild exceed the 50 ms UI-loop contract on
/// modest hosts. SSE2 is part of the x86-64 baseline, and this private helper
/// preserves the exact `source | 0xff00_0000` semantics for every pixel.
#[inline]
fn copy_xrgb_opaque_row(destination: &mut [u32], source: &[u32]) {
    crate::simd::copy_xrgb_opaque_row_u32(source, destination);
}

pub(crate) struct GpuSceneCompiler {
    context_id: u32,
    context_epoch: u32,
    next_submit: u64,
    timeline: DvmGpuTimeline,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GpuSceneCheckpoint {
    next_submit: u64,
    timeline: DvmGpuTimeline,
}

impl GpuSceneCompiler {
    pub(crate) fn new(context_id: u32, context_epoch: u32) -> Result<Self, GpuSceneError> {
        let timeline =
            DvmGpuTimeline::new(context_id, context_epoch).ok_or(GpuSceneError::InvalidContext)?;
        Ok(Self {
            context_id,
            context_epoch,
            next_submit: 1,
            timeline,
        })
    }

    pub(crate) fn compile(
        &mut self,
        output_width: u32,
        output_height: u32,
        acquire_value: u64,
        clear_rgba: u32,
        layers: &[GpuSceneLayer],
    ) -> Result<GpuSceneBatch, GpuSceneError> {
        let mut batch = GpuSceneBatch::empty();
        self.compile_into(
            output_width,
            output_height,
            acquire_value,
            clear_rgba,
            layers,
            &mut batch,
        )?;
        Ok(batch)
    }

    pub(crate) fn compile_into(
        &mut self,
        output_width: u32,
        output_height: u32,
        acquire_value: u64,
        clear_rgba: u32,
        layers: &[GpuSceneLayer],
        batch: &mut GpuSceneBatch,
    ) -> Result<(), GpuSceneError> {
        // A rejected compilation must never leave an older batch encodable.
        batch.output_width = 0;
        batch.output_height = 0;
        batch.sources.clear();
        batch.commands.clear();
        if output_width == 0 || output_height == 0 || acquire_value == 0 || self.next_submit == 0 {
            return Err(GpuSceneError::InvalidOutput);
        }
        let command_count = layers
            .len()
            .checked_add(1)
            .ok_or(GpuSceneError::CommandLimit)?;
        if command_count > DVM_GPU_RENDER_MAX_COMMANDS as usize {
            return Err(GpuSceneError::CommandLimit);
        }

        let sources = &mut batch.sources;
        let commands = &mut batch.commands;
        sources.reserve(layers.len().min(DVM_GPU_RENDER_MAX_SOURCES as usize));
        commands.reserve(command_count);
        commands.push(clear_command(clear_rgba));
        for layer in layers {
            // A layer that has been dragged entirely off the output contributes
            // nothing; emitting a zero-area quad for it would be malformed.
            let Some(layer) = clip_layer_to_output(*layer, output_width, output_height) else {
                continue;
            };
            let layer = &layer;
            let command = match layer.kind {
                GpuLayerKind::Solid { rgba } => layer_command(
                    *layer,
                    DvmGpuRenderCommandKind::SolidQuad,
                    DVM_GPU_NO_SOURCE,
                    rgba,
                    layer.source_over,
                    None,
                )?,
                GpuLayerKind::Texture { region } => {
                    let source_index = bind_source(sources, region.atlas, acquire_value)?;
                    let source_rect = normalized_source_rect(region)?;
                    layer_command(
                        *layer,
                        DvmGpuRenderCommandKind::TexturedQuad,
                        source_index,
                        opacity_color(layer.opacity),
                        layer.source_over,
                        Some(source_rect),
                    )?
                }
                GpuLayerKind::ExternalVirgl { region } => {
                    let source_index = bind_external_virgl_source(sources, region)?;
                    let source_rect = normalized_rect_in_bounds(
                        region.source_rect,
                        region.width,
                        region.height,
                    )?;
                    layer_command(
                        *layer,
                        DvmGpuRenderCommandKind::TexturedQuad,
                        source_index,
                        opacity_color(layer.opacity),
                        layer.source_over,
                        Some(source_rect),
                    )?
                }
            };
            if !command.is_valid_for(output_width, output_height, sources.len() as u32) {
                return Err(GpuSceneError::InvalidLayer);
            }
            commands.push(command);
        }

        let header = DvmGpuRenderBatchHeader {
            command_count: commands.len() as u32,
            context_id: self.context_id,
            context_epoch: self.context_epoch,
            submit_value: self.next_submit,
            acquire_value,
            budget_us: DEFAULT_FRAME_TIMEOUT_US,
            source_count: sources.len() as u32,
            flags: DVM_GPU_RENDER_FLAG_PRESENT_ON_COMPLETE,
        };
        if !dvm_gpu_render_batch_is_valid(header, sources, commands, output_width, output_height)
        {
            return Err(GpuSceneError::InvalidContract);
        }
        let following_submit = self
            .next_submit
            .checked_add(1)
            .ok_or(GpuSceneError::Timeline(DvmGpuTimelineError::TimelineOrder))?;
        self.timeline.admit(header)?;
        self.next_submit = following_submit;
        batch.header = header;
        batch.output_width = output_width;
        batch.output_height = output_height;
        Ok(())
    }

    pub(crate) fn checkpoint(&self) -> GpuSceneCheckpoint {
        GpuSceneCheckpoint {
            next_submit: self.next_submit,
            timeline: self.timeline,
        }
    }

    /// Withdraws a locally admitted batch that the display transport rejected.
    /// Completions can only refer to transport-accepted submits, so restoring
    /// both counters is safe and prevents a phantom in-flight fence.
    pub(crate) fn restore_rejected_submit(&mut self, checkpoint: GpuSceneCheckpoint) {
        self.next_submit = checkpoint.next_submit;
        self.timeline = checkpoint.timeline;
    }

    pub(crate) fn begin_prime(&mut self, fence_value: u64) -> Result<(), GpuSceneError> {
        self.timeline.begin_prime(fence_value)?;
        Ok(())
    }

    pub(crate) fn complete_prime(
        &mut self,
        completion: DvmGpuPrimeCompletion,
    ) -> Result<(), GpuSceneError> {
        self.timeline.complete_prime(completion)?;
        Ok(())
    }

    pub(crate) fn signal_acquire(&mut self, value: u64) -> Result<(), GpuSceneError> {
        self.timeline.signal_acquire(value)?;
        Ok(())
    }

    pub(crate) fn complete(
        &mut self,
        completion: DvmGpuRenderCompletion,
    ) -> Result<(), GpuSceneError> {
        self.timeline.complete(completion)?;
        Ok(())
    }

    pub(crate) fn present(
        &mut self,
        completion: DvmGpuPresentCompletion,
    ) -> Result<(), GpuSceneError> {
        self.timeline.present(completion)?;
        Ok(())
    }

    pub(crate) fn revoke(&mut self) {
        self.timeline.revoke();
    }

    pub(crate) fn reset(&mut self, new_epoch: u32) -> Result<(), GpuSceneError> {
        self.timeline.reset(new_epoch)?;
        self.context_epoch = new_epoch;
        self.next_submit = 1;
        Ok(())
    }
}

fn bind_source(
    sources: &mut Vec<DvmGpuRenderSource>,
    source: GpuTextureCapability,
    acquire_value: u64,
) -> Result<u32, GpuSceneError> {
    if let Some((index, existing)) = sources
        .iter()
        .enumerate()
        .find(|(_, existing)| !existing.is_external_virgl() && existing.token == source.token)
    {
        let same_capability = existing.generation == source.generation
            && existing.content_epoch == source.content_epoch
            && existing.width == source.width
            && existing.height == source.height
            && existing.stride_bytes == source.stride_bytes
            && existing.binding_slot == source.binding_slot;
        return if same_capability {
            u32::try_from(index).map_err(|_| GpuSceneError::SourceLimit)
        } else {
            Err(GpuSceneError::TokenRebound)
        };
    }
    if sources.len() >= DVM_GPU_RENDER_MAX_SOURCES as usize {
        return Err(GpuSceneError::SourceLimit);
    }
    if source.binding_slot >= DVM_GPU_RENDER_MAX_IN_FLIGHT {
        return Err(GpuSceneError::InvalidLayer);
    }
    let source_index = u32::try_from(sources.len()).map_err(|_| GpuSceneError::SourceLimit)?;
    let bound = DvmGpuRenderSource {
        token: source.token,
        generation: source.generation,
        acquire_value,
        width: source.width,
        height: source.height,
        stride_bytes: source.stride_bytes,
        pixel_format: DVM_GPU_PIXEL_FORMAT_BGRA8888,
        flags: DVM_GPU_SOURCE_REQUIRED_FLAGS,
        binding_slot: source.binding_slot,
        content_epoch: source.content_epoch,
    };
    if !bound.is_valid() {
        return Err(GpuSceneError::InvalidLayer);
    }
    sources.push(bound);
    Ok(source_index)
}

fn bind_external_virgl_source(
    sources: &mut Vec<DvmGpuRenderSource>,
    source: GpuExternalVirglRegion,
) -> Result<u32, GpuSceneError> {
    if sources.is_empty() {
        // Source 0 must always be the primary compositor atlas.
        return Err(GpuSceneError::InvalidContract);
    }
    if let Some((index, existing)) = sources
        .iter()
        .enumerate()
        .find(|(_, existing)| existing.is_external_virgl() && existing.token == source.token)
    {
        let same_capability = existing.generation == source.generation
            && existing.width == source.width
            && existing.height == source.height
            && existing.stride_bytes == source.stride_bytes
            && existing.pixel_format == source.pixel_format;
        return if same_capability {
            u32::try_from(index).map_err(|_| GpuSceneError::SourceLimit)
        } else {
            Err(GpuSceneError::TokenRebound)
        };
    }
    if sources.len() >= DVM_GPU_RENDER_MAX_SOURCES as usize {
        return Err(GpuSceneError::SourceLimit);
    }
    let source_index = u32::try_from(sources.len()).map_err(|_| GpuSceneError::SourceLimit)?;
    let bound = DvmGpuRenderSource {
        token: source.token,
        generation: source.generation,
        acquire_value: 0,
        width: source.width,
        height: source.height,
        stride_bytes: source.stride_bytes,
        pixel_format: source.pixel_format,
        flags: DVM_GPU_SOURCE_REQUIRED_FLAGS | DVM_GPU_SOURCE_FLAG_EXTERNAL_VIRGL,
        binding_slot: 0,
        content_epoch: 0,
    };
    if !bound.is_valid() {
        return Err(GpuSceneError::InvalidLayer);
    }
    sources.push(bound);
    Ok(source_index)
}

fn clear_command(rgba: u32) -> DvmGpuRenderCommand {
    DvmGpuRenderCommand {
        kind: DvmGpuRenderCommandKind::Clear,
        flags: 0,
        source_index: DVM_GPU_NO_SOURCE,
        blend_mode: DVM_GPU_BLEND_REPLACE,
        destination_x: 0,
        destination_y: 0,
        destination_width: 0,
        destination_height: 0,
        source_u: 0,
        source_v: 0,
        source_width: 0,
        source_height: 0,
        rgba,
        depth: 0,
        rotation: 0,
        tilt_x: 0,
        tilt_y: 0,
        perspective: 0,
    }
}

/// Clips one layer's destination to the output rectangle.
///
/// The window manager deliberately lets a window be dragged past the desktop
/// edge - `clamp_wayland_frame` only guarantees that enough of the title bar
/// stays reachable, and says so - so a layer destination is not required to
/// lie inside the output. The render contract admits the opposite: a quad
/// whose destination leaves the output is a malformed batch, not a partly
/// visible window. Clipping here is what makes the two agree, and it is the
/// same clip `gpu_cursor_layer` already applies to the cursor sprite.
///
/// A destination is unsigned and the output starts at the origin, so only the
/// far edges can ever be trimmed and the visible part always keeps the
/// destination's origin. That makes the clip a pure shortening of both extents:
/// destination and source are pinned to the same size for every textured layer,
/// so cropping N pixels off the right or bottom drops the same N source
/// columns or rows and leaves the source origin alone. Where that
/// correspondence does not hold - a transformed quad, or a source that is not
/// the destination's size - the layer is passed through unchanged and the
/// contract check still rejects it. Cropping those would move the image rather
/// than clip it.
///
/// `None` means nothing of the layer is on screen and no command is emitted.
fn clip_layer_to_output(
    layer: GpuSceneLayer,
    output_width: u32,
    output_height: u32,
) -> Option<GpuSceneLayer> {
    let output = Rect {
        x: 0,
        y: 0,
        width: output_width as usize,
        height: output_height as usize,
    };
    let visible = layer.destination.intersect(output);
    if visible == layer.destination {
        return Some(layer);
    }
    if visible.is_empty() {
        return None;
    }
    if layer.transform != GpuLayerTransform::flat() {
        return Some(layer);
    }
    debug_assert_eq!(
        (visible.x, visible.y),
        (layer.destination.x, layer.destination.y)
    );
    let mut clipped = layer;
    clipped.destination = visible;
    match &mut clipped.kind {
        GpuLayerKind::Solid { .. } => {}
        GpuLayerKind::Texture { region } => {
            if region.source_rect.width != layer.destination.width
                || region.source_rect.height != layer.destination.height
            {
                return Some(layer);
            }
            region.source_rect.width = visible.width;
            region.source_rect.height = visible.height;
        }
        GpuLayerKind::ExternalVirgl { region } => {
            if layer.destination.width != 0 && layer.destination.height != 0 {
                region.source_rect.width = ((region.source_rect.width as u64
                    * visible.width as u64)
                    / layer.destination.width as u64)
                    .max(1) as usize;
                region.source_rect.height = ((region.source_rect.height as u64
                    * visible.height as u64)
                    / layer.destination.height as u64)
                    .max(1) as usize;
            }
        }
    }
    Some(clipped)
}

fn layer_command(
    layer: GpuSceneLayer,
    kind: DvmGpuRenderCommandKind,
    source_index: u32,
    rgba: u32,
    source_over: bool,
    source_rect: Option<(u16, u16, u16, u16)>,
) -> Result<DvmGpuRenderCommand, GpuSceneError> {
    let destination_x =
        i32::try_from(layer.destination.x).map_err(|_| GpuSceneError::InvalidLayer)?;
    let destination_y =
        i32::try_from(layer.destination.y).map_err(|_| GpuSceneError::InvalidLayer)?;
    let destination_width =
        u32::try_from(layer.destination.width).map_err(|_| GpuSceneError::InvalidLayer)?;
    let destination_height =
        u32::try_from(layer.destination.height).map_err(|_| GpuSceneError::InvalidLayer)?;
    let textured = kind == DvmGpuRenderCommandKind::TexturedQuad;
    let (source_u, source_v, source_width, source_height) = match (textured, source_rect) {
        (true, Some(source_rect)) => source_rect,
        (false, None) => (0, 0, 0, 0),
        _ => return Err(GpuSceneError::InvalidLayer),
    };
    Ok(DvmGpuRenderCommand {
        kind,
        flags: DVM_GPU_COMMAND_FLAG_CLIP_OUTPUT,
        source_index,
        blend_mode: if source_over || layer.opacity != u8::MAX {
            DVM_GPU_BLEND_SOURCE_OVER
        } else {
            DVM_GPU_BLEND_REPLACE
        },
        destination_x,
        destination_y,
        destination_width,
        destination_height,
        source_u,
        source_v,
        source_width,
        source_height,
        rgba,
        depth: layer.transform.depth,
        rotation: layer.transform.rotation,
        tilt_x: layer.transform.tilt_x,
        tilt_y: layer.transform.tilt_y,
        perspective: layer.transform.perspective,
    })
}

fn normalized_source_rect(region: GpuTextureRegion) -> Result<(u16, u16, u16, u16), GpuSceneError> {
    normalized_rect_in_bounds(region.source_rect, region.atlas.width, region.atlas.height)
}

fn normalized_rect_in_bounds(
    rect: Rect,
    source_width_px: u32,
    source_height_px: u32,
) -> Result<(u16, u16, u16, u16), GpuSceneError> {
    let atlas_width = usize::try_from(source_width_px).map_err(|_| GpuSceneError::InvalidLayer)?;
    let atlas_height =
        usize::try_from(source_height_px).map_err(|_| GpuSceneError::InvalidLayer)?;
    let end_x = rect
        .x
        .checked_add(rect.width)
        .ok_or(GpuSceneError::InvalidLayer)?;
    let end_y = rect
        .y
        .checked_add(rect.height)
        .ok_or(GpuSceneError::InvalidLayer)?;
    if rect.width == 0 || rect.height == 0 || end_x > atlas_width || end_y > atlas_height {
        return Err(GpuSceneError::InvalidLayer);
    }
    let (source_u, source_width) = normalized_axis(rect.x, rect.width, atlas_width)?;
    let (source_v, source_height) = normalized_axis(rect.y, rect.height, atlas_height)?;
    Ok((source_u, source_v, source_width, source_height))
}

fn normalized_axis(start: usize, length: usize, total: usize) -> Result<(u16, u16), GpuSceneError> {
    if total == 0 || length == 0 {
        return Err(GpuSceneError::InvalidLayer);
    }
    let end = start
        .checked_add(length)
        .filter(|end| *end <= total)
        .ok_or(GpuSceneError::InvalidLayer)?;
    let scale = u64::from(u16::MAX);
    let total = u64::try_from(total).map_err(|_| GpuSceneError::InvalidLayer)?;
    let start = u64::try_from(start)
        .map_err(|_| GpuSceneError::InvalidLayer)?
        .checked_mul(scale)
        .ok_or(GpuSceneError::InvalidLayer)?
        / total;
    let end = u64::try_from(end)
        .map_err(|_| GpuSceneError::InvalidLayer)?
        .checked_mul(scale)
        .and_then(|value| value.checked_add(total - 1))
        .ok_or(GpuSceneError::InvalidLayer)?
        / total;
    let width = end.checked_sub(start).ok_or(GpuSceneError::InvalidLayer)?;
    if width == 0 || end > scale {
        return Err(GpuSceneError::InvalidLayer);
    }
    Ok((
        u16::try_from(start).map_err(|_| GpuSceneError::InvalidLayer)?,
        u16::try_from(width).map_err(|_| GpuSceneError::InvalidLayer)?,
    ))
}

fn opacity_color(opacity: u8) -> u32 {
    (u32::from(opacity) << 24) | 0x00ff_ffff
}

pub(crate) fn validate_boot_contract(output_width: u32, output_height: u32) -> bool {
    let mut compiler = match GpuSceneCompiler::new(BOOT_CONTEXT_ID, BOOT_CONTEXT_EPOCH) {
        Ok(compiler) => compiler,
        Err(_) => return false,
    };
    let layer = GpuSceneLayer {
        destination: Rect {
            x: 0,
            y: 0,
            width: usize::try_from(output_width.min(64)).unwrap_or_default(),
            height: usize::try_from(output_height.min(64)).unwrap_or_default(),
        },
        opacity: u8::MAX,
        source_over: false,
        transform: GpuLayerTransform {
            depth: DVM_GPU_FIXED_ONE / 8,
            rotation: DVM_GPU_FIXED_ONE / 32,
            tilt_x: DVM_GPU_FIXED_ONE / 64,
            tilt_y: 0,
            perspective: DVM_GPU_FIXED_ONE / 64,
        },
        kind: GpuLayerKind::Solid { rgba: 0xff20_20e0 },
    };
    if compiler.begin_prime(1).is_err()
        || compiler
            .complete_prime(DvmGpuPrimeCompletion {
                context_id: BOOT_CONTEXT_ID,
                context_epoch: BOOT_CONTEXT_EPOCH,
                status: driver_domain_protocol::DvmGpuPrimeCompletionStatus::Ready,
                submit_flags: driver_domain_protocol::DVM_GPU_ATLAS_SUBMIT_FLAG_DIRECT_DMABUF,
                fence_value: 1,
                duration_ns: 1,
            })
            .is_err()
        || compiler.signal_acquire(1).is_err()
    {
        return false;
    }
    let batch = match compiler.compile(output_width, output_height, 1, 0xff18_1010, &[layer]) {
        Ok(batch) => batch,
        Err(_) => return false,
    };
    let encoded = match batch.encode() {
        Ok(encoded) => encoded,
        Err(_) => return false,
    };
    if encoded.len() != batch.header.encoded_batch_len().unwrap_or_default() {
        return false;
    }
    let completion = DvmGpuRenderCompletion {
        context_id: BOOT_CONTEXT_ID,
        context_epoch: BOOT_CONTEXT_EPOCH,
        status: DvmGpuRenderCompletionStatus::Completed,
        output_index: 0,
        submit_value: 1,
        completion_value: 1,
        render_time_ns: 1,
        release_value: 1,
    };
    let present = DvmGpuPresentCompletion {
        context_id: BOOT_CONTEXT_ID,
        context_epoch: BOOT_CONTEXT_EPOCH,
        output_index: 0,
        submit_value: 1,
        present_value: 1,
        previous_submit_value: 0,
        present_time_ns: 1,
    };
    if compiler.complete(completion).is_err() || compiler.present(present).is_err() {
        return false;
    }
    compiler.revoke();
    compiler.reset(2).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready_compiler() -> GpuSceneCompiler {
        let mut compiler = GpuSceneCompiler::new(9, 4).unwrap();
        compiler.begin_prime(1).unwrap();
        compiler
            .complete_prime(DvmGpuPrimeCompletion {
                context_id: 9,
                context_epoch: 4,
                status: driver_domain_protocol::DvmGpuPrimeCompletionStatus::Ready,
                submit_flags: driver_domain_protocol::DVM_GPU_ATLAS_SUBMIT_FLAG_DIRECT_DMABUF,
                fence_value: 1,
                duration_ns: 1,
            })
            .unwrap();
        compiler.signal_acquire(1).unwrap();
        compiler
    }

    fn texture(token: u64, generation: u64) -> GpuTextureCapability {
        GpuTextureCapability {
            token,
            generation,
            content_epoch: generation,
            binding_slot: 2,
            width: 320,
            height: 200,
            stride_bytes: 1280,
        }
    }

    fn layer(source: GpuTextureCapability, x: usize) -> GpuSceneLayer {
        GpuSceneLayer {
            destination: Rect {
                x,
                y: 20,
                width: 320,
                height: 200,
            },
            opacity: 220,
            source_over: true,
            transform: GpuLayerTransform::flat(),
            kind: GpuLayerKind::Texture {
                region: GpuTextureRegion {
                    atlas: source,
                    source_rect: Rect {
                        x: 0,
                        y: 0,
                        width: 320,
                        height: 200,
                    },
                },
            },
        }
    }

    #[test]
    fn scene_compiler_deduplicates_capabilities_and_preserves_z_order() {
        let mut compiler = ready_compiler();
        let source = texture(0x100, 2);
        let batch = compiler
            .compile(
                1280,
                720,
                1,
                0xff00_0000,
                &[layer(source, 10), layer(source, 400)],
            )
            .unwrap();
        assert_eq!(batch.sources.len(), 1);
        assert_eq!(batch.commands.len(), 3);
        assert_eq!(batch.commands[1].destination_x, 10);
        assert_eq!(batch.commands[2].destination_x, 400);
        assert_eq!(batch.commands[1].source_index, 0);
        assert_eq!(batch.commands[2].source_index, 0);
        assert_eq!(batch.sources[0].binding_slot, 2);
        assert_eq!(batch.commands[1].source_width, u16::MAX);
        assert_eq!(batch.commands[1].source_height, u16::MAX);
        assert_eq!(
            batch.encode().unwrap().len(),
            batch.header.encoded_batch_len().unwrap()
        );

        let ext_layer = GpuSceneLayer {
            destination: Rect { x: 0, y: 0, width: 1280, height: 720 },
            opacity: u8::MAX,
            source_over: false,
            transform: GpuLayerTransform::flat(),
            kind: GpuLayerKind::ExternalVirgl {
                region: GpuExternalVirglRegion {
                    token: 9,
                    generation: 1,
                    width: 1280,
                    height: 720,
                    stride_bytes: 1280 * 4,
                    pixel_format: driver_domain_protocol::DVM_GPU_PIXEL_FORMAT_BGRX8888,
                    source_rect: Rect { x: 0, y: 0, width: 1280, height: 720 },
                },
            },
        };
        let mut ext_compiler = ready_compiler();
        let ext_batch = ext_compiler
            .compile(1280, 720, 1, 0xff00_0000, &[layer(source, 0), ext_layer])
            .unwrap();
        assert_eq!(ext_batch.sources.len(), 2);
        assert!(ext_batch.sources[1].is_external_virgl());
        assert_eq!(ext_batch.commands[2].source_index, 1);
        assert!(ext_batch.encode().is_ok());
    }

    #[test]
    fn reusable_batches_replace_old_commands_and_invalidate_rejected_encoding() {
        let mut compiler = ready_compiler();
        let checkpoint = compiler.checkpoint();
        let source = texture(0x103, 2);
        let mut batch = GpuSceneBatch::empty();
        let mut bytes = Vec::new();
        compiler
            .compile_into(
                1280,
                720,
                1,
                0xff00_0000,
                &[layer(source, 10), layer(source, 400)],
                &mut batch,
            )
            .unwrap();
        batch.encode_into(&mut bytes).unwrap();
        let capacities = (batch.sources.capacity(), batch.commands.capacity(), bytes.capacity());

        // Retrying a rejected submit uses the same serial but a smaller scene.
        // No command or trailing encoded bytes from the first attempt survive.
        compiler.restore_rejected_submit(checkpoint);
        compiler
            .compile_into(1280, 720, 1, 0xff00_0000, &[layer(source, 10)], &mut batch)
            .unwrap();
        batch.encode_into(&mut bytes).unwrap();
        let reference = ready_compiler()
            .compile(1280, 720, 1, 0xff00_0000, &[layer(source, 10)])
            .unwrap();
        assert_eq!(bytes, reference.encode().unwrap());
        assert_eq!(batch.commands.len(), 2);
        assert_eq!(
            (batch.sources.capacity(), batch.commands.capacity(), bytes.capacity()),
            capacities,
        );

        compiler.restore_rejected_submit(checkpoint);
        assert_eq!(
            compiler.compile_into(0, 720, 1, 0, &[], &mut batch),
            Err(GpuSceneError::InvalidOutput),
        );
        assert_eq!(batch.encode_into(&mut bytes), Err(GpuSceneError::InvalidContract));
        assert!(bytes.is_empty(), "a rejected scene cannot reuse a previous wire batch");
    }

    #[test]
    fn rejected_transport_submit_restores_exact_compiler_timeline() {
        let mut compiler = ready_compiler();
        let checkpoint = compiler.checkpoint();
        let source = texture(0x101, 2);
        let rejected = compiler
            .compile(1280, 720, 1, 0xff00_0000, &[layer(source, 10)])
            .unwrap();
        assert_eq!(rejected.header.submit_value, 1);

        compiler.restore_rejected_submit(checkpoint);
        let retry = compiler
            .compile(1280, 720, 1, 0xff00_0000, &[layer(source, 10)])
            .unwrap();
        assert_eq!(retry.header.submit_value, rejected.header.submit_value);
    }

    #[test]
    fn scene_compiler_normalizes_atlas_subrect_and_rejects_escape() {
        let mut compiler = ready_compiler();
        let atlas = texture(0x200, 3);
        let mut textured = layer(atlas, 10);
        let GpuLayerKind::Texture { ref mut region } = textured.kind else {
            unreachable!();
        };
        region.source_rect = Rect {
            x: 160,
            y: 100,
            width: 80,
            height: 50,
        };
        let batch = compiler.compile(1280, 720, 1, 0, &[textured]).unwrap();
        assert_eq!(batch.commands[1].source_u, 32_767);
        assert_eq!(batch.commands[1].source_v, 32_767);
        assert_eq!(batch.commands[1].source_width, 16_385);
        assert_eq!(batch.commands[1].source_height, 16_385);

        let mut outside = layer(atlas, 10);
        let GpuLayerKind::Texture { ref mut region } = outside.kind else {
            unreachable!();
        };
        region.source_rect.x = 319;
        assert_eq!(
            compiler.compile(1280, 720, 1, 0, &[outside]),
            Err(GpuSceneError::InvalidLayer)
        );
    }

    #[test]
    fn atlas_packer_isolated_regions_and_fails_closed_when_full() {
        let mut pixels = vec![0xffff_ffff; 8 * 6];
        let first = [1_u32, 2, 3, 4];
        let second = [5_u32, 6, 7, 8];
        {
            let mut packer = GpuAtlasPacker::new(&mut pixels, 8, 6, 8).unwrap();
            let first_rect = packer.place_bgra(&first, 2, 2, 2).unwrap();
            let second_rect = packer.place_bgra(&second, 2, 2, 2).unwrap();
            assert_eq!(
                first_rect,
                Rect {
                    x: 1,
                    y: 1,
                    width: 2,
                    height: 2
                }
            );
            assert_eq!(
                second_rect,
                Rect {
                    x: 5,
                    y: 1,
                    width: 2,
                    height: 2
                }
            );
            assert_eq!(
                packer.place_bgra(&first, 2, 2, 2),
                Err(GpuSceneError::AtlasFull)
            );
        }
        assert_eq!(pixels[9], 1);
        assert_eq!(pixels[13], 5);
        assert_eq!(pixels[0], 0);
        assert_eq!(pixels[4], 0);
    }

    #[test]
    fn atlas_packer_reuses_room_beside_a_large_region() {
        // A row cursor strands the strip beside the first region once a wide
        // region starts the next row; free rectangles keep it usable.
        let mut pixels = vec![0_u32; 64 * 44];
        let wide = vec![1_u32; 50 * 20];
        let wider = vec![2_u32; 60 * 20];
        let narrow = vec![3_u32; 8 * 16];
        let mut packer = GpuAtlasPacker::new(&mut pixels, 64, 44, 64).unwrap();
        let first = packer.place_bgra(&wide, 50, 20, 50).unwrap();
        let second = packer.place_bgra(&wider, 60, 20, 60).unwrap();
        let third = packer.place_bgra(&narrow, 8, 16, 8).unwrap();
        let rect = |x, y, width, height| Rect {
            x,
            y,
            width,
            height,
        };
        assert_eq!(first, rect(1, 1, 50, 20));
        assert_eq!(second, rect(1, 23, 60, 20));
        assert_eq!(third, rect(53, 1, 8, 16));
    }

    #[test]
    fn atlas_packer_fits_the_desktop_several_windows_the_dock_and_the_cursor() {
        // The shipped atlas is 2048x2048. A 1600x900 desktop plus a Wayland
        // window, three consoles, the dock and the cursor must all fit; a row
        // cursor ran out of room at the second console window.
        let (atlas, desktop_w, desktop_h) = (2048_usize, 1600_usize, 900_usize);
        let mut pixels = vec![0_u32; atlas * atlas];
        let mut packer = GpuAtlasPacker::new(&mut pixels, atlas, atlas, atlas).unwrap();
        let mut placed = Vec::new();
        for (width, height) in [
            (desktop_w, desktop_h),
            (1554, 80),
            (145, 145),
            (802, 558),
            (720, 460),
            (720, 460),
            (720, 460),
        ] {
            let source = vec![0xff00_0000_u32; width * height];
            let region = packer
                .place_bgra(&source, width, height, width)
                .unwrap_or_else(|err| panic!("{width}x{height} did not fit: {err:?}"));
            placed.push(region);
        }
        for (index, region) in placed.iter().enumerate() {
            assert!(region.x + region.width <= atlas && region.y + region.height <= atlas);
            for other in placed.iter().skip(index + 1) {
                assert!(
                    region.intersect(*other).is_empty(),
                    "{region:?} overlaps {other:?}"
                );
            }
        }
    }

    #[test]
    fn xrgb_row_conversion_preserves_color_and_forces_opaque_alpha() {
        let source = [
            0x0000_0000,
            0x0012_3456,
            0x7f65_4321,
            0xffab_cdef,
            0x0001_0203,
        ];
        let mut destination = [0_u32; 5];
        copy_xrgb_opaque_row(&mut destination, &source);
        assert_eq!(
            destination,
            [
                0xff00_0000,
                0xff12_3456,
                0xff65_4321,
                0xffab_cdef,
                0xff01_0203,
            ]
        );
    }

    #[test]
    fn scene_compiler_rejects_rebound_token_and_unclippable_out_of_bounds_layer() {
        let mut compiler = ready_compiler();
        assert_eq!(
            compiler.compile(
                1280,
                720,
                1,
                0,
                &[layer(texture(7, 2), 0), layer(texture(7, 4), 400)]
            ),
            Err(GpuSceneError::TokenRebound)
        );
        // A scaled layer has no pixel-for-pixel source correspondence, so the
        // clip cannot crop it and the contract check must still reject it.
        let mut scaled = layer(texture(8, 2), 1100);
        if let GpuLayerKind::Texture { region } = &mut scaled.kind {
            region.source_rect.width = 160;
        }
        assert_eq!(
            compiler.compile(1280, 720, 1, 0, &[scaled]),
            Err(GpuSceneError::InvalidLayer)
        );
    }

    #[test]
    fn a_window_dragged_past_the_bottom_edge_is_cropped_rather_than_rejected() {
        // `clamp_wayland_frame` lets the body leave the desktop, so this is the
        // geometry a real drag to the bottom produces. Rejecting it took the
        // whole compositor down with EINVAL.
        let mut compiler = ready_compiler();
        let batch = compiler
            .compile(1280, 120, 1, 0, &[layer(texture(0x200, 3), 0)])
            .expect("a partly off-screen window still compiles");

        assert_eq!(batch.commands.len(), 2);
        let quad = batch.commands[1];
        assert_eq!(quad.destination_y, 20);
        assert_eq!(quad.destination_height, 100);
        assert_eq!(quad.destination_width, 320);
        // Cropping the bottom keeps the source origin and shortens the span.
        assert_eq!(quad.source_v, 0);
        assert!(u32::from(quad.source_height) < u32::from(u16::MAX));
    }

    #[test]
    fn a_window_dragged_past_the_right_edge_crops_the_source_to_match() {
        let clipped = clip_layer_to_output(layer(texture(0x201, 3), 1100), 1280, 720)
            .expect("part of the window is still on screen");

        assert_eq!(clipped.destination.x, 1100);
        assert_eq!(clipped.destination.width, 180);
        let GpuLayerKind::Texture { region } = clipped.kind else {
            panic!("clipping must not change the layer kind");
        };
        // A cropped destination must carry a source of exactly its own size,
        // or the visible part of the window is sampled from the wrong texels.
        assert_eq!(region.source_rect.x, 0);
        assert_eq!(region.source_rect.width, 180);
        assert_eq!(region.source_rect.height, clipped.destination.height);
    }

    #[test]
    fn a_layer_entirely_off_the_output_contributes_no_command() {
        assert!(clip_layer_to_output(layer(texture(0x202, 3), 1280), 1280, 720).is_none());

        let mut compiler = ready_compiler();
        let batch = compiler
            .compile(1280, 720, 1, 0, &[layer(texture(0x203, 3), 4000)])
            .expect("an off-screen window is absent, not malformed");
        assert_eq!(batch.commands.len(), 1);
        assert_eq!(batch.sources.len(), 0);
    }

    #[test]
    fn boot_contract_exercises_3d_transform_and_epoch_reset() {
        assert!(validate_boot_contract(1600, 900));
        assert!(!validate_boot_contract(0, 900));
    }

    #[test]
    fn atlas_packer_zeroes_only_one_pixel_padding_border() {
        let mut pixels = vec![0xdead_beef_u32; 6 * 6];
        let src = [0x1122_3344_u32; 2 * 2];
        let mut packer = GpuAtlasPacker::new(&mut pixels, 6, 6, 6).unwrap();
        let region = packer.reserve(2, 2).unwrap();
        assert_eq!(region, Rect { x: 1, y: 1, width: 2, height: 2 });
        packer.write_bgra_at(region, &src, 2).unwrap();
        for y in 0..4 {
            for x in 0..4 {
                let px = pixels[y * 6 + x];
                if (1..=2).contains(&x) && (1..=2).contains(&y) {
                    assert_eq!(px, 0x1122_3344, "interior at ({x},{y})");
                } else {
                    assert_eq!(px, 0, "padding border at ({x},{y})");
                }
            }
        }
        // Outside the 4x4 padded outer rect remains untouched.
        assert_eq!(pixels[5 * 6 + 5], 0xdead_beef);
    }
}
