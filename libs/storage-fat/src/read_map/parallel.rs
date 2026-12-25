//! Concurrent clean reads. The device owner still serializes admission and
//! publication; it never lends its cache, scratch, or write authority to I/O.
use super::*;
use alloc::boxed::Box;

#[cfg(test)]
mod tests;

const READERS: usize = 4;
const MAX_PRIVATE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Default)]
pub(crate) struct ReaderPool {
    idle: [Option<Reader>; READERS],
    created: usize,
}

struct Reader {
    transport: Box<dyn BlockDevice>,
    scratch: Vec<u8>,
    staging: Vec<u8>,
}

impl ReaderPool {
    fn take(&mut self, device: &impl BlockDevice) -> Option<Reader> {
        if let Some(reader) = self.idle.iter_mut().find_map(Option::take) {
            return Some(reader);
        }
        if self.created == READERS {
            return None;
        }
        let transport = device.independent_reader()?;
        let mut scratch = Vec::new();
        scratch
            .try_reserve_exact(device.logical_block_size())
            .ok()?;
        scratch.resize(device.logical_block_size(), 0);
        self.created += 1;
        Some(Reader {
            transport,
            scratch,
            staging: Vec::new(),
        })
    }

    fn put(&mut self, reader: Reader) {
        if let Some(slot) = self.idle.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(reader);
        } else {
            self.created = self.created.saturating_sub(1);
        }
    }
}

/// A dirty sector can predate this map. Map currency alone therefore does
/// not authorize bypassing the write overlay, even during writeback.
fn touches_dirty<D: BlockDevice>(
    dev: &SharedDevice<D>,
    map: &FileReadMap,
    start: u64,
    end: u64,
) -> bool {
    if dev.dirty.is_empty() {
        return false;
    }
    let block = dev.block_size as u64;
    let ranges = map.ranges();
    let first = ranges.partition_point(|r| r.offset + r.len <= start);
    for range in ranges[first..].iter().take_while(|r| r.offset < end) {
        let RangeKind::Data { device_offset } = range.kind else {
            continue;
        };
        // FileReadMap::push checked both extent ends at admission.
        let begin = device_offset + start.saturating_sub(range.offset);
        let limit = device_offset + (end - range.offset).min(range.len);
        if dev
            .dirty
            .first_in(begin / block..limit.div_ceil(block))
            .is_some()
        {
            return true;
        }
    }
    false
}

pub(super) fn read<D: BlockDevice>(
    device: &DeviceCell<D>,
    map: &FileReadMap,
    offset: u64,
    out: &mut [u8],
) -> Result<MappedReadOutcome, RangeError> {
    let mut dev = device.lock();
    if !map_is_current(&dev, map) {
        return Err(RangeError::Stale);
    }
    let len = map.len().saturating_sub(offset).min(out.len() as u64) as usize;
    // Preserve the local file-page hit path. With a service-owned clean
    // cache the caller has already tried it before coming here.
    if !(file_pages::PAGE_BYTES..=MAX_PRIVATE_BYTES).contains(&len)
        || (dev.use_local_file_pages && len <= 512 * 1024)
        || touches_dirty(&dev, map, offset, offset + len as u64)
    {
        return read_mapped_tracked(&mut dev, map, offset, out);
    }
    let Some(proof) = dev.device.read_cache_proof().map_err(RangeError::Io)? else {
        return read_mapped_tracked(&mut dev, map, offset, out);
    };
    let SharedDevice {
        readers,
        device: transport,
        ..
    } = &mut *dev;
    let Some(mut reader) = readers.take(transport) else {
        return read_mapped_tracked(&mut dev, map, offset, out);
    };
    drop(dev);

    // Nothing borrowed by another service may observe speculative bytes:
    // a concurrent truncate could have recycled those sectors for a new file.
    reader.staging.clear();
    let transfer = reader
        .staging
        .try_reserve_exact(len)
        .map_err(|_| RangeError::NoMemory)
        .and_then(|()| {
            reader.staging.resize(len, 0);
            map.read_at(
                &mut reader.transport,
                offset,
                &mut reader.staging,
                &mut reader.scratch,
            )
        });

    let mut dev = device.lock();
    let result = transfer.and_then(|bytes| {
        if !map_is_current(&dev, map) || dev.device.read_cache_proof() != Ok(Some(proof)) {
            return Err(RangeError::Stale);
        }
        out[..bytes].copy_from_slice(&reader.staging[..bytes]);
        let page = file_pages::PAGE_BYTES;
        let cacheable = bytes <= 512 * 1024
            && offset.is_multiple_of(page as u64)
            && (bytes.is_multiple_of(page) || offset + bytes as u64 == map.len());
        Ok(MappedReadOutcome {
            bytes,
            proof_serial: cacheable.then_some(proof),
            from_local_cache: false,
        })
    });
    dev.readers.put(reader);
    result
}
