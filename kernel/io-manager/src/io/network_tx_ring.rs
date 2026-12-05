//! TX slot custody: acquire returned credit before copying, publish only after
//! the entire accepted prefix has been copied. The caller serializes producers.
use core::sync::atomic::{AtomicU32, Ordering};

pub(super) enum PublishError<E> {
    Corrupt,
    Full,
    Copy(E),
}

pub(super) fn publish_batch<E>(
    consumer: &AtomicU32,
    producer: &AtomicU32,
    cursor: &mut u32,
    slots: u32,
    frames: usize,
    mut copy: impl FnMut(u32, usize) -> Result<(), E>,
) -> Result<usize, PublishError<E>> {
    let consumed = u32::from_le(consumer.load(Ordering::Acquire));
    let used = cursor.wrapping_sub(consumed);
    if used > slots {
        return Err(PublishError::Corrupt);
    }
    let free = (slots - used) as usize;
    if free == 0 {
        return Err(PublishError::Full);
    }
    let accepted = frames.min(free);
    for index in 0..accepted {
        copy(cursor.wrapping_add(index as u32), index).map_err(PublishError::Copy)?;
    }
    *cursor = cursor.wrapping_add(accepted as u32);
    producer.store(cursor.to_le(), Ordering::Release);
    Ok(accepted)
}
