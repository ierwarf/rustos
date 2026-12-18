//! Exact-epoch read of the optional netd level arena for immediate LT epoll.
//! A miss (including a busy shard or concurrent replacement) uses old IPC.
use super::*;
use rustos_user_abi::netd_readiness as wire;

pub(in crate::user::syscall::linux) fn map(fd: u64) -> Result<u64, i64> {
    let binding = owned_publication()?;
    let backing = sealed_memfd_backing(fd, wire::REGION_BYTES)?;
    let replaced = with_binding(binding, |reg| {
        if reg.readiness.as_ref().is_some_and(|(epoch, _)| *epoch == binding.2) {
            return Err(LINUX_EBUSY);
        }
        Ok(reg.readiness.replace((binding.2, backing)))
    })??;
    drop(replaced);
    Ok(0)
}

/// Entire sample is protected against a provider epoch transition. Ring
/// locks are leaf siblings: never take STREAM and UDP simultaneously.
pub(in crate::user::syscall::linux) fn immediate_level(
    token: u64,
    expected_epoch: u64,
    events: u32,
) -> Option<(u32, u64)> {
    with_publication(|binding| {
        let (_, _, epoch) = binding?;
        if epoch != expected_epoch {
            return None;
        }
        let reg = STREAM.lock();
        let (_, backing) = reg.readiness.as_ref().filter(|(e, _)| *e == epoch)?;
        let backing = backing.clone();
        let offset = wire::HEADER_BYTES + wire::index(token) * size_of::<wire::Slot>();
        // SAFETY: size-sealed direct pages stay pinned by backing. The page
        // and slot offsets are aligned, bounded, disjoint and read atomically.
        let (hdr, slot) = unsafe {
            (
                &*backing.pages.first()?.cast::<wire::Header>(),
                &*backing.pages.get(offset / 4096)?.add(offset % 4096).cast::<wire::Slot>(),
            )
        };
        let (level, stamp) = slot.load(token)?;
        let revision = hdr.stable(level.shard())?;
        let mut ready = level.bits & wire::EVENT_MASK;
        if level.bits & wire::TCP != 0 {
            let ring = (reg.epoch == epoch)
                .then(|| reg.find(token)).flatten()
                .and_then(|idx| reg.slots[idx].as_ref());
            match (level.bits & wire::TCP_RING != 0, ring) {
                (false, None) => {}
                (true, Some(ring)) => {
                    if ring.rx_paused || ring.tx_paused {
                        return None;
                    }
                    ready |= tcp_ring_levels(ring.backing.header(), level.bits, events)?;
                }
                // The registration or retirement is in flight.
                _ => return None,
            }
        }
        drop(reg);
        if level.bits & wire::UDP != 0 && events & wire::IN != 0 {
            if udp::immediate_read_level(epoch, token, level.bits & wire::UDP_RING != 0)? {
                ready |= wire::IN;
            }
        }
        if hdr.stable(level.shard()) != Some(revision) || !slot.matches(stamp) {
            return None;
        }
        Some((ready, level.generation))
    })
}

fn tcp_ring_levels(hdr: &StreamRingHeader, base: u32, events: u32) -> Option<u32> {
    let rx_flags = hdr.rx_flags.load(Ordering::Acquire);
    let tx_flags = hdr.tx_flags.load(Ordering::Acquire);
    if rx_flags & STREAM_RX_FLAG_RETIRED != 0 || tx_flags & STREAM_TX_FLAG_RETIRED != 0 {
        return None;
    }
    let mut bits = 0;
    if events & wire::IN != 0 {
        let used = hdr.rx_head.load(Ordering::Acquire)
            .wrapping_sub(hdr.rx_tail.load(Ordering::Acquire)) as usize;
        if used > STREAM_RING_RX_BYTES {
            return None;
        }
        if used != 0 || rx_flags & (STREAM_RX_FLAG_EOF | STREAM_RX_FLAG_RESET) != 0 {
            bits |= wire::IN;
        }
    }
    if events & wire::OUT != 0 && base & wire::TCP_RING_WRITE != 0
        && tx_flags & STREAM_TX_FLAG_CLOSED == 0
    {
        let used = hdr.tx_head.load(Ordering::Acquire)
            .wrapping_sub(hdr.tx_tail.load(Ordering::Acquire)) as usize;
        if used > STREAM_RING_TX_BYTES {
            return None;
        }
        if used < STREAM_RING_TX_BYTES {
            bits |= wire::OUT;
        }
    }
    Some(bits)
}
