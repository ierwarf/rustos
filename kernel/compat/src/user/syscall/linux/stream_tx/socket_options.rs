//! Epoch-bound access to the optional read-only netd socket options arena.
use super::*;
use rustos_user_abi::netd_socket_options as wire;

pub(in crate::user::syscall::linux) fn map(fd: u64) -> Result<u64, i64> {
    let binding = owned_publication()?;
    let backing = sealed_memfd_backing(fd, wire::REGION_BYTES)?;
    let replaced = with_binding(binding, |reg| {
        if reg
            .socket_options
            .as_ref()
            .is_some_and(|(epoch, _)| *epoch == binding.2)
        {
            return Err(LINUX_EBUSY);
        }
        Ok(reg.socket_options.replace((binding.2, backing)))
    })??;
    drop(replaced);
    Ok(0)
}

/// The caller holds a reference to the exact live socket description, not a
/// numeric fd. Check its provider epoch throughout the bounded sample.
pub(in crate::user::syscall::linux) fn sample<T>(
    token: u64,
    expected_epoch: u64,
    read: impl FnOnce(&wire::Slot, u64) -> Option<T>,
) -> Option<T> {
    with_publication(|binding| {
        let (_, _, epoch) = binding?;
        if epoch != expected_epoch {
            return None;
        }
        let reg = STREAM.lock();
        let (_, backing) = reg.socket_options.as_ref().filter(|(e, _)| *e == epoch)?;
        let offset = wire::index(token) * size_of::<wire::Slot>();
        // SAFETY: the exact size-sealed region remains pinned under the
        // registry guard; slot offsets are aligned and stay within one page.
        let slot = unsafe {
            &*backing
                .pages
                .get(offset / 4096)?
                .add(offset % 4096)
                .cast::<wire::Slot>()
        };
        read(slot, token)
    })
}
