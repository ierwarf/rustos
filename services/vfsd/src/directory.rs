//! Directory cookies and checkpoint replay for the VFS receive owner.
//!
//! Zero rewinds. Namespace entries occupy the low range; backing entries use
//! a disjoint high range so a mount appearing/disappearing never rebases them.
//! Cookies are opaque, signed-positive `d_off` values, not entry counts.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

pub const FILE_COOKIE_BASE: u64 = 1 << 62;

pub fn backing_cookie(position: u64) -> Option<u64> {
    (position > 0 && position < FILE_COOKIE_BASE).then(|| FILE_COOKIE_BASE + position)
}

/// A packed page lives and dies with the listing that produced it. Only
/// complete, unfiltered listings fit here: never memoize a short buffer,
/// a visibility decision or EOF independently of the backing snapshot.
pub struct CachedDirectory<T> {
    entries: Vec<T>,
    packed: Option<(Vec<u8>, u64)>,
}

impl<T> CachedDirectory<T> {
    pub fn new(entries: Vec<T>) -> Self {
        Self { entries, packed: None }
    }

    pub fn entries(&self) -> &[T] {
        &self.entries
    }

    pub fn unfiltered_page<E>(
        &mut self,
        cursor: u64,
        dest: &mut [u8],
        position: impl Fn(&T) -> u64,
        render: impl FnOnce(&[T], &mut [u8]) -> Result<(usize, u64), E>,
    ) -> Result<(usize, u64), E> {
        if cursor == 0 {
            if let Some((bytes, end)) = &self.packed {
                if bytes.len() <= dest.len() {
                    dest[..bytes.len()].copy_from_slice(bytes);
                    return Ok((bytes.len(), *end));
                }
            }
        }
        let suffix = backing_suffix(&self.entries, cursor, &position);
        if suffix.is_empty() {
            return Ok((0, cursor));
        }
        let (written, end) = render(suffix, dest)?;
        // At most one extra page per LRU slot (1 MiB overall).
        if cursor == 0 && written != 0 && written <= 4096
            && suffix.last().and_then(|entry| backing_cookie(position(entry))) == Some(end)
        {
            self.packed = Some((dest[..written].to_vec(), end));
        }
        Ok((written, end))
    }
}

/// Seek an ordered backing snapshot without replaying the entire prefix on
/// every page. Positions are stable stream offsets, not dense entry indices.
/// Namespace cookies precede all backing positions, even after a remount.
pub fn backing_suffix<T>(entries: &[T], after: u64, position: impl Fn(&T) -> u64) -> &[T] {
    if after < FILE_COOKIE_BASE {
        return entries;
    }
    let start = entries.partition_point(|entry| position(entry) <= after - FILE_COOKIE_BASE);
    &entries[start..]
}

/// Emit namespace entries first; they shadow backing names for every backend.
/// Both streams are ordered by their own stable positions and `after` is
/// exclusive. `visit` returns false when the next record does not fit.
pub fn visit_merged<T, E>(
    after: u64,
    namespace: &[(u64, T)],
    backing: impl IntoIterator<Item = (u64, T)>,
    shadows: impl Fn(&T, &T) -> bool,
    mut visit: impl FnMut(u64, &T) -> Result<bool, E>,
) -> Result<(), E> {
    for (cookie, entry) in namespace {
        if *cookie > after && !visit(*cookie, entry)? {
            return Ok(());
        }
    }
    for (position, entry) in backing {
        let Some(cookie) = backing_cookie(position) else { continue };
        if cookie > after && !namespace.iter().any(|(_, overlay)| shadows(overlay, &entry))
            && !visit(cookie, &entry)?
        {
            break;
        }
    }
    Ok(())
}

/// Like [`visit_merged`], but pairs owned namespace entries with borrowed
/// backing items so callers avoid allocating a temporary `Vec<(u64, &T)>`.
pub fn visit_merged_borrowed<'a, T: 'a, E>(
    after: u64,
    namespace: &[(u64, T)],
    backing: impl IntoIterator<Item = (u64, &'a T)>,
    shadows: impl Fn(&T, &T) -> bool,
    mut visit: impl FnMut(u64, &T) -> Result<bool, E>,
) -> Result<(), E> {
    for (cookie, entry) in namespace {
        if *cookie > after && !visit(*cookie, entry)? {
            return Ok(());
        }
    }
    for (position, entry) in backing {
        let Some(cookie) = backing_cookie(position) else { continue };
        if cookie > after
            && !namespace.iter().any(|(_, overlay)| shadows(overlay, entry))
            && !visit(cookie, entry)?
        {
            break;
        }
    }
    Ok(())
}

/// Checkpoint space is fixed. Keep the admitted buffer size (16 bits) and a
/// truncated SHA-256 of the encoded reply (48 bits) in the existing result
/// field. The checkpoint's cursor separately records the resulting cookie.
/// A replay with changed bytes or position fails closed instead of returning
/// a different page that merely happens to contain the same number of entries.
fn reply_tag(requested: u16, bytes: &[u8]) -> u64 {
    let digest = Sha256::digest(bytes);
    let mut tag = [0; 8];
    tag[..2].copy_from_slice(&requested.to_le_bytes());
    tag[2..].copy_from_slice(&digest[..6]);
    u64::from_le_bytes(tag)
}

pub fn checkpoint_reply(requested: usize, bytes: &[u8]) -> Option<u64> {
    Some(reply_tag(u16::try_from(requested).ok()?, bytes))
}

pub fn checkpoint_request_size(tag: u64) -> usize {
    usize::from(tag as u16)
}

pub fn replay_matches(tag: u64, recorded_end: u64, requested: usize, end: u64, bytes: &[u8]) -> bool {
    recorded_end == end && checkpoint_reply(requested, bytes) == Some(tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_are_disjoint_positive_and_leave_zero_for_rewind() {
        assert_eq!(backing_cookie(0), None);
        assert_eq!(backing_cookie(1), Some(FILE_COOKIE_BASE + 1));
        assert_eq!(backing_cookie(FILE_COOKIE_BASE - 1), Some(i64::MAX as u64));
        assert_eq!(backing_cookie(FILE_COOKIE_BASE), None);
    }

    #[test]
    fn packed_page_requires_a_complete_rewind_and_dies_with_the_listing() {
        let mut cached = CachedDirectory::new(alloc::vec![32, 96]);
        let render = |entries: &[u64], out: &mut [u8]| -> Result<_, ()> {
            let n = entries.len().min(out.len());
            for (byte, &cookie) in out.iter_mut().zip(entries) { *byte = cookie as u8; }
            Ok((n, backing_cookie(entries[n - 1]).unwrap()))
        };
        let mut buf = [0; 3];
        let first = (1, FILE_COOKIE_BASE + 32);
        let full = (2, FILE_COOKIE_BASE + 96);
        assert_eq!(cached.unfiltered_page(0, &mut buf[..1], |v| *v, render), Ok(first));
        assert_eq!(cached.unfiltered_page(0, &mut buf, |v| *v, render), Ok(full));
        buf.fill(0xaa);
        assert_eq!(cached.unfiltered_page::<()>(0, &mut buf, |v| *v, |_, _| panic!()), Ok(full));
        assert_eq!(buf, [32, 96, 0xaa]);
        assert_eq!(cached.unfiltered_page(0, &mut buf[..1], |v| *v, render), Ok(first));
        assert_eq!(cached.unfiltered_page(first.1, &mut buf, |v| *v, render), Ok((1, full.1)));
        assert_eq!(cached.unfiltered_page(full.1, &mut buf, |v| *v, render), Ok((0, full.1)));
        let mut replaced = CachedDirectory::new(alloc::vec![32, 128]);
        assert_eq!(replaced.unfiltered_page(full.1, &mut buf, |v| *v, render), Ok((1, FILE_COOKIE_BASE + 128)));
    }

    #[test]
    fn cached_page_seek_respects_sparse_positions_deleted_entries_and_eof() {
        let entries = [32, 96, 4096, 4128];
        for (after, start) in [
            (0, 0), (42, 0), (FILE_COOKIE_BASE, 0),
            (FILE_COOKIE_BASE + 32, 1), (FILE_COOKIE_BASE + 64, 1),
            (FILE_COOKIE_BASE + 4096, 3), (FILE_COOKIE_BASE + 4128, 4),
            (i64::MAX as u64, 4),
        ] {
            assert_eq!(backing_suffix(&entries, after, |&pos| pos), &entries[start..]);
        }
    }

    #[test]
    fn overlay_shadows_backing_and_mutations_do_not_rebase_the_cursor() {
        let mut page = alloc::vec::Vec::new();
        let mut visit = |cookie, name: &&'static str| {
            page.push((cookie, *name));
            Ok::<_, ()>(true)
        };
        visit_merged(0, &[(4, "data")], [(32, "DATA"), (64, "a"), (96, "b")],
            |a, b| a.eq_ignore_ascii_case(b), &mut visit).unwrap();
        assert_eq!(page, [(4, "data"), (FILE_COOKIE_BASE + 64, "a"), (FILE_COOKIE_BASE + 96, "b")]);
        page.clear();
        visit_merged(FILE_COOKIE_BASE + 64, &[(5, "other")], [(96, "b")],
            |a, b| a == b, |cookie, name| { page.push((cookie, *name)); Ok::<_, ()>(true) }).unwrap();
        assert_eq!(page, [(FILE_COOKIE_BASE + 96, "b")]);
    }

    #[test]
    fn visit_merged_borrowed_matches_owned_overlay_semantics() {
        let overlay = [(4, "data")];
        let backing = [(32, "DATA"), (64, "a"), (96, "b")];
        let mut page = alloc::vec::Vec::new();
        visit_merged_borrowed(
            0,
            &overlay,
            backing.iter().map(|(cookie, entry)| (*cookie, entry)),
            |a, b| a.eq_ignore_ascii_case(b),
            |cookie, name| {
                page.push((cookie, *name));
                Ok::<_, ()>(true)
            },
        )
        .unwrap();
        assert_eq!(page, [(4, "data"), (FILE_COOKIE_BASE + 64, "a"), (FILE_COOKIE_BASE + 96, "b")]);
    }

    #[test]
    fn replay_rejects_a_different_page_of_the_same_size() {
        let tag = checkpoint_reply(512, b"old").unwrap();
        assert_eq!(checkpoint_request_size(tag), 512);
        assert!(replay_matches(tag, 20, 512, 20, b"old"));
        assert!(!replay_matches(tag, 20, 512, 20, b"new"));
        assert!(!replay_matches(tag, 20, 512, 21, b"old"));
        assert!(!replay_matches(tag, 20, 511, 20, b"old"));
    }
}
