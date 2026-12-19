//! Encode shared spawn wire fields, without minting scheduling authority or
//! changing any service's placement, deadline, activation or retry policy.

use rustos_user_abi::syscall::LoaderSpawnRequest;

const E2BIG: i32 = 7;
const EINVAL: i32 = 22;

/// Spawn paths are absolute on the wire. Argument zero remains caller-owned:
/// for a relative manifest spelling it may intentionally omit the leading slash.
pub fn set_spawn_path(request: &mut LoaderSpawnRequest, path: &[u8]) -> Result<(), i32> {
    let prefix = usize::from(!path.starts_with(b"/"));
    let len = path.len().checked_add(prefix).ok_or(EINVAL)?;
    if len > request.exec_path.len() || path.contains(&0) {
        return Err(EINVAL);
    }
    if prefix != 0 {
        request.exec_path[0] = b'/';
    }
    request.exec_path[prefix..len].copy_from_slice(path);
    request.exec_path[len..].fill(0);
    request.exec_path_len = len as u32;
    Ok(())
}

/// Pack NUL-free values with one trailing NUL each. The caller supplies the
/// actual ABI array, and publishes the used length only after success.
pub fn pack_cstrings<'a>(
    values: impl IntoIterator<Item = &'a [u8]>,
    dest: &mut [u8],
) -> Result<u32, i32> {
    let mut tail = &mut *dest;
    let mut used = 0u32;
    for value in values {
        if value.contains(&0) {
            return Err(EINVAL);
        }
        let len = value.len().checked_add(1).ok_or(E2BIG)?;
        let (entry, rest) = tail.split_at_mut_checked(len).ok_or(E2BIG)?;
        let (nul, bytes) = entry.split_last_mut().ok_or(E2BIG)?;
        bytes.copy_from_slice(value);
        *nul = 0;
        used = used
            .checked_add(u32::try_from(len).map_err(|_| E2BIG)?)
            .ok_or(E2BIG)?;
        tail = rest;
    }
    tail.fill(0);
    Ok(used)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustos_user_abi::syscall::LoaderSpawnResponse;

    #[test]
    fn wire_template_has_no_implicit_authority() {
        assert_eq!(LoaderSpawnRequest::default(), LoaderSpawnRequest::SPAWN);
        assert_eq!(LoaderSpawnRequest::EMPTY.version, 0);
        assert_eq!(
            LoaderSpawnRequest::EMPTY.scheduling_context,
            Default::default()
        );
        assert_eq!(LoaderSpawnResponse::EMPTY, LoaderSpawnResponse::default());
    }

    #[test]
    fn canonical_path_reuses_the_wire_buffer_without_rewriting_argv() {
        let mut request = LoaderSpawnRequest::default();
        request.exec_path.fill(0xff);
        let path = b"services/a";
        set_spawn_path(&mut request, path).unwrap();
        assert_eq!(
            &request.exec_path[..request.exec_path_len as usize],
            b"/services/a"
        );
        assert!(request.exec_path[request.exec_path_len as usize..]
            .iter()
            .all(|&b| b == 0));
        let used = pack_cstrings([path.as_slice(), b""], &mut request.argv_bytes).unwrap();
        assert_eq!(&request.argv_bytes[..used as usize], b"services/a\0\0");
        request.exec_path.fill(0xff);
        let cap = request.exec_path.len();
        let absolute = [b'/'; rustos_user_abi::syscall::LOADER_SPAWN_EXEC_PATH_CAPACITY];
        assert_eq!(set_spawn_path(&mut request, &absolute), Ok(()));
        assert_eq!(request.exec_path_len as usize, cap);
        let relative = [b'a'; rustos_user_abi::syscall::LOADER_SPAWN_EXEC_PATH_CAPACITY];
        assert_eq!(set_spawn_path(&mut request, &relative), Err(EINVAL));
        assert_eq!(set_spawn_path(&mut request, b"/bad\0name"), Err(EINVAL));
    }

    #[test]
    fn reject_missing_space_or_embedded_terminator() {
        let mut dest = [0xff; 4];
        assert_eq!(pack_cstrings([b"abc".as_slice()], &mut dest), Ok(4));
        assert_eq!(&dest, b"abc\0");
        assert_eq!(pack_cstrings([b"a".as_slice()], &mut dest), Ok(2));
        assert_eq!(&dest, b"a\0\0\0");
        assert_eq!(pack_cstrings([b"abcd".as_slice()], &mut dest), Err(E2BIG));
        assert_eq!(pack_cstrings([b"a\0b".as_slice()], &mut dest), Err(EINVAL));
    }
}
