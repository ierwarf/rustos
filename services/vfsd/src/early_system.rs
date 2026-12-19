use rustos_user_abi::syscall::{
    EarlySystemBrokerArgs, EARLY_SYSTEM_BROKER_ABI_VERSION, EARLY_SYSTEM_BROKER_OP_INFO,
    EARLY_SYSTEM_BROKER_OP_READ, EARLY_SYSTEM_BROKER_PATH_CAPACITY, SYS_RUSTOS_EARLY_SYSTEM_BROKER,
};
use vfsd::bounded_early_system_chunk;

use super::{EIO, ENOENT, EOVERFLOW, ETIMEDOUT};

static EARLY_INFO: vfsd::early_info_cache::EarlyInfoCache =
    vfsd::early_info_cache::EarlyInfoCache::new();

pub(super) fn file_len(path: &str) -> Result<Option<u64>, i32> {
    // Compile-time A/B control for the shipping INFO cache. READ, namespace
    // resolution, permission checks and handle admission are identical.
    if option_env!("RUSTOS_VFS_EARLY_INFO_UNCACHED").is_some() {
        return query_file_len(path);
    }
    let key = path.strip_prefix('/').unwrap_or(path);
    EARLY_INFO.get_or_query(key, || query_file_len(path))
}

fn query_file_len(path: &str) -> Result<Option<u64>, i32> {
    let mut out = 0_u64;
    // A path the broker cannot even name (empty, or longer than its capacity)
    // is not a boot-image entry; it belongs to the volume, so it must not fail
    // the lookup with EOVERFLOW before the FAT namespace is consulted.
    let mut args = match request(path, EARLY_SYSTEM_BROKER_OP_INFO) {
        Ok(args) => args,
        Err(EOVERFLOW) => return Ok(None),
        Err(errno) => return Err(errno),
    };
    args.out_file_len_ptr = (&mut out as *mut u64) as u64;
    match syscall(&args) {
        Ok(0) if out != 0 => Ok(Some(out)),
        Ok(_) => Err(EIO),
        Err(ENOENT) => Ok(None),
        Err(errno) => Err(errno),
    }
}

/// A source admitted by a successful INFO on this boot's immutable image.
/// Keep the path and length together across reads instead of re-querying
/// namespace ownership for each chunk. No mounted volume can be a File.
pub(super) struct File<'a> {
    path: &'a str,
    len: u64,
}

pub(super) fn open(path: &str) -> Result<Option<File<'_>>, i32> {
    Ok(file_len(path)?.map(|len| File { path, len }))
}

pub(super) fn read(path: &str, offset: u64, out: &mut [u8]) -> Result<Option<usize>, i32> {
    open(path)?.map(|file| file.read_before(offset, out, 0)).transpose()
}

impl File<'_> {
    pub(super) fn len(&self) -> u64 {
        self.len
    }

    pub(super) fn read_before(
        &self, offset: u64, out: &mut [u8], end_ns: u64,
    ) -> Result<usize, i32> {
        let check = || -> Result<(), i32> {
            if end_ns != 0 && rustos_svc_runtime::syscall::try_monotonic_nanos().map_err(|_| EIO)? >= end_ns {
                return Err(ETIMEDOUT);
            }
            Ok(())
        };
        check()?;
        let available = self.len.saturating_sub(offset);
        let target = out
            .len()
            .min(usize::try_from(available).unwrap_or(usize::MAX));
        let mut done = 0usize;
        while done < target {
            check()?;
            let chunk_len = bounded_early_system_chunk(target - done);
            let mut args = request(self.path, EARLY_SYSTEM_BROKER_OP_READ)?;
            args.offset = offset.checked_add(done as u64).ok_or(EOVERFLOW)?;
            args.buffer_ptr = out[done..].as_mut_ptr() as u64;
            args.buffer_len = chunk_len as u64;
            match syscall(&args) {
                Ok(read) if read <= chunk_len as u64 => {
                    let read = read as usize;
                    done += read;
                    if read < chunk_len {
                        break;
                    }
                }
                Ok(_) => return Err(EIO),
                // INFO established immutable ownership for this boot image.
                // Losing the same entry is corruption, not volume fallback.
                Err(ENOENT) => return Err(EIO),
                Err(errno) => return Err(errno),
            }
        }
        Ok(done)
    }
}

fn request(path: &str, op: u16) -> Result<EarlySystemBrokerArgs, i32> {
    let path = path.strip_prefix('/').unwrap_or(path);
    if path.is_empty()
        || path.len() > EARLY_SYSTEM_BROKER_PATH_CAPACITY
        || path.as_bytes().contains(&0)
    {
        return Err(EOVERFLOW);
    }
    let mut args = EarlySystemBrokerArgs {
        abi_version: EARLY_SYSTEM_BROKER_ABI_VERSION,
        op,
        path_len: path.len() as u32,
        ..EarlySystemBrokerArgs::default()
    };
    args.path[..path.len()].copy_from_slice(path.as_bytes());
    Ok(args)
}

fn syscall(args: &EarlySystemBrokerArgs) -> Result<u64, i32> {
    let status = unsafe {
        rustos_svc_runtime::syscall::syscall1(
            SYS_RUSTOS_EARLY_SYSTEM_BROKER,
            (args as *const EarlySystemBrokerArgs) as u64,
        )
    };
    if status < 0 {
        Err((-status) as i32)
    } else {
        Ok(status as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_is_exact_relative_and_reserved_zero() {
        let args = request("/services/initd/initd.elf", EARLY_SYSTEM_BROKER_OP_INFO).unwrap();
        let expected = b"services/initd/initd.elf";
        assert_eq!(args.path_len as usize, expected.len());
        assert_eq!(&args.path[..expected.len()], expected);
        assert!(args.path[expected.len()..].iter().all(|byte| *byte == 0));
        assert_eq!(args.reserved0, 0);
        assert!(request("/", EARLY_SYSTEM_BROKER_OP_INFO).is_err());
    }
}
