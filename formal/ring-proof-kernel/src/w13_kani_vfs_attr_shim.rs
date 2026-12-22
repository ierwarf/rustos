// Kani shim for `kernel/compat/src/user/syscall/linux/service_ops/vfs_attr_coherence.rs`.

pub const IPC_SERVICE_VFSD: u64 = 1;
pub const VOLUME_SLOTS: usize = 16;

pub mod linux_abi {
    pub const O_CREAT: u64 = 0o100;
    pub const O_TRUNC: u64 = 0o1000;
    pub const O_TMPFILE: u64 = 0o20000000;
}

pub mod multitask {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct RemoteVfsAttrStamp {
        pub generation: u64,
        pub scope_generation: u64,
        pub provider_epoch: u64,
    }
}

pub mod ipc_ops {
    pub fn service_endpoint_epoch(_service: u64) -> Option<u64> {
        Some(1)
    }
}

pub struct RemoteVfsHandle;
impl RemoteVfsHandle {
    pub fn remote_id(&self) -> u64 {
        0
    }
    pub fn path_str(&self) -> &str {
        ""
    }
}

pub fn current_remote_vfs_handle(_fd: u64) -> Option<RemoteVfsHandle> {
    None
}

/// Byte-scan equivalent of `str::split('/')` (avoids CBMC unwinding SWAR
/// `core::slice::memchr::memchr_aligned::runtime` and recursive `slice_error_fail`).
pub struct SplitSlash<'a> {
    bytes: &'a [u8],
    pos: usize,
    done: bool,
}

impl<'a> Iterator for SplitSlash<'a> {
    type Item = &'a str;
    fn next(&mut self) -> Option<&'a str> {
        if self.done {
            return None;
        }
        let start = self.pos;
        let mut i = start;
        while i < self.bytes.len() && self.bytes[i] != b'/' {
            i += 1;
        }
        if i == self.bytes.len() {
            self.done = true;
        } else {
            self.pos = i + 1;
        }
        // SAFETY: splitting valid UTF-8 on ASCII byte b'/' preserves UTF-8 boundaries.
        Some(unsafe { core::str::from_utf8_unchecked(&self.bytes[start..i]) })
    }
}

pub fn split_slash(s: &str) -> SplitSlash<'_> {
    SplitSlash { bytes: s.as_bytes(), pos: 0, done: false }
}

/// Simple byte-by-byte UTF-8 validation for ASCII/invalid-UTF-8 paths (avoids
/// CBMC unwinding `core::str::validations::run_utf8_validation`).
pub fn utf8_str(bytes: &[u8]) -> Result<&str, ()> {
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x80 {
            i += 1;
        } else if (0xC2..=0xDF).contains(&b) && i + 1 < bytes.len() && (0x80..=0xBF).contains(&bytes[i + 1]) {
            i += 2;
        } else {
            return Err(());
        }
    }
    // SAFETY: validated above as ASCII / 2-byte UTF-8.
    Ok(unsafe { core::str::from_utf8_unchecked(bytes) })
}

pub struct VfsIpcRequest {
    pub op: u16,
    pub fd: u64,
    pub remote_id: u64,
    pub arg0: u64,
    pub path_len: u32,
    pub path: [u8; 32],
    pub payload_len: u32,
    pub payload: [u8; 48],
}

impl Default for VfsIpcRequest {
    fn default() -> Self {
        Self {
            op: 0,
            fd: 0,
            remote_id: 0,
            arg0: 0,
            path_len: 0,
            path: [0; 32],
            payload_len: 0,
            payload: [0; 48],
        }
    }
}
