// Items the lane_r3 sources reach through `super::`. Included once per variant.
// `path_normalize` reaches vfsd's errno constants (mirror rows pin the values).
pub const EINVAL: i32 = 22;
pub const ENAMETOOLONG: i32 = 36;

// `svc_storage_file_io` (libs/storage-core/src/file_io.rs) reaches the storage
// crate's error and block-device vocabulary through `super::`. The pipeline
// never calls `FileReadMap::read_at`; a mirror row in `svc_pipeline.tsv` pins
// the enum so a changed error set fails the build.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageError {
    Interrupted,
    WouldBlock,
    UnexpectedEof,
    WriteZero,
    InvalidInput,
    Timeout,
    DeviceFault,
    NotPresent,
    Unsupported,
}
pub type IoResult<T> = core::result::Result<T, StorageError>;
pub trait BlockDevice {
    fn logical_block_size(&self) -> usize;
    fn block_count(&self) -> u64;
    fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> IoResult<()>;
}
