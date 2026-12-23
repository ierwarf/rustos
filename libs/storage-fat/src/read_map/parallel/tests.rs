use super::*;
use crate::tests::format_disk;
use std::sync::{Mutex, mpsc};
use std::time::Duration;
use storage_core::{
    MemBlockDevice,
    fs::{FsOpenOptions, FsVolume},
};

#[derive(Clone)]
struct Disk {
    media: Arc<Mutex<MemBlockDevice>>,
    entered: mpsc::Sender<mpsc::Sender<()>>,
    private: bool,
    proof: u64,
}

impl BlockDevice for Disk {
    fn logical_block_size(&self) -> usize {
        512
    }
    fn block_count(&self) -> u64 {
        self.media.lock().unwrap().block_count()
    }
    fn read_blocks(&mut self, lba: u64, bytes: &mut [u8]) -> IoResult<()> {
        if self.private {
            let (tx, rx) = mpsc::channel();
            self.entered.send(tx).unwrap();
            rx.recv_timeout(Duration::from_secs(5))
                .expect("device lock held across read");
        }
        self.media.lock().unwrap().read_blocks(lba, bytes)
    }
    fn write_blocks(&mut self, lba: u64, bytes: &[u8]) -> IoResult<()> {
        assert!(!self.private);
        self.media.lock().unwrap().write_blocks(lba, bytes)
    }
    fn independent_reader(&self) -> Option<Box<dyn BlockDevice>> {
        Some(Box::new(Self {
            private: true,
            ..self.clone()
        }))
    }
    fn read_cache_proof(&mut self) -> IoResult<Option<u64>> {
        Ok(Some(self.proof))
    }
}

fn volume() -> (FatVolume<Disk>, mpsc::Receiver<mpsc::Sender<()>>) {
    let (entered, gates) = mpsc::channel();
    let disk = Disk {
        media: Arc::new(Mutex::new(format_disk(512, 16384, 9))),
        entered,
        private: false,
        proof: 1,
    };
    let vol = FatVolume::new(disk).unwrap();
    vol.configure_clean_cache(None, false);
    vol.open_prepare(
        "a",
        FsOpenOptions {
            create: true,
            write: true,
            ..Default::default()
        },
    )
    .unwrap();
    vol.write_at("a", 0, &[0x31; 8192]).unwrap();
    vol.flush().unwrap();
    (vol, gates)
}

#[test]
fn independent_reads_enter_media_before_either_completes() {
    let (vol, gates) = volume();
    let map = vol.plan_read("a", 65536).unwrap();
    std::thread::scope(|scope| {
        for offset in [0, 4096] {
            let (vol, map) = (&vol, &map);
            scope.spawn(move || {
                let mut out = [0; 4096];
                assert_eq!(vol.read_mapped_at(map, offset, &mut out), Ok(4096));
                assert_eq!(out, [0x31; 4096]);
            });
        }
        let first = gates.recv_timeout(Duration::from_secs(2)).unwrap();
        let second = gates.recv_timeout(Duration::from_secs(2)).unwrap();
        first.send(()).unwrap();
        second.send(()).unwrap();
    });
}

#[test]
fn stale_read_never_publishes_or_bypasses_dirty_data() {
    let (vol, gates) = volume();
    for change_proof in [true, false] {
        let map = vol.plan_read("a", 65536).unwrap();
        let writer = vol.plan_write_map("a", 65536).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut out = [0xcc; 4096];
                assert_eq!(
                    vol.read_mapped_at(&map, 0, &mut out),
                    Err(RangeError::Stale)
                );
                assert_eq!(out, [0xcc; 4096]);
            });
            let release = gates.recv_timeout(Duration::from_secs(2)).unwrap();
            if change_proof {
                vol.device.lock().device.proof += 1;
            } else {
                assert_eq!(vol.write_mapped_at(&writer, 0, &[0x55; 4096]), Ok(4096));
            }
            release.send(()).unwrap();
        });
    }
    let map = vol.plan_read("a", 65536).unwrap();
    let mut out = [0; 4096];
    let read = vol.read_mapped_at_tracked(&map, 0, &mut out).unwrap();
    assert_eq!(read.proof_serial, None);
    assert_eq!(out, [0x55; 4096]);
    assert!(gates.try_recv().is_err());
}
