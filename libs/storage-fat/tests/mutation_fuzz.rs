//! Mutation fuzz over a formatted FAT image: corrupted boot sector, FATs and
//! directory clusters must produce errors, never a panic or an endless walk.
//! `FUZZ_ITERS` raises the per-geometry iteration count for longer runs.
use fatfs::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use storage_core::{BlockDevice, IoResult, MemBlockDevice};
use storage_fat::{FatDisk, FatNodeKind, FatVolume};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[derive(Clone)]
struct Shared(Arc<Mutex<MemBlockDevice>>);
impl BlockDevice for Shared {
    fn logical_block_size(&self) -> usize {
        self.0.lock().unwrap().logical_block_size()
    }
    fn block_count(&self) -> u64 {
        self.0.lock().unwrap().block_count()
    }
    fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> IoResult<()> {
        self.0.lock().unwrap().read_blocks(lba, out)
    }
    fn write_blocks(&mut self, lba: u64, input: &[u8]) -> IoResult<()> {
        self.0.lock().unwrap().write_blocks(lba, input)
    }
}

fn base_image(bs: usize, blocks: u64) -> Vec<u8> {
    let dev = Shared(Arc::new(Mutex::new(MemBlockDevice::new_zeroed(bs, blocks))));
    let mut f = FatDisk::new(dev.clone()).unwrap();
    fatfs::format_volume(
        &mut f,
        fatfs::FormatVolumeOptions::new()
            .bytes_per_sector(bs as u16)
            .volume_id(7),
    )
    .unwrap();
    f.flush().unwrap();
    drop(f);
    let vol = FatVolume::new(dev.clone()).unwrap();
    for d in ["a", "a/b", "a/b/c", "long directory name here"] {
        vol.create_dir(d).unwrap();
    }
    let mut vol = vol;
    for (i, p) in [
        "a/f1.txt",
        "a/b/f2.bin",
        "a/b/c/A Very Long File Name.dat",
        "root.txt",
        "long directory name here/x.y",
    ]
    .iter()
    .enumerate()
    {
        let mut f = vol.create_file(p).unwrap();
        f.write_all(&vec![i as u8 + 1; 3000 + i * 9000]).unwrap();
        f.flush().unwrap();
    }
    vol.unmount().unwrap();
    let bytes = dev.0.lock().unwrap().as_bytes().to_vec();
    bytes
}

fn walk(vol: &FatVolume<MemBlockDevice>, path: &str, depth: usize, budget: &mut usize) {
    if depth > 6 || *budget == 0 {
        return;
    }
    *budget -= 1;
    let Ok(entries) = vol.read_dir(path) else {
        return;
    };
    for e in entries.iter().take(64) {
        let child = if path.is_empty() {
            e.name.clone()
        } else {
            format!("{path}/{}", e.name)
        };
        let _ = vol.metadata(&child);
        match e.kind {
            FatNodeKind::Directory => walk(vol, &child, depth + 1, budget),
            _ => {
                let _ = vol.read_file_to_vec(&child);
                let mut buf = [0u8; 700];
                let _ = vol.read_file_range_into(&child, 1234, &mut buf);
                let _ = vol.read_file_into(&child, &mut buf);
            }
        }
    }
}

fn exercise(image: Vec<u8>, bs: usize, seed: u64) {
    let mut rng = Rng(seed | 1);
    let dev = MemBlockDevice::from_bytes(bs, image).unwrap();
    let Ok(mut vol) = FatVolume::new(dev) else {
        return;
    };
    let mut budget = 200;
    walk(&vol, "", 0, &mut budget);
    let _ = vol.create_dir("fz");
    if let Ok(mut f) = vol.create_file("fz/new.txt") {
        let _ = f.write_all(&vec![9u8; 5000 + rng.below(20000)]);
        let _ = f.flush();
    }
    let _ = vol.rename("fz/new.txt", "fz/renamed with long name.txt");
    let _ = vol.remove_file("fz/renamed with long name.txt");
    let _ = vol.remove_dir("fz");
    let _ = vol.remove_file("a/f1.txt");
    let _ = vol.rename("a", "zz");
    let _ = vol.unmount();
}

#[test]
fn mutation_fuzz() {
    let iters: u64 = std::env::var("FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1500);
    let mut failures = Vec::new();
    for (bs, blocks) in [(512usize, 16384u64), (4096, 2048)] {
        let base = base_image(bs, blocks);
        // Metadata lives near the front: reserved sectors, FATs, root and early clusters.
        let hot = (base.len()).min(1 << 20);
        for seed in 1..=iters {
            let mut rng = Rng(seed.wrapping_mul(0x9e3779b97f4a7c15) | 1);
            let mut img = base.clone();
            for _ in 0..(1 + rng.below(24)) {
                let pos = if rng.below(4) == 0 {
                    rng.below(img.len())
                } else {
                    rng.below(hot)
                };
                match rng.below(3) {
                    0 => img[pos] = rng.next() as u8,
                    1 => img[pos] ^= 1 << rng.below(8),
                    _ => {
                        let n = (1 + rng.below(32)).min(img.len() - pos);
                        for b in &mut img[pos..pos + n] {
                            *b = 0xff;
                        }
                    }
                }
            }
            let (tx, rx) = mpsc::channel();
            let handle = std::thread::spawn(move || {
                let r = catch_unwind(AssertUnwindSafe(|| exercise(img, bs, seed)));
                let _ = tx.send(r.is_ok());
            });
            match rx.recv_timeout(Duration::from_secs(20)) {
                Ok(true) => {
                    let _ = handle.join();
                }
                Ok(false) => failures.push(format!("PANIC bs={bs} seed={seed}")),
                Err(_) => {
                    failures.push(format!("HANG bs={bs} seed={seed}"));
                    break;
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
