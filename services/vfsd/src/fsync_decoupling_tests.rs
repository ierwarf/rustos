//! Evidence that a device barrier served by a reply lane neither stalls an
//! unrelated request nor weakens what an acknowledged fsync means.
//!
//! The scenarios use the production pieces: a real FAT volume over a device
//! whose barrier can be held open, a real tmpfs volume (another namespace and
//! volume), and the `ReplyLane` slot protocol the fsync lane runs on.

extern crate std;

use alloc::string::ToString;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::vec::Vec;

use storage_core::fs::{FsOpenOptions, FsTimestamp, FsVolume};
use storage_core::{BlockDevice, IoResult, MemBlockDevice};
use storage_fat::{FatDisk, FatVolume, FnPark};

use crate::mount_table::MountTable;
use crate::reply_lane::ReplyLane;

/// A block device whose `flush` (the barrier) blocks until released and records
/// how many writes had reached the device when the barrier was issued.
struct Probe {
    writes: AtomicUsize,
    writes_at_barrier: AtomicUsize,
    barriers: AtomicUsize,
    barrier_entered: AtomicBool,
    release: AtomicBool,
    fail_barrier: AtomicBool,
}

struct GatedDevice {
    inner: MemBlockDevice,
    probe: Arc<Probe>,
}

impl BlockDevice for GatedDevice {
    fn logical_block_size(&self) -> usize {
        self.inner.logical_block_size()
    }
    fn block_count(&self) -> u64 {
        self.inner.block_count()
    }
    fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> IoResult<()> {
        self.inner.read_blocks(lba, out)
    }
    fn write_blocks(&mut self, lba: u64, input: &[u8]) -> IoResult<()> {
        self.probe.writes.fetch_add(1, Ordering::SeqCst);
        self.inner.write_blocks(lba, input)
    }
    fn flush(&mut self) -> IoResult<()> {
        self.probe
            .writes_at_barrier
            .store(self.probe.writes.load(Ordering::SeqCst), Ordering::SeqCst);
        self.probe.barrier_entered.store(true, Ordering::SeqCst);
        while !self.probe.release.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        if self.probe.fail_barrier.load(Ordering::SeqCst) {
            return Err(storage_core::StorageError::DeviceFault);
        }
        self.probe.barriers.fetch_add(1, Ordering::SeqCst);
        self.inner.flush()
    }
}

fn gated_fat() -> (Arc<dyn FsVolume>, Arc<Probe>) {
    let mut disk = FatDisk::new(MemBlockDevice::new_zeroed(512, 8192)).expect("fat disk");
    fatfs::format_volume(&mut disk, fatfs::FormatVolumeOptions::new()).expect("format");
    let probe = Arc::new(Probe {
        writes: AtomicUsize::new(0),
        writes_at_barrier: AtomicUsize::new(0),
        barriers: AtomicUsize::new(0),
        barrier_entered: AtomicBool::new(false),
        release: AtomicBool::new(false),
        fail_barrier: AtomicBool::new(false),
    });
    let volume = FatVolume::new_with_park(
        GatedDevice { inner: disk.into_inner(), probe: probe.clone() },
        FnPark::SPIN,
    )
    .expect("mount");
    (Arc::new(volume), probe)
}

fn write_file(volume: &dyn FsVolume, path: &str, bytes: &[u8]) {
    volume
        .open_prepare(
            path,
            FsOpenOptions { create: true, create_new: true, truncate: false, write: true, append: false },
        )
        .expect("create");
    assert_eq!(volume.write_at(path, 0, bytes).expect("write").0, bytes.len());
}

struct Barrier {
    volume: Arc<dyn FsVolume>,
    events: Arc<Mutex<Vec<&'static str>>>,
}

/// A worker thread running the fsync lane's job body: flush, then reply.
fn spawn_worker(
    lane: Arc<ReplyLane<Barrier, (), 4>>,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            let Some(claim) = lane.claim_or_wait(|word, seen| {
                if word.load(Ordering::Acquire) == seen {
                    std::thread::yield_now();
                }
            }) else {
                continue;
            };
            claim.job.volume.flush().expect("barrier");
            claim.job.events.lock().unwrap().push("flush-returned");
            claim.job.events.lock().unwrap().push("reply");
        }
    })
}

#[test]
fn an_unrelated_namespace_proceeds_while_a_barrier_is_held_open_and_the_reply_follows_the_flush() {
    let (fat, probe) = gated_fat();
    write_file(&*fat, "journal.bin", &[0xA5; 64 * 1024]);

    // A different volume and namespace: the boot tmpfs mounts.
    let mut table = MountTable::new();
    table.mount_tmpfs_defaults(|| FsTimestamp::default(), None).unwrap();
    let (entry, rel) = table.resolve("/tmp/sentinel").unwrap();
    let tmp = entry.volume.clone();
    let rel = rel.to_string();
    write_file(&*tmp, &rel, b"warm");

    let lane: Arc<ReplyLane<Barrier, (), 4>> = Arc::new(ReplyLane::new());
    let events = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let worker = spawn_worker(lane.clone(), stop.clone());

    // The receive owner admits the fsync and moves on.
    assert!(lane.submit(Barrier { volume: fat.clone(), events: events.clone() }).is_ok());
    while !probe.barrier_entered.load(Ordering::SeqCst) {
        std::thread::yield_now();
    }

    // The barrier is in flight and held open. Requests to the other volume are
    // served at once, and nothing has been acknowledged.
    for round in 0..64 {
        assert_eq!(tmp.metadata(&rel).expect("warm open").len, 4, "round {round}");
        let mut buf = [0_u8; 4];
        assert_eq!(tmp.read_at(&rel, 0, &mut buf).unwrap(), 4);
    }
    tmp.mkdir("made-during-fsync").expect("namespace mutation proceeds");
    events.lock().unwrap().push("unrelated-done");
    assert_eq!(probe.barriers.load(Ordering::SeqCst), 0, "the barrier has not returned");
    assert!(
        !events.lock().unwrap().contains(&"reply"),
        "no acknowledgement may precede the device barrier"
    );

    probe.release.store(true, Ordering::SeqCst);
    while !events.lock().unwrap().contains(&"reply") {
        std::thread::yield_now();
    }
    stop.store(true, Ordering::Release);
    worker.join().unwrap();
    assert_eq!(
        *events.lock().unwrap(),
        ["unrelated-done", "flush-returned", "reply"],
        "unrelated work completed first; the reply followed the flush"
    );
    assert!(probe.barriers.load(Ordering::SeqCst) >= 1);
}

#[test]
fn the_barrier_covers_every_write_that_completed_before_the_fsync_was_admitted() {
    let (fat, probe) = gated_fat();
    probe.release.store(true, Ordering::SeqCst);
    let body: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
    write_file(&*fat, "data.bin", &body);
    // A write completed (its reply was sent) before the fsync request; it may
    // still sit in the volume's write-back cache, not yet on the device.
    let before = probe.writes.load(Ordering::SeqCst);

    let lane: Arc<ReplyLane<Barrier, (), 4>> = Arc::new(ReplyLane::new());
    let events = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let worker = spawn_worker(lane.clone(), stop.clone());
    assert!(lane.submit(Barrier { volume: fat.clone(), events: events.clone() }).is_ok());
    while !events.lock().unwrap().contains(&"reply") {
        std::thread::yield_now();
    }
    stop.store(true, Ordering::Release);
    worker.join().unwrap();

    let at_barrier = probe.writes_at_barrier.load(Ordering::SeqCst);
    assert!(at_barrier > before, "the volume's pending writes reached the device before the barrier");
    assert_eq!(
        at_barrier,
        probe.writes.load(Ordering::SeqCst),
        "nothing is written after the barrier on behalf of the fsync"
    );
    let mut readback = alloc::vec![0_u8; body.len()];
    assert_eq!(fat.read_at("data.bin", 0, &mut readback).unwrap(), body.len());
    assert_eq!(readback, body);
}

#[test]
fn a_caller_that_died_before_the_reply_does_not_strand_the_lane() {
    // The reply capability of a dead or timed-out caller is retired; the lane
    // still finishes the barrier and must free its slot for the next fsync.
    let (fat, probe) = gated_fat();
    probe.release.store(true, Ordering::SeqCst);
    write_file(&*fat, "x", b"x");
    let lane: ReplyLane<Barrier, (), 1> = ReplyLane::new();
    let events = Arc::new(Mutex::new(Vec::new()));
    for round in 0..3 {
        assert!(
            lane.submit(Barrier { volume: fat.clone(), events: events.clone() }).is_ok(),
            "slot {round} was released by its predecessor"
        );
        let claim = lane.claim().expect("admitted");
        claim.job.volume.flush().expect("barrier still completes");
        // `CallerGone`: nothing to deliver. Dropping the claim frees the slot.
        drop(claim);
    }
    assert!(probe.barriers.load(Ordering::SeqCst) >= 3);
}

#[test]
fn a_barrier_that_fails_is_reported_as_an_error_never_as_success() {
    let (fat, probe) = gated_fat();
    probe.release.store(true, Ordering::SeqCst);
    probe.fail_barrier.store(true, Ordering::SeqCst);
    write_file(&*fat, "x", b"x");
    let lane: ReplyLane<Barrier, (), 1> = ReplyLane::new();
    assert!(lane.submit(Barrier { volume: fat, events: Arc::default() }).is_ok());
    let claim = lane.claim().unwrap();
    // The status the lane would put in the reply.
    let status = claim.job.volume.flush().err().map_or(0, crate::map_fs_error);
    assert_ne!(status, 0, "a failed barrier must not acknowledge the fsync");
}

#[test]
fn same_volume_fat_opens_and_metadata_proceed_while_decoupled_barrier_is_held_open() {
    let mut disk = FatDisk::new(MemBlockDevice::new_zeroed(512, 8192)).expect("fat disk");
    fatfs::format_volume(&mut disk, fatfs::FormatVolumeOptions::new()).expect("format");
    let barrier_entered = Arc::new(AtomicBool::new(false));
    let release_barrier = Arc::new(AtomicBool::new(false));
    let barriers_done = Arc::new(AtomicUsize::new(0));
    let barrier: storage_fat::BarrierFn = {
        let (entered, release, done) =
            (barrier_entered.clone(), release_barrier.clone(), barriers_done.clone());
        Arc::new(move || {
            entered.store(true, Ordering::SeqCst);
            while !release.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            done.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    };
    let volume: Arc<dyn FsVolume> = Arc::new(
        FatVolume::new_with_park(disk.into_inner(), FnPark::SPIN)
            .expect("mount")
            .with_barrier(Some(barrier)),
    );
    write_file(&*volume, "sentinel", b"ok");
    write_file(&*volume, "writer", &[0x5A; 64 * 1024]);

    let lane: Arc<ReplyLane<Barrier, (), 4>> = Arc::new(ReplyLane::new());
    let events = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let worker = spawn_worker(lane.clone(), stop.clone());

    assert!(lane.submit(Barrier { volume: volume.clone(), events: events.clone() }).is_ok());
    while !barrier_entered.load(Ordering::SeqCst) {
        std::thread::yield_now();
    }
    // Same-volume FAT metadata lookups and cached opens must NOT block on the
    // held media barrier.
    for round in 0..32 {
        assert_eq!(volume.metadata("sentinel").expect("same-volume stat").len, 2, "round {round}");
        let mut buf = [0_u8; 2];
        assert_eq!(volume.read_at("sentinel", 0, &mut buf).expect("same-volume read"), 2);
        assert_eq!(&buf, b"ok");
    }
    events.lock().unwrap().push("same-volume-open-done");
    assert_eq!(barriers_done.load(Ordering::SeqCst), 0);
    assert!(!events.lock().unwrap().contains(&"reply"));

    release_barrier.store(true, Ordering::SeqCst);
    while !events.lock().unwrap().contains(&"reply") {
        std::thread::yield_now();
    }
    stop.store(true, Ordering::Release);
    worker.join().unwrap();
    assert_eq!(
        *events.lock().unwrap(),
        ["same-volume-open-done", "flush-returned", "reply"]
    );
    assert_eq!(barriers_done.load(Ordering::SeqCst), 1);
}

#[test]
fn first_use_start_and_concurrent_fsync_admissions_deliver_every_reply_after_flush() {
    let (fat, probe) = gated_fat();
    probe.release.store(true, Ordering::SeqCst);
    write_file(&*fat, "a.bin", &[0x11; 8 * 1024]);
    let lane: Arc<ReplyLane<Barrier, (), 4>> = Arc::new(ReplyLane::new());
    let events = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let w1 = spawn_worker(lane.clone(), stop.clone());
    let w2 = spawn_worker(lane.clone(), stop.clone());

    const ROUNDS: usize = 8;
    let mut completed = 0usize;
    for _ in 0..ROUNDS {
        while lane
            .submit(Barrier { volume: fat.clone(), events: events.clone() })
            .is_err()
        {
            std::thread::yield_now();
        }
    }
    while completed < ROUNDS {
        completed = events.lock().unwrap().iter().filter(|&&e| e == "reply").count();
        if completed < ROUNDS {
            std::thread::yield_now();
        }
    }
    stop.store(true, Ordering::Release);
    w1.join().unwrap();
    w2.join().unwrap();
    let log = events.lock().unwrap();
    let flushes = log.iter().filter(|&&e| e == "flush-returned").count();
    let replies = log.iter().filter(|&&e| e == "reply").count();
    assert_eq!(flushes, ROUNDS);
    assert_eq!(replies, ROUNDS);
    assert!(probe.barriers.load(Ordering::SeqCst) >= ROUNDS);
}

#[test]
fn same_volume_fat_opens_and_metadata_proceed_while_decoupled_write_batch_is_held_open() {
    let mut disk = FatDisk::new(MemBlockDevice::new_zeroed(512, 8192)).expect("fat disk");
    fatfs::format_volume(&mut disk, fatfs::FormatVolumeOptions::new()).expect("format");
    let raw = disk.into_inner();
    let media = Arc::new(Mutex::new(raw.as_bytes().to_vec()));
    let wb_entered = Arc::new(AtomicBool::new(false));
    let release_wb = Arc::new(AtomicBool::new(false));
    let batches_done = Arc::new(AtomicUsize::new(0));
    let barriers_done = Arc::new(AtomicUsize::new(0));

    let write_batch: storage_fat::WriteBatchFn = {
        let (media, entered, release, done) =
            (media.clone(), wb_entered.clone(), release_wb.clone(), batches_done.clone());
        Arc::new(move |group| {
            let idx = done.load(Ordering::SeqCst);
            if idx == 0 {
                entered.store(true, Ordering::SeqCst);
                while !release.load(Ordering::SeqCst) {
                    std::thread::yield_now();
                }
            }
            let mut bytes = media.lock().unwrap();
            for run in group {
                let start = run.lba as usize * 512;
                bytes[start..start + run.bytes.len()].copy_from_slice(run.bytes);
            }
            done.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    };
    let barrier: storage_fat::BarrierFn = {
        let done = barriers_done.clone();
        Arc::new(move || {
            done.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    };

    let volume: Arc<dyn FsVolume> = Arc::new(
        FatVolume::new_with_park(raw, FnPark::SPIN)
            .expect("mount")
            .with_barrier(Some(barrier))
            .with_write_batch(Some((write_batch, 256 * 1024))),
    );
    write_file(&*volume, "sentinel", b"ok");
    write_file(&*volume, "writer", &[0x5A; 64 * 1024]);

    let lane: Arc<ReplyLane<Barrier, (), 4>> = Arc::new(ReplyLane::new());
    let events = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let worker = spawn_worker(lane.clone(), stop.clone());

    assert!(lane.submit(Barrier { volume: volume.clone(), events: events.clone() }).is_ok());
    while !wb_entered.load(Ordering::SeqCst) {
        std::thread::yield_now();
    }

    // Same-volume opens, metadata queries, and cache-hit reads MUST NOT block
    // while `write_batch_fn` is held open in IPC.
    for round in 0..32 {
        assert_eq!(volume.metadata("sentinel").expect("same-volume stat").len, 2, "round {round}");
        let mut buf = [0_u8; 2];
        assert_eq!(volume.read_at("sentinel", 0, &mut buf).expect("same-volume read"), 2);
        assert_eq!(&buf, b"ok");
    }
    // Overwrite `writer` while its earlier snapshot is still in flight.
    let newer = alloc::vec![0x7B_u8; 64 * 1024];
    assert_eq!(volume.write_at("writer", 0, &newer).expect("overwrite").0, newer.len());
    events.lock().unwrap().push("same-volume-open-and-write-done");
    assert_eq!(batches_done.load(Ordering::SeqCst), 0);
    assert_eq!(barriers_done.load(Ordering::SeqCst), 0);
    assert!(!events.lock().unwrap().contains(&"reply"));

    release_wb.store(true, Ordering::SeqCst);
    while !events.lock().unwrap().contains(&"reply") {
        std::thread::yield_now();
    }
    stop.store(true, Ordering::Release);
    worker.join().unwrap();
    assert_eq!(
        *events.lock().unwrap(),
        ["same-volume-open-and-write-done", "flush-returned", "reply"]
    );
    assert!(batches_done.load(Ordering::SeqCst) >= 1);
    assert_eq!(barriers_done.load(Ordering::SeqCst), 1);

    // Flush again and verify the newer overwrite survived onto backing media.
    volume.flush().expect("second flush");
    let remounted = FatVolume::new(
        MemBlockDevice::from_bytes(512, media.lock().unwrap().clone()).unwrap(),
    )
    .unwrap();
    let mut readback = alloc::vec![0_u8; newer.len()];
    assert_eq!(remounted.read_at("writer", 0, &mut readback).unwrap(), newer.len());
    assert_eq!(readback, newer);
}

#[test]
fn decoupled_write_batch_error_blocks_barrier_and_retries_cleanly() {
    let mut disk = FatDisk::new(MemBlockDevice::new_zeroed(512, 8192)).expect("fat disk");
    fatfs::format_volume(&mut disk, fatfs::FormatVolumeOptions::new()).expect("format");
    let raw = disk.into_inner();
    let media = Arc::new(Mutex::new(raw.as_bytes().to_vec()));
    let fail_next = Arc::new(AtomicBool::new(true));
    let barriers = Arc::new(AtomicUsize::new(0));

    let write_batch: storage_fat::WriteBatchFn = {
        let (media, fail_next) = (media.clone(), fail_next.clone());
        Arc::new(move |group| {
            if fail_next.swap(false, Ordering::SeqCst) {
                return Err(storage_core::WriteBatchError {
                    completed: 0,
                    error: storage_core::StorageError::DeviceFault,
                });
            }
            let mut bytes = media.lock().unwrap();
            for run in group {
                let start = run.lba as usize * 512;
                bytes[start..start + run.bytes.len()].copy_from_slice(run.bytes);
            }
            Ok(())
        })
    };
    let barrier: storage_fat::BarrierFn = {
        let barriers = barriers.clone();
        Arc::new(move || {
            barriers.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    };
    let volume: Arc<dyn FsVolume> = Arc::new(
        FatVolume::new_with_park(raw, FnPark::SPIN)
            .expect("mount")
            .with_barrier(Some(barrier))
            .with_write_batch(Some((write_batch, 256 * 1024))),
    );
    write_file(&*volume, "persist.bin", &[0x3C; 8 * 1024]);

    let status = volume.flush().err().map_or(0, crate::map_fs_error);
    assert_ne!(status, 0, "failed write_batch must not acknowledge fsync");
    assert_eq!(barriers.load(Ordering::SeqCst), 0, "barrier must not run after failed write_batch");

    // Dirty bytes are still readable and flushed cleanly on retry.
    let mut buf = alloc::vec![0_u8; 8 * 1024];
    assert_eq!(volume.read_at("persist.bin", 0, &mut buf).unwrap(), buf.len());
    assert!(buf.iter().all(|&b| b == 0x3C));

    volume.flush().expect("retry flush succeeds");
    assert_eq!(barriers.load(Ordering::SeqCst), 1);
    let remounted = FatVolume::new(
        MemBlockDevice::from_bytes(512, media.lock().unwrap().clone()).unwrap(),
    )
    .unwrap();
    let mut readback = alloc::vec![0_u8; 8 * 1024];
    assert_eq!(remounted.read_at("persist.bin", 0, &mut readback).unwrap(), readback.len());
    assert!(readback.iter().all(|&b| b == 0x3C));
}
