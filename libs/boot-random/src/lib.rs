#![no_std]

use core::mem::swap;
use core::sync::atomic::{AtomicBool, Ordering};

use boot_protocol::{BootInfo, rng_seed_usable};
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};
use spin::Mutex;

const RNG_SHARD_COUNT: usize = 16;

#[repr(align(64))]
struct RngShard(Mutex<Option<ChaCha20Rng>>);

impl RngShard {
    const fn empty() -> Self {
        Self(Mutex::new(None))
    }
}

pub struct Random {
    rng: ChaCha20Rng,
}

/// Per-shard independent CSPRNG streams seeded once from the boot entropy
/// seed so concurrent CPUs never contend on a single global `RNG_MASTER`.
static RNG_SHARDS: [RngShard; RNG_SHARD_COUNT] = [const { RngShard::empty() }; RNG_SHARD_COUNT];
static RNG_INITIALIZED: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "deterministic-test-seed")]
static TEST_INIT_LOCK: Mutex<()> = Mutex::new(());

#[must_use]
pub fn init(boot_info: &BootInfo) -> bool {
    if !rng_seed_usable(boot_info.rng_seed) {
        return false;
    }
    if RNG_INITIALIZED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    seed_shards_from_master(boot_info.rng_seed);
    true
}

fn seed_shards_from_master(seed: [u8; 32]) {
    let mut master = ChaCha20Rng::from_seed(seed);
    for shard in &RNG_SHARDS {
        let child_seed = derive_child_seed(&mut master);
        *shard.0.lock() = Some(ChaCha20Rng::from_seed(child_seed));
    }
}

#[cfg(feature = "deterministic-test-seed")]
fn ensure_deterministic_test_seed() {
    if RNG_INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    let _guard = TEST_INIT_LOCK.lock();
    if RNG_INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    seed_shards_from_master([
        0x52, 0x75, 0x73, 0x74, 0x4f, 0x53, 0x2d, 0x74, 0x65, 0x73, 0x74, 0x2d, 0x6f, 0x6e, 0x6c,
        0x79, 0x2d, 0x43, 0x53, 0x50, 0x52, 0x4e, 0x47, 0x2d, 0x73, 0x65, 0x65, 0x64, 0x2d, 0x76,
        0x31, 0x21,
    ]);
    RNG_INITIALIZED.store(true, Ordering::Release);
}

#[inline]
fn current_shard_index() -> usize {
    #[cfg(all(target_arch = "x86_64", rustos_boot_image))]
    {
        let mut aux = 0_u32;
        // SAFETY: `RDTSCP` is architecturally admitted on RustOS boot CPUs
        // (same contract as `kcov.rs` and `lockdep::cpu_identity`); `aux` is
        // the kernel-owned CPU token, masked to `RNG_SHARD_COUNT - 1`.
        let _ = unsafe { core::arch::x86_64::__rdtscp(&mut aux) };
        (aux as usize) & (RNG_SHARD_COUNT - 1)
    }
    #[cfg(not(all(target_arch = "x86_64", rustos_boot_image)))]
    {
        static NEXT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
        NEXT.fetch_add(1, Ordering::Relaxed) & (RNG_SHARD_COUNT - 1)
    }
}

/// Fills `dest` directly from the calling CPU's CSPRNG shard without paying
/// for a per-call child `ChaCha20Rng::from_seed` key schedule.
pub fn fill_bytes(dest: &mut [u8]) {
    with_rng_shard(|rng| rng.fill_bytes(dest));
}

impl Random {
    pub fn new() -> Self {
        let seed = with_rng_shard(derive_child_seed);
        Self {
            rng: ChaCha20Rng::from_seed(seed),
        }
    }

    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.rng.fill_bytes(dest);
    }

    fn uniform_below(&mut self, upper: u64) -> u64 {
        let zone = u64::MAX - (u64::MAX % upper);
        loop {
            let value = self.rng.next_u64();
            if value < zone {
                return value % upper;
            }
        }
    }

    // min <= value < max
    pub fn randint(&mut self, mut min: i64, mut max: i64) -> i64 {
        if min == max {
            return min;
        } else if min > max {
            swap(&mut min, &mut max);
        }

        let span = (max as i128 - min as i128) as u64;
        let offset = self.uniform_below(span) as i128;

        (min as i128 + offset) as i64
    }
}

fn with_rng_shard<R>(f: impl FnOnce(&mut ChaCha20Rng) -> R) -> R {
    #[cfg(feature = "deterministic-test-seed")]
    ensure_deterministic_test_seed();
    let shard = &RNG_SHARDS[current_shard_index()];
    #[cfg(rustos_boot_image)]
    {
        // Keep shard draws IRQ-off so a timer switch on the local CPU cannot
        // preempt a shard holder and spin an interrupting caller on that CPU.
        x86_64::instructions::interrupts::without_interrupts(|| {
            let mut guard = shard.0.lock();
            f(guard
                .as_mut()
                .expect("CSPRNG used before one-time boot entropy initialization"))
        })
    }
    #[cfg(not(rustos_boot_image))]
    {
        let mut guard = shard.0.lock();
        f(guard
            .as_mut()
            .expect("CSPRNG used before one-time boot entropy initialization"))
    }
}

fn derive_child_seed(master: &mut ChaCha20Rng) -> [u8; 32] {
    let mut seed = [0_u8; 32];
    master.fill_bytes(&mut seed);
    seed
}

impl Default for Random {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_streams_are_derived_from_private_master_output() {
        let mut master = ChaCha20Rng::from_seed([0x5a; 32]);
        let first = derive_child_seed(&mut master);
        let second = derive_child_seed(&mut master);
        assert_ne!(first, [0; 32]);
        assert_ne!(second, [0; 32]);
        assert_ne!(first, second);
    }

    #[test]
    fn sharded_fill_bytes_produces_independent_output() {
        seed_shards_from_master([0xa5; 32]);
        RNG_INITIALIZED.store(true, Ordering::Release);
        let mut a = [0_u8; 16];
        let mut b = [0_u8; 16];
        fill_bytes(&mut a);
        fill_bytes(&mut b);
        assert_ne!(a, [0; 16]);
        assert_ne!(b, [0; 16]);
        assert_ne!(a, b);
    }
}
