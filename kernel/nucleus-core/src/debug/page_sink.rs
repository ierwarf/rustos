//! Owner: normal debugcon sink; never the lock-free panic writer.
//! Boundary: one kernel-image page, snapshotted synchronously by the VMM.
//! Lifecycle: probe on BSP -> copy bounded bytes -> OUT -> reuse after return.
//! Concurrency: DEBUG_LOCK serializes records; the private page loan is nonblocking.
//! Failure: absent extension or unrepresentable PFN uses the legacy byte port.
//! Forbidden: guest pointers in records, deferred page reads, user page loans.
//! Evidence: byte framing tests and negotiated Cloud Hypervisor KVM boots.

#[cfg(all(rustos_boot_image, not(test)))]
use spin::Mutex;

pub(super) const CAPACITY: usize = 4096 - size_of::<u32>();

#[cfg(any(test, rustos_boot_image))]
#[repr(C, align(4096))]
struct Page {
    len: u32,
    payload: [u8; CAPACITY],
}

#[cfg(any(test, rustos_boot_image))]
impl Page {
    const EMPTY: Self = Self { len: 0, payload: [0; CAPACITY] };

    fn fill(&mut self, bytes: &[u8]) -> bool {
        let Some(dst) = self.payload.get_mut(..bytes.len()) else { return false };
        dst.copy_from_slice(bytes);
        self.len = bytes.len() as u32;
        true
    }
}

#[cfg(all(rustos_boot_image, not(test)))]
const DOORBELL: u16 = super::DEBUGCON_PORT + 1;
#[cfg(all(rustos_boot_image, not(test)))]
static SINK: Mutex<(Page, Option<u32>)> = Mutex::new((Page::EMPTY, None));

#[cfg(all(rustos_boot_image, not(test)))]
pub(super) fn probe(physical: fn(u64) -> u64) {
    if core::arch::x86_64::__cpuid(1).ecx & (1 << 31) == 0 {
        return;
    }
    let signature: u32;
    // SAFETY: a read-only probe of the virtual debug extension, BSP only.
    unsafe {
        core::arch::asm!("in eax, dx", in("dx") DOORBELL, out("eax") signature,
            options(nostack, preserves_flags));
    }
    if signature != u32::from_le_bytes(*b"RDB1") {
        return;
    }
    let mut sink = SINK.lock();
    let addr = physical(core::ptr::addr_of!(sink.0) as u64);
    if addr != 0 && addr & 4095 == 0 {
        sink.1 = u32::try_from(addr >> 12).ok();
    }
}

#[cfg(all(rustos_boot_image, not(test)))]
pub(super) fn send(bytes: &[u8]) -> bool {
    let Some(mut sink) = SINK.try_lock() else { return false };
    let Some(pfn) = sink.1 else { return false };
    if !sink.0.fill(bytes) { return false; }
    // SAFETY: only our aligned, permanent kernel-image page is exposed. The
    // instruction has a compiler memory clobber and x86 OUT orders prior WB
    // stores. RDB1 consumes a snapshot before the vCPU resumes; no late DMA.
    unsafe {
        core::arch::asm!("out dx, eax", in("dx") DOORBELL, in("eax") pfn,
            options(nostack, preserves_flags));
    }
    true
}

#[test]
fn page_reuse_never_exposes_a_stale_suffix_or_partial_record() {
    assert_eq!(size_of::<Page>(), 4096);
    assert_eq!(core::mem::offset_of!(Page, payload), 4);
    let mut page = Page::EMPTY;
    assert!(page.fill(&[0xff; CAPACITY]));
    assert_eq!(page.len as usize, CAPACITY);
    assert!(page.fill(b"short\n"));
    assert!(!page.fill(&[0; CAPACITY + 1]));
    assert_eq!(&page.payload[..page.len as usize], b"short\n");
}
