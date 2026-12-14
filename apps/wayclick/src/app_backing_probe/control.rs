// CPU-only publication words for the G0 backing witness. The DVM side lives
// in rustos-dvm-app-backing.{c,h}; the GPU never maps this second page.
use core::sync::atomic::{AtomicU32, Ordering};

pub(super) const SOURCE_READY: u32 = 0x5253_4701;
pub(super) const DESTINATION_READY: u32 = 0x5253_4702;
pub(super) const COPY_COMPLETE: u32 = 0x5253_4703;

pub(super) fn publish_ready(source: &AtomicU32, destination: &AtomicU32) {
    source.store(SOURCE_READY, Ordering::Release);
    destination.store(DESTINATION_READY, Ordering::Release);
}

pub(super) fn observe_destination(destination: &AtomicU32) -> u32 {
    destination.load(Ordering::Acquire)
}
