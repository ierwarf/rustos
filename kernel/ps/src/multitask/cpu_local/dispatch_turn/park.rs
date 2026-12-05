//! Publishing-side transfer of the original preemption owner into the RSP bank.
//!
//! The caller is the IRQ-excluded Publishing producer and must end this mutable
//! borrow before publishing Awaiting-RSP to the assembly consumer.
pub fn park<P>(parked: &mut Option<P>, preemption: &mut Option<P>) {
    assert!(parked.is_none(), "CPU overwrote parked preemption custody");
    *parked = preemption.take();
}
