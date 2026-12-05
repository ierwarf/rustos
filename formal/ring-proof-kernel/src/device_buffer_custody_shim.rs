pub const DVM_APP_BUFFER_APERTURE_BYTES: u64 = 4096;
pub struct TeardownGate;
impl TeardownGate {
    pub const fn new() -> Self { Self }
    pub fn epoch(&self) -> u64 { 0 }
    pub fn arm_waiter(&self, _: u64, _: impl Fn(u64) -> bool) -> bool { true }
    pub fn disarm_waiter(&self, _: u64) {}
    pub fn notify_owner_revoked(&self, _: impl Fn(u64)) {}
    pub fn publish(&self, _: impl Fn(u64)) {}
}
pub mod multitask {
    pub fn is_user_task_alive(_: u64) -> bool { true }
    pub fn wake_task(_: u64) -> bool { true }
}
pub mod kmem_charge {
    pub enum Class { DeviceBuffer }
    pub fn uncharge(_: Class, _: usize, _: u64) {}
    pub fn try_charge(_: Class, _: usize, _: u64) -> bool { true }
}
