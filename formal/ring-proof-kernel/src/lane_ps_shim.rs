// Items the lane_ps sources reach through `super::`. Included once per variant.
// TEST-HARNESS: shared shim used by the shuttle variant of ps_resource_wait_table.
#[allow(dead_code)]
#[repr(align(64))]
#[derive(Debug, Default)]
pub struct CachePadded<T>(T);

impl<T> CachePadded<T> {
    pub const fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T> core::ops::Deref for CachePadded<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}
