//! Real allocator over host memory; the backing cell tracks metadata accesses
//! across each complete allocator critical section under Loom.
macro_rules! variant {
    ($name:ident, $tool:ident, $cell:path, $run:path) => {
        mod $name {
            use $tool::sync::Arc;
            use $tool::thread;
            use core::alloc::{GlobalAlloc, Layout};
            use $cell as Cell;
            pub struct BootstrapHeap { pub base: usize, pub len: usize }
            pub mod syscall {
                #[repr(C)]
                pub struct KTimespec { pub tv_sec: i64, pub tv_nsec: i64 }
                pub unsafe fn futex_wait_private(_: *const u32, _: u32) -> i64 { super::thread::yield_now(); 0 }
                pub unsafe fn futex_wait_private_timeout(_: *const u32, _: u32, _: *const KTimespec) -> i64 { super::thread::yield_now(); 0 }
                pub unsafe fn futex_wake_private(_: *const u32, _: u32) -> i64 { 0 }
                pub fn sleep_millis(_: u64) { super::thread::yield_now(); }
                pub unsafe fn mmap_anonymous(_: usize) -> i64 { 0 }
            }
            pub struct TrackedBacking(Cell<[u64; 128]>);
            unsafe impl Sync for TrackedBacking {}
            impl TrackedBacking {
                fn new() -> Self { Self(Cell::new([0; 128])) }
                fn base(&self) -> usize { self.0.with(|p| p as usize) }
                fn with_mut<R>(&self, f: impl FnOnce() -> R) -> R {
                    self.0.with_mut(|_| f())
                }
            }
            include!(concat!(env!("OUT_DIR"), "/mods_", stringify!($tool), "_allocator_upper.rs"));
            struct Shared(allocator_upper::ReclaimingAllocator);
            // The inner allocator stays in the Arc and is accessed only through
            // its production lock, just like the process-global instance.
            unsafe impl Send for Shared {}
            unsafe impl Sync for Shared {}
            #[test]
            fn allocator_upper_lock_integration() { allocator_upper_mapped_concurrent(); }
            #[test]
            fn allocator_upper_mapped_concurrent() {
                $run(|| {
                    let a = Arc::new(Shared(allocator_upper::ReclaimingAllocator::new()));
                    unsafe { assert!(a.0.initialize(a.0.backing.base(), 1024)); }
                    let layout = Layout::from_size_align(32, 8).unwrap();
                    let b = a.clone();
                    let allocated = thread::spawn(move || unsafe {
                        b.0.allocate_with_growth(layout, |_| None) as usize
                    });
                    let first = unsafe { a.0.allocate_with_growth(layout, |_| None) };
                    let second = allocated.join().unwrap();
                    assert!(!first.is_null() && second != 0);
                    // Both allocations remain live. Compare ranges before any
                    // raw write so even an overlap regression is safe to test.
                    assert!((first as usize).abs_diff(second) >= layout.size());
                    let b = a.clone();
                    let freed = thread::spawn(move || unsafe {
                        b.0.dealloc(second as *mut u8, layout);
                    });
                    unsafe { a.0.dealloc(first, layout); }
                    freed.join().unwrap();
                });
            }

            #[test]
            fn allocator_upper_avl_reclaims_concurrent_fragments() {
                $run(|| {
                    let a = Arc::new(Shared(allocator_upper::ReclaimingAllocator::new()));
                    unsafe { assert!(a.0.initialize(a.0.backing.base(), 1024)); }
                    let layout = Layout::from_size_align(40, 8).unwrap();
                    let mut addresses = [0_usize; 6];
                    for addr in &mut addresses {
                        *addr = unsafe { a.0.allocate_with_growth(layout, |_| None) } as usize;
                        assert_ne!(*addr, 0);
                    }
                    let other = a.clone();
                    let free_even = thread::spawn(move || {
                        for slot in [0, 2, 4] {
                            unsafe { other.0.dealloc(addresses[slot] as *mut u8, layout) };
                        }
                    });
                    for slot in [3, 1, 5] {
                        unsafe { a.0.dealloc(addresses[slot] as *mut u8, layout) };
                    }
                    free_even.join().unwrap();
                    // Bigger than the original tail or any individual span:
                    // it cannot fit without coalescing, and no growth is allowed.
                    let large = Layout::from_size_align(960, 8).unwrap();
                    let ptr = unsafe { a.0.allocate_with_growth(large, |_| None) };
                    assert_eq!(ptr as usize, addresses[0]);
                    unsafe { a.0.dealloc(ptr, large) };
                });
            }
        }
    };
}
variant!(loom_allocator_upper, loom, loom::cell::UnsafeCell, crate::ring3_concurrency::loom_run);

mod shuttle_cell {
    pub struct UnsafeCell<T>(core::cell::UnsafeCell<T>);
    impl<T> UnsafeCell<T> {
        pub fn new(value: T) -> Self { Self(core::cell::UnsafeCell::new(value)) }
        pub fn with<R>(&self, f: impl FnOnce(*const T) -> R) -> R { f(self.0.get()) }
        pub fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R { f(self.0.get()) }
    }
}
variant!(shuttle_allocator_upper, shuttle, super::shuttle_cell::UnsafeCell, crate::ring3_concurrency::shuttle_run);
