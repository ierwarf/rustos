#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod ap_trampoline;
pub mod bootstrap_stack;
pub mod debug;
pub mod kcov;
#[cfg(all(not(test), rustos_boot_image))]
mod mem_primitives;
#[cfg(any(test, all(not(test), rustos_boot_image)))]
pub mod multiboot2;
#[path = "user_abi.rs"]
pub mod user_abi;
#[path = "util/mod.rs"]
pub mod util;
