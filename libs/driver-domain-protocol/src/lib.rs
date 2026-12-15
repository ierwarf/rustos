#![no_std]

//! Fixed, host-initialized memory contracts for isolated driver domains.
//!
//! This crate deliberately describes only byte layouts and validation. Device
//! policy stays in ring3/L0; the kernel may map a known transport only after
//! the header has passed these bounded checks.

#[cfg(all(feature = "std", not(kani)))]
extern crate std;

mod app_buffer;
mod display;
mod gui;
mod gpu;
mod gpu_context;
mod gpu_pool;
mod gpu_rpc;
pub mod gpu_watchdog;
mod block;
mod input;
mod net;

pub use app_buffer::*;
pub use display::*;
pub use gui::*;
pub use gpu::*;
pub use gpu_context::*;
pub use gpu_pool::*;
pub use gpu_rpc::*;
pub use block::*;
pub use input::*;
pub use net::*;

#[cfg(test)]
mod abi_registry_tests;
#[cfg(kani)]
mod verification;
#[cfg(kani)]
mod verification_gpu;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod block_transport_tests;
