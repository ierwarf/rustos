//! Compat Linux virtio-gpu render node (`/dev/dri/renderD128`).
//!
//! An unmodified Mesa virgl winsys speaks `DRM_IOCTL_VIRTGPU_*` to this node.
//! RustOS owns no GPU: every operation is validated here and forwarded over
//! the `RSDVMGR1` render channel ([`kernel_io_manager::api::gpu_rpc`]) to a
//! render worker in the Linux driver domain that replays it on a real
//! virtio-gpu render fd. See `docs/ai/abi/gpu-rpc.md`.
//!
//! - **Owner:** Ring0 compat mechanism. Admission (who may open the node) is
//!   `devmgrd` policy; the `vfsd` route only classifies the path.
//! - **State:** one [`RenderFile`] per open file description, stored in the
//!   description's `device_state` slot, so `dup`/`fork` clones share it and the
//!   last close drops it. It holds the DVM context id and a table of buffer
//!   objects. A buffer object's guest memory ("shadow") is fixed-size,
//!   Job-charged backing created on first `MAP` or transfer; user space maps
//!   those same pages. Shadows do not consume IPC region slots.
//!   The DVM holds the real object, so transfers copy the touched bytes across
//!   the channel (`TRANSFER_COPY`) and the worker performs the real transfer.
//! - **Blocking:** channel calls sleep. No process-state or object lock is
//!   held across one; a per-file `busy` flag serializes the file's requests
//!   because the worker serializes one context. `WAIT` only waits for the
//!   provider; it does not copy into an existing mapping.
//! - **Teardown:** dropping a file cannot sleep (it runs under handle-table
//!   locks), so it releases shadow memory and queues the context id;
//!   [`reap_dead_contexts`] sends `CONTEXT_DESTROY` from the next ioctl.
//! - **Failure:** nothing is faked. A worker error is reported as the same
//!   errno the real ioctl returned; an unavailable channel is `ENODEV`.
//! - **Not supported (refused, not emulated):** blob resources, in-fence
//!   fds, syncobjs, `NUM_RINGS` contexts.

mod exec_sync;
mod ops;
mod profile;
mod rpc;
mod shadow_delta;
mod shadow_exec;
mod state;
#[cfg(test)]
mod tests;
mod uapi;

pub(crate) use state::{RenderFile, allocate_context_id, reap_dead_contexts_bounded};
pub(super) use rpc::SharedGpuFence;
pub(super) use state::{Busy, ioctl, map_buffer_object, queue_dead_context_with_ring};
pub(super) use uapi::{errno, rpc_error};
