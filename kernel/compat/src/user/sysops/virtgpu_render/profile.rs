//! Windowed per-render-file accounting of the forwarded virgl path.
//!
//! - **Owner:** one [`Profile`] per `RenderFile`, under its own short spin
//!   lock; never held across a channel call or user copy.
//! - **Boundary:** diagnostics only. No admission, fence or lifetime decision
//!   reads these counters.
//! - **Lifecycle:** every ioctl, RPC and fence wait of the file is charged;
//!   the first ioctl that ends at least one second after the window opened
//!   renders one `virtgpu-profile:` debugcon line and resets the window.
//! - **Why complete accounting:** a sampled ioctl cannot show where a frame's
//!   time goes when one rare operation (a whole-shadow upload, a contended
//!   request slot) dominates. Each line accounts for all of the file's time
//!   spent in this node during the window.
use alloc::format;
use alloc::string::String;
use core::fmt::Write;

const NANOS_PER_SECOND: u64 = 1_000_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Op {
    Exec = 0,
    TransferUp = 1,
    TransferDown = 2,
    Map = 3,
    Wait = 4,
    Create = 5,
    Close = 6,
    PrimeExport = 7,
    PrimeImport = 8,
    Other = 9,
}

const OPS: usize = 10;
const OP_NAMES: [&str; OPS] = [
    "exec", "xfer_up", "xfer_down", "map", "wait", "create", "close", "prime_out", "prime_in", "other",
];

#[derive(Clone, Copy, Default)]
struct OpTotals {
    count: u64,
    ns: u64,
    max_ns: u64,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Profile {
    window_start_ns: u64,
    process_id: u64,
    ops: [OpTotals; OPS],
    /// Time spent spinning for the per-file request slot before an ioctl ran.
    slot_wait_ns: u64,
    slot_wait_max_ns: u64,
    rpc_count: u64,
    rpc_ns: u64,
    rpc_up_bytes: u64,
    rpc_down_bytes: u64,
    /// Execbuffer fence waits, after the submit RPC returned.
    fence_ns: u64,
    /// Mapped objects listed by execbuffers, the shadow bytes published before
    /// submission, and the bytes kept for the fenced readback.
    exec_shadow_objects: u64,
    /// Of those, objects synchronized whole (custom, imported, or touched by
    /// a guest-backing command the planner does not narrow).
    exec_shadow_whole: u64,
    exec_shadow_up_bytes: u64,
    exec_shadow_down_bytes: u64,
    /// First-map initialization downloads.
    shadow_sync_bytes: u64,
    /// `EXECBUFFER` phases: planning plus shadow upload staging, the submit
    /// RPC until its reply, and the post-fence readback publication.
    exec_stage_ns: u64,
    exec_rpc_ns: u64,
    exec_publish_ns: u64,
    /// Ring0 memcpy between a shadow and a bounce buffer, by direction.
    shadow_read_ns: u64,
    shadow_write_ns: u64,
}

/// One `EXECBUFFER` phase accounted by [`Profile::record_exec_phase`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ExecPhase {
    Stage,
    Rpc,
    Publish,
}

impl Profile {
    pub(super) fn record_op(&mut self, op: Op, process_id: u64, slot_wait_ns: u64, ns: u64) {
        let totals = &mut self.ops[op as usize];
        totals.count += 1;
        totals.ns = totals.ns.saturating_add(ns);
        totals.max_ns = totals.max_ns.max(ns);
        self.process_id = process_id;
        self.slot_wait_ns = self.slot_wait_ns.saturating_add(slot_wait_ns);
        self.slot_wait_max_ns = self.slot_wait_max_ns.max(slot_wait_ns);
    }

    pub(super) fn record_rpc(&mut self, ns: u64, up: usize, down: usize) {
        self.rpc_count += 1;
        self.rpc_ns = self.rpc_ns.saturating_add(ns);
        self.rpc_up_bytes = self.rpc_up_bytes.saturating_add(up as u64);
        self.rpc_down_bytes = self.rpc_down_bytes.saturating_add(down as u64);
    }

    pub(super) fn record_fence(&mut self, ns: u64) {
        self.fence_ns = self.fence_ns.saturating_add(ns);
    }

    pub(super) fn record_exec_shadow(&mut self, objects: usize, whole: usize, up: usize, down: usize) {
        self.exec_shadow_objects += objects as u64;
        self.exec_shadow_whole += whole as u64;
        self.exec_shadow_up_bytes = self.exec_shadow_up_bytes.saturating_add(up as u64);
        self.exec_shadow_down_bytes = self.exec_shadow_down_bytes.saturating_add(down as u64);
    }

    pub(super) fn record_exec_phase(&mut self, phase: ExecPhase, ns: u64) {
        let total = match phase {
            ExecPhase::Stage => &mut self.exec_stage_ns,
            ExecPhase::Rpc => &mut self.exec_rpc_ns,
            ExecPhase::Publish => &mut self.exec_publish_ns,
        };
        *total = total.saturating_add(ns);
    }

    /// `write` is true for a bounce-to-shadow publication.
    pub(super) fn record_shadow_copy(&mut self, write: bool, ns: u64) {
        let total = if write { &mut self.shadow_write_ns } else { &mut self.shadow_read_ns };
        *total = total.saturating_add(ns);
    }

    pub(super) fn record_shadow_sync(&mut self, bytes: usize) {
        self.shadow_sync_bytes = self.shadow_sync_bytes.saturating_add(bytes as u64);
    }

    /// Close the window when it is due and return its rendered line.
    pub(super) fn take_due(&mut self, context: u32, now_ns: u64) -> Option<String> {
        if self.window_start_ns == 0 {
            self.window_start_ns = now_ns;
            return None;
        }
        let elapsed = now_ns.saturating_sub(self.window_start_ns);
        if elapsed < NANOS_PER_SECOND {
            return None;
        }
        let window = core::mem::take(self);
        self.window_start_ns = now_ns;
        Some(window.render(context, elapsed))
    }

    fn render(&self, context: u32, elapsed_ns: u64) -> String {
        let us = |ns: u64| ns / 1_000;
        let mut line = format!(
            "virtgpu-profile: ctx={context} pid={} window_ms={}",
            self.process_id,
            elapsed_ns / 1_000_000,
        );
        for (name, totals) in OP_NAMES.iter().zip(self.ops.iter()) {
            if totals.count != 0 {
                let _ = write!(line, " {name}={}/{}us/max{}us", totals.count, us(totals.ns), us(totals.max_ns));
            }
        }
        let _ = write!(
            line,
            " slot_wait={}us/max{}us rpc={}/{}us up={}B down={}B fence={}us exec_shadow={}/whole{}/up{}B/down{}B shadow_sync={}B exec_phase=stage{}us/rpc{}us/publish{}us shadow_copy=read{}us/write{}us",
            us(self.slot_wait_ns),
            us(self.slot_wait_max_ns),
            self.rpc_count,
            us(self.rpc_ns),
            self.rpc_up_bytes,
            self.rpc_down_bytes,
            us(self.fence_ns),
            self.exec_shadow_objects,
            self.exec_shadow_whole,
            self.exec_shadow_up_bytes,
            self.exec_shadow_down_bytes,
            self.shadow_sync_bytes,
            us(self.exec_stage_ns),
            us(self.exec_rpc_ns),
            us(self.exec_publish_ns),
            us(self.shadow_read_ns),
            us(self.shadow_write_ns),
        );
        line
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_renders_once_per_second_and_resets() {
        let mut profile = Profile::default();
        assert!(profile.take_due(5, 10).is_none());
        profile.record_op(Op::Exec, 210, 1_000, 2_000_000);
        profile.record_op(Op::Exec, 210, 0, 1_000_000);
        profile.record_rpc(500_000, 4096, 0);
        profile.record_exec_shadow(2, 1, 8192, 4096);
        assert!(profile.take_due(5, NANOS_PER_SECOND).is_none());
        let line = profile.take_due(5, NANOS_PER_SECOND + 10).unwrap();
        assert!(line.starts_with("virtgpu-profile: ctx=5 pid=210 window_ms=1000"), "{line}");
        assert!(line.contains(" exec=2/3000us/max2000us"), "{line}");
        assert!(line.contains(" rpc=1/500us up=4096B"), "{line}");
        assert!(line.contains(" exec_shadow=2/whole1/up8192B/down4096B"), "{line}");
        assert!(!line.contains("xfer_up"), "{line}");
        // The next window starts empty at the emission time.
        profile.record_op(Op::Map, 210, 0, 10);
        let next = profile.take_due(5, 2 * NANOS_PER_SECOND + 20).unwrap();
        assert!(next.contains(" map=1/0us/max0us") && !next.contains(" exec="), "{next}");
    }
}
