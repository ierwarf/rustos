//! Optional timing retained by the exact queued message. No timestamps or
//! storage are present in a normal build, and none grant admission or custody.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueuedReplyTiming {
    pub netd_request_op: Option<u16>,
    pub enqueued_tsc: u64,
    pub received_tsc: u64,
    pub reply_published_tsc: u64,
    pub wake_returned_tsc: u64,
}

#[cfg(rustos_ipc_phase_profile)]
pub(super) fn with_exact_message<T>(
    reply: super::KernelReplyHandle,
    observe: impl FnOnce(&mut QueuedReplyTiming) -> T,
) -> Option<T> {
    if super::virtual_rendezvous::is_virtual_reply_token(reply.raw()) {
        return None;
    }
    let message_id = super::published_reply_message_id(reply.raw())?;
    super::ENDPOINT_MESSAGES
        .with_mut(message_id, |message| {
            (message.published && message.reply_id == reply.raw())
                .then(|| observe(&mut message.timing))
        })
        .flatten()
}

pub fn for_reply(reply: super::KernelReplyHandle) -> Option<QueuedReplyTiming> {
    #[cfg(rustos_ipc_phase_profile)]
    return with_exact_message(reply, |timing| *timing);
    #[cfg(not(rustos_ipc_phase_profile))]
    {
        let _ = reply;
        None
    }
}

/// The typed kernel client records just the opcode (not request data). The
/// receiver may already have consumed the request bytes, so retain the tag
/// on the live reply's exact message rather than reading a receive buffer.
#[cfg(rustos_ipc_phase_profile)]
pub fn note_netd_request_op(reply: super::KernelReplyHandle, op: u16) {
    let _ = with_exact_message(reply, |timing| timing.netd_request_op = Some(op));
}

/// Observes return from the wake publisher, not dispatch or successful wake.
/// The reply may already have been consumed on another CPU in which case
/// there is no exact message left to update.
#[inline]
pub fn note_wake_returned(reply: super::KernelReplyHandle) {
    #[cfg(rustos_ipc_phase_profile)]
    {
        let now = nucleus_core::debug::phase_profile::phase_now();
        let _ = with_exact_message(reply, |timing| timing.wake_returned_tsc = now);
    }
    #[cfg(not(rustos_ipc_phase_profile))]
    let _ = reply;
}
