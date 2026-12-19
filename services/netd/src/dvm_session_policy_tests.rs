use super::*;
use crate::dispatch::{DvmSessionEffect, DvmSessionIdentity, DvmSessionState};

#[test]
fn netd_session_policy_is_exact_idempotent_and_stale_safe() {
    let mut session = DvmSessionState::default();
    let never_broker = |_, _| panic!("invalid transition reached the packet broker");
    assert_eq!(
        session.apply(receipt(0, 99), NETD_DVM_SESSION_GRANT, never_broker),
        Err(libc::EINVAL)
    );
    let epoch = receipt(7, 101);
    assert_eq!(
        session.apply(epoch, NETD_DVM_SESSION_GRANT, |op, e| {
            assert_eq!((op, e), (NET_BROKER_OP_PACKET_LEASE_GRANT, 7));
            Ok(())
        }),
        Ok(DvmSessionEffect::Opened)
    );
    assert_eq!(
        session.apply(epoch, NETD_DVM_SESSION_GRANT, |op, e| {
            // A retry must still let the broker discover a late aperture,
            // but must not retire batches from the already-active session.
            assert_eq!((op, e), (NET_BROKER_OP_PACKET_LEASE_GRANT, 7));
            Ok(())
        }),
        Ok(DvmSessionEffect::Refreshed)
    );
    assert_eq!(
        session.apply(receipt(9, 102), NETD_DVM_SESSION_GRANT, never_broker),
        Err(libc::EBUSY)
    );
    assert_eq!(
        session.apply(receipt(9, 102), NETD_DVM_SESSION_REVOKE, never_broker),
        Err(libc::ESTALE)
    );
    assert_eq!(
        session.apply(epoch, NETD_DVM_SESSION_REVOKE, |op, e| {
            assert_eq!((op, e), (NET_BROKER_OP_PACKET_LEASE_REVOKE, 7));
            Ok(())
        }),
        Ok(DvmSessionEffect::Closed)
    );
}

fn receipt(epoch: u32, transaction: u64) -> DvmSessionIdentity {
    DvmSessionIdentity {
        epoch,
        sender_pid: 12,
        sender_tid: 13,
        transaction,
    }
}

#[test]
fn lost_revoke_ack_is_only_replayed_for_exact_sender_epoch_and_transaction() {
    let mut session = DvmSessionState::default();
    let exact = receipt(7, 1000);
    let unexpected_broker = |_, _| panic!("replay or refusal must not reach the packet broker");
    assert_eq!(
        session.apply(exact, NETD_DVM_SESSION_REVOKE, unexpected_broker),
        Err(libc::ESTALE)
    );
    assert_eq!(
        session.apply(exact, NETD_DVM_SESSION_GRANT, |op, epoch| {
            assert_eq!((op, epoch), (NET_BROKER_OP_PACKET_LEASE_GRANT, 7));
            Ok(())
        }),
        Ok(DvmSessionEffect::Opened)
    );
    assert_eq!(
        session.apply(exact, NETD_DVM_SESSION_REVOKE, |op, epoch| {
            assert_eq!((op, epoch), (NET_BROKER_OP_PACKET_LEASE_REVOKE, 7));
            Err(libc::EIO)
        }),
        Err(libc::EIO)
    );
    assert_eq!(
        session.apply(receipt(8, 1000), NETD_DVM_SESSION_GRANT, unexpected_broker),
        Err(libc::EBUSY)
    );
    assert_eq!(
        session.apply(exact, NETD_DVM_SESSION_REVOKE, |op, epoch| {
            assert_eq!((op, epoch), (NET_BROKER_OP_PACKET_LEASE_REVOKE, 7));
            Ok(())
        }),
        Ok(DvmSessionEffect::Closed)
    );

    assert_eq!(
        session.apply(exact, NETD_DVM_SESSION_REVOKE, unexpected_broker),
        Ok(DvmSessionEffect::Replayed)
    );
    for not_exact in [
        receipt(8, 1000),
        receipt(7, 1001),
        receipt(7, 0),
        DvmSessionIdentity {
            sender_pid: 13,
            ..exact
        },
        DvmSessionIdentity {
            sender_tid: 14,
            ..exact
        },
    ] {
        assert_eq!(
            session.apply(not_exact, NETD_DVM_SESSION_REVOKE, unexpected_broker),
            Err(libc::ESTALE)
        );
    }
    let newer = receipt(8, 1001);
    assert_eq!(
        session.apply(newer, NETD_DVM_SESSION_GRANT, |_, _| Ok(())),
        Ok(DvmSessionEffect::Opened)
    );
    assert_eq!(
        session.apply(exact, NETD_DVM_SESSION_REVOKE, unexpected_broker),
        Err(libc::ESTALE)
    );
    assert_eq!(
        session.apply(newer, NETD_DVM_SESSION_REVOKE, |_, _| Ok(())),
        Ok(DvmSessionEffect::Closed)
    );
    assert_eq!(
        session.apply(exact, NETD_DVM_SESSION_REVOKE, unexpected_broker),
        Err(libc::ESTALE)
    );
    assert_eq!(
        session.apply(newer, NETD_DVM_SESSION_REVOKE, unexpected_broker),
        Ok(DvmSessionEffect::Replayed)
    );
}

#[test]
fn legacy_revoke_never_creates_replay_authority() {
    let mut session = DvmSessionState::default();
    let legacy = receipt(7, 0);
    assert_eq!(
        session.apply(legacy, NETD_DVM_SESSION_GRANT, |_, _| Ok(())),
        Ok(DvmSessionEffect::Opened)
    );
    assert_eq!(
        session.apply(legacy, NETD_DVM_SESSION_REVOKE, |_, _| Ok(())),
        Ok(DvmSessionEffect::Closed)
    );
    assert_eq!(
        session.apply(legacy, NETD_DVM_SESSION_REVOKE, |_, _| panic!(
            "inactive session reached broker"
        )),
        Err(libc::ESTALE)
    );
}
