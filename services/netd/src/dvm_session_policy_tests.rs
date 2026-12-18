use super::*;
use crate::dispatch::{DvmRevokeReceipt, DvmSessionState};

#[test]
fn netd_session_policy_is_exact_idempotent_and_stale_safe() {
    assert_eq!(
        admit_dvm_session_transition(0, 7, NETD_DVM_SESSION_GRANT),
        Ok(DvmSessionTransition::Grant)
    );
    assert_eq!(
        admit_dvm_session_transition(7, 7, NETD_DVM_SESSION_GRANT),
        Ok(DvmSessionTransition::Grant)
    );
    assert_eq!(
        admit_dvm_session_transition(7, 9, NETD_DVM_SESSION_GRANT),
        Err(libc::EBUSY)
    );
    assert_eq!(
        admit_dvm_session_transition(7, 9, NETD_DVM_SESSION_REVOKE),
        Err(libc::ESTALE)
    );
    assert_eq!(
        admit_dvm_session_transition(7, 7, NETD_DVM_SESSION_REVOKE),
        Ok(DvmSessionTransition::Revoke)
    );
}

fn receipt(epoch: u32, transaction: u64) -> DvmRevokeReceipt {
    DvmRevokeReceipt { epoch, sender_pid: 12, sender_tid: 13, transaction }
}

#[test]
fn lost_revoke_ack_is_only_replayed_for_exact_sender_epoch_and_transaction() {
    let mut session = DvmSessionState::default();
    let exact = receipt(7, 1000);
    let unexpected_broker = |_, _| panic!("replay or refusal must not reach the packet broker");
    assert_eq!(session.apply(exact, NETD_DVM_SESSION_REVOKE, unexpected_broker), Err(libc::ESTALE));
    assert_eq!(session.apply(exact, NETD_DVM_SESSION_GRANT, |op, epoch| {
        assert_eq!((op, epoch), (NET_BROKER_OP_PACKET_LEASE_GRANT, 7));
        Ok(())
    }), Ok(true));
    assert_eq!(session.apply(exact, NETD_DVM_SESSION_REVOKE, |op, epoch| {
        assert_eq!((op, epoch), (NET_BROKER_OP_PACKET_LEASE_REVOKE, 7));
        Err(libc::EIO)
    }), Err(libc::EIO));
    assert_eq!(session.apply(receipt(8, 1000), NETD_DVM_SESSION_GRANT, unexpected_broker), Err(libc::EBUSY));
    assert_eq!(session.apply(exact, NETD_DVM_SESSION_REVOKE, |op, epoch| {
        assert_eq!((op, epoch), (NET_BROKER_OP_PACKET_LEASE_REVOKE, 7));
        Ok(())
    }), Ok(true));

    assert_eq!(session.apply(exact, NETD_DVM_SESSION_REVOKE, unexpected_broker), Ok(false));
    for not_exact in [
        receipt(8, 1000),
        receipt(7, 1001),
        receipt(7, 0),
        DvmRevokeReceipt { sender_pid: 13, ..exact },
        DvmRevokeReceipt { sender_tid: 14, ..exact },
    ] {
        assert_eq!(session.apply(not_exact, NETD_DVM_SESSION_REVOKE, unexpected_broker), Err(libc::ESTALE));
    }
    let newer = receipt(8, 1001);
    assert_eq!(session.apply(newer, NETD_DVM_SESSION_GRANT, |_, _| Ok(())), Ok(true));
    assert_eq!(session.apply(exact, NETD_DVM_SESSION_REVOKE, unexpected_broker), Err(libc::ESTALE));
    assert_eq!(session.apply(newer, NETD_DVM_SESSION_REVOKE, |_, _| Ok(())), Ok(true));
    assert_eq!(session.apply(exact, NETD_DVM_SESSION_REVOKE, unexpected_broker), Err(libc::ESTALE));
    assert_eq!(session.apply(newer, NETD_DVM_SESSION_REVOKE, unexpected_broker), Ok(false));
}
