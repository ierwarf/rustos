use super::{
    NETD_NANOS_PER_MILLI, ioctl_is_direct_display_present, ioctl_is_display_policy_request,
    is_console_handle, netd_deadline_after_ms, netd_deadline_remaining_ms_at,
};
use crate::multitask;
use rustos_user_abi::syscall::NetdIpcRequest;

#[test]
fn positioned_directory_keeps_the_cookie_on_copy_fault_and_bad_replies() {
    use super::{install_positioned_dir_page, LINUX_EFAULT, LINUX_EIO};
    let dir = multitask::RemoteVfsHandle::new_with_epoch(
        9, multitask::RemoteVfsHandleKind::Directory, alloc::string::String::from("/fixture"), 0, 0, 4,
    ).unwrap().with_positioned_directory(4);
    let alias = dir.clone();
    assert!(alias.uses_positioned_directory());
    assert!(!alias.allows_local_seek(Some(5)), "replacement may not use the old cookie");
    assert_eq!(install_positioned_dir_page(&dir, 4, 4, 7, b"page", |_| Err(LINUX_EFAULT)), Err(LINUX_EFAULT));
    assert_eq!(dir.cursor(), 0);
    assert_eq!(install_positioned_dir_page(&dir, 4, 3, 7, b"page", |_| panic!("wrong count")), Err(LINUX_EIO));
    assert_eq!(install_positioned_dir_page(&dir, 4, 4, 7, b"page", |_| Ok(())), Ok(4));
    assert_eq!(alias.cursor(), 7);
    assert_eq!(alias.durable_cursor(), 0);
    assert_eq!(install_positioned_dir_page(&dir, 4, 0, 8, b"", |_| panic!("invalid EOF cookie")), Err(LINUX_EIO));
    assert_eq!(install_positioned_dir_page(&dir, 4, 0, 7, b"", |_| Ok(())), Ok(0));
}

#[test]
fn exact_epoch_seek_updates_shared_live_cursor_and_never_forges_a_checkpoint() {
    use super::checked_local_seek;
    use crate::user::syscall::linux::{LINUX_EINVAL, LINUX_EOVERFLOW};
    let remote = multitask::RemoteVfsHandle::new_with_epoch(
        7, multitask::RemoteVfsHandleKind::File, alloc::string::String::from("/fixture"), 16, 0, 3,
    ).unwrap();
    assert!(!remote.allows_local_seek(Some(3)));
    let remote = remote.with_local_seek_epoch(3);
    let alias = remote.clone();
    assert!(remote.allows_local_seek(Some(3)));
    assert!(!remote.allows_local_seek(None));
    assert!(!remote.allows_local_seek(Some(4)));
    assert_eq!(remote.description().update_live_cursor(|_| checked_local_seek(0, 9)), Ok(9));
    assert_eq!(alias.description().update_live_cursor(|cur| checked_local_seek(cur, -3)), Ok(6));
    assert_eq!(remote.description().update_live_cursor(|cur| checked_local_seek(cur, -7)), Err(LINUX_EINVAL));
    assert_eq!(alias.description().update_live_cursor(|cur| checked_local_seek(cur, i64::MAX)), Err(LINUX_EOVERFLOW));
    assert_eq!(remote.cursor(), 6);
    assert_eq!(remote.durable_cursor(), 0);
    assert!(remote.is_dirty(3));
    alias.set_synced_cursor(6, 4);
    assert!(!remote.allows_local_seek(Some(4)), "settlement cannot renew the original grant");
    assert_eq!(remote.immutable_seek_len(Some(3)), None);
    let sealed = remote.with_immutable_seek_len(3);
    let alias = sealed.clone();
    assert_eq!(alias.immutable_seek_len(Some(3)), Some(16));
    assert_eq!(alias.immutable_seek_len(Some(4)), None);
    assert_eq!(alias.immutable_seek_len(None), None);
    assert_eq!(checked_local_seek(16, -1), Ok(15));
    assert_eq!(checked_local_seek(i64::MAX as u64 + 1, -1), Ok(i64::MAX as u64));
    assert_eq!(checked_local_seek(i64::MAX as u64 + 1, 0), Err(LINUX_EOVERFLOW));
}

#[test]
fn netd_producer_stamps_one_monotonic_end_for_request_and_retries() {
    let start_ns = 7 * NETD_NANOS_PER_MILLI + 91;
    let deadline_ns = netd_deadline_after_ms(start_ns, 100);
    let request = NetdIpcRequest {
        deadline_ns,
        ..NetdIpcRequest::default()
    };

    assert_eq!(request.deadline_ns, deadline_ns);
    assert_eq!(
        netd_deadline_remaining_ms_at(request.deadline_ns, start_ns),
        Some(100)
    );
    assert_eq!(
        netd_deadline_remaining_ms_at(request.deadline_ns, start_ns + 63 * NETD_NANOS_PER_MILLI),
        Some(37)
    );
    assert_eq!(
        netd_deadline_remaining_ms_at(request.deadline_ns, deadline_ns),
        None
    );
}

#[test]
fn tty_policy_route_requires_an_actual_console_open_description() {
    let console = multitask::KernelHandle::Console(multitask::ConsoleHandle::new(
        multitask::ConsoleStreamKind::Input,
    ));
    let epoll = multitask::KernelHandle::Epoll(multitask::EpollHandle::new());
    assert!(is_console_handle(&console));
    assert!(!is_console_handle(&epoll));
}

#[test]
fn ui_policy_direct_set_is_limited_to_display_contracts() {
    assert!(ioctl_is_display_policy_request(
        rustos_user_abi::device::DISPLAY_IOCTL_GET_INFO
    ));
    assert!(ioctl_is_display_policy_request(
        rustos_user_abi::device::DISPLAY_IOCTL_CREATE_SURFACE
    ));
    assert!(ioctl_is_display_policy_request(
        rustos_user_abi::device::DISPLAY_IOCTL_GPU_GET_INFO
    ));
    for request in [
        rustos_user_abi::device::DISPLAY_IOCTL_GPU_SUBMIT,
        rustos_user_abi::device::DISPLAY_IOCTL_GPU_SUBMIT_EXT,
    ] {
        assert!(ioctl_is_display_policy_request(request));
        assert!(ioctl_is_direct_display_present(request));
    }
    assert!(ioctl_is_display_policy_request(
        rustos_user_abi::device::DISPLAY_IOCTL_GPU_QUERY_COMPLETION
    ));
    assert!(!ioctl_is_display_policy_request(
        rustos_user_abi::console::CONSOLE_IOCTL_GET_STATE
    ));
}

#[test]
fn an_oversized_stream_sendmsg_takes_a_prefix_rather_than_rejecting_the_call() {
    use super::{LINUX_EMSGSIZE, sendmsg_data_capacity};
    use rustos_user_abi::syscall::{NETD_IPC_PAYLOAD_CAPACITY, NETD_SENDMSG_PAYLOAD_HEADER_SIZE};

    let room = NETD_IPC_PAYLOAD_CAPACITY - NETD_SENDMSG_PAYLOAD_HEADER_SIZE;
    assert_eq!(sendmsg_data_capacity(0), Ok(room));
    assert_eq!(sendmsg_data_capacity(64), Ok(room - 64));
    assert_eq!(sendmsg_data_capacity(room - 1), Ok(1));
    assert_eq!(sendmsg_data_capacity(room), Err(LINUX_EMSGSIZE));
    assert_eq!(
        sendmsg_data_capacity(NETD_IPC_PAYLOAD_CAPACITY * 2),
        Err(LINUX_EMSGSIZE)
    );
}
