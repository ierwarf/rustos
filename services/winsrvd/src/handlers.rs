//! Request dispatch.
//!
//! Every request id is either handled in a `req_*` module or answered
//! `STATUS_NOT_IMPLEMENTED`; there is no fake success. The first refusal of
//! each request name is logged so a run shows exactly which part of the
//! protocol an application needs next.
//!
//! - **Owner:** `winsrvd` owns the dispatch table; each `req_*` module owns the
//!   state its requests change.
//! - **Boundary:** The request id and body come from an untrusted client; the
//!   `Caller` is built by the connection, not read from the body.
//! - **Lifecycle:** Stateless per request: one decode, one handler call, one
//!   reply, all over the shared `Ctx`.
//! - **Concurrency:** Called only from the single-threaded event loop.
//! - **Failure:** An unknown or unimplemented id gets `STATUS_NOT_IMPLEMENTED`;
//!   a handler refuses a bad request with its own error status in the reply.
//! - **Forbidden:** Fake success and handling a request without a `Caller`.
//! - **Evidence:** The unit tests of the `req_*` modules and the zero-trust
//!   registry row for the listener.
use crate::wire::{self, Reply, Request};

pub use crate::server::Ctx;
use crate::{
    clipboard, hook, req_class, req_input, req_msg, req_paint, req_station, req_window,
};

/// A request's caller as the server knows it: the process id comes from the
/// socket's peer credentials, the thread id from the connection hello.
#[derive(Clone, Copy)]
pub struct Caller {
    pub pid: u32,
    pub tid: u32,
}


pub fn dispatch(ctx: &mut Ctx, pid: u32, tid: u32, request: &Request<'_>) -> Reply {
    use wire::generated as g;
    let id = request.id as usize;
    let name = wire::REQUEST_NAMES[id];
    let caller = Caller { pid, tid };
    if std::env::var_os("WINSRVD_TRACE").is_some() {
        ctx.log.push(format!("winsrvd: req {name} pid={pid} tid={tid} data={}", request.data.len()));
    }
    let reply = match request.id {
        g::REQ_set_winstation_monitors => req_station::set_winstation_monitors(ctx, caller, request),
        g::REQ_get_process_winstation => req_station::get_process_winstation(ctx, caller),
        g::REQ_set_process_winstation => req_station::set_process_winstation(ctx, caller, request),
        g::REQ_create_winstation => req_station::create_winstation(ctx, caller, request),
        g::REQ_open_winstation => req_station::open_winstation(ctx, caller, request),
        g::REQ_close_winstation => req_station::close_handle(ctx, caller, request, true),
        g::REQ_get_thread_desktop => req_station::get_thread_desktop(ctx, caller, request),
        g::REQ_set_thread_desktop => req_station::set_thread_desktop(ctx, caller, request),
        g::REQ_create_desktop => req_station::create_desktop(ctx, caller, request),
        g::REQ_open_desktop => req_station::open_desktop(ctx, caller, request),
        g::REQ_open_input_desktop => req_input::open_input_desktop(ctx, caller, request),
        g::REQ_set_input_desktop => req_input::set_input_desktop(ctx, caller, request),
        g::REQ_close_desktop => req_station::close_handle(ctx, caller, request, false),
        g::REQ_enum_winstation => req_station::enum_winstation(ctx, caller, request),
        g::REQ_set_user_object_info => req_station::set_user_object_info(ctx, caller, request),
        g::REQ_set_desktop_shell_windows => req_input::set_desktop_shell_windows(ctx, caller, request),
        g::REQ_create_class => req_class::create_class(ctx, caller, request),
        g::REQ_destroy_class => req_class::destroy_class(ctx, caller, request),
        g::REQ_set_class_info => req_class::set_class_info(ctx, caller, request),
        g::REQ_get_class_info => req_class::get_class_info(ctx, request),
        g::REQ_get_window_region => req_paint::get_window_region(ctx, request),
        g::REQ_set_window_region => req_paint::set_window_region(ctx, request),
        g::REQ_get_visible_region => req_paint::get_visible_region(ctx, request),
        g::REQ_get_update_region => req_paint::get_update_region(ctx, request),
        g::REQ_get_windows_offset => req_paint::get_windows_offset(ctx, request),
        g::REQ_update_window_zorder => req_paint::update_window_zorder(ctx, request),
        g::REQ_redraw_window => req_paint::redraw_window(ctx, request),
        g::REQ_get_window_layered_info => req_paint::get_window_layered_info(ctx, request),
        g::REQ_set_window_layered_info => req_paint::set_window_layered_info(ctx, request),
        g::REQ_get_window_children_from_point => req_window::get_window_children_from_point(ctx, request),
        g::REQ_add_user_atom => req_class::add_user_atom(ctx, request),
        g::REQ_get_user_atom_name => req_class::get_user_atom_name(ctx, request),
        g::REQ_get_desktop_window => req_window::get_desktop_window(ctx, caller, request),
        g::REQ_create_window => req_window::create_window(ctx, caller, request),
        g::REQ_destroy_window => req_window::destroy_window(ctx, request),
        g::REQ_init_window_info => req_window::init_window_info(ctx, request),
        g::REQ_get_window_tree => req_window::get_window_tree(ctx, request),
        g::REQ_get_window_info => req_window::get_window_info(ctx, request),
        g::REQ_set_window_info => req_window::set_window_info(ctx, caller, request),
        g::REQ_set_window_fnid => req_window::set_window_fnid(ctx, request),
        g::REQ_set_window_pos => req_window::set_window_pos(ctx, request),
        g::REQ_get_window_rectangles => req_window::get_window_rectangles(ctx, request),
        g::REQ_set_parent => req_window::set_parent(ctx, request),
        g::REQ_set_window_owner => req_window::set_window_owner(ctx, request),
        g::REQ_set_window_text => req_window::set_window_text(ctx, request),
        g::REQ_get_window_text => req_window::get_window_text(ctx, request),
        g::REQ_get_window_property => req_window::get_window_property(ctx, request),
        g::REQ_set_window_property => req_window::set_window_property(ctx, request),
        g::REQ_remove_window_property => req_window::remove_window_property(ctx, request),
        g::REQ_get_window_properties => req_window::get_window_properties(ctx, request),
        g::REQ_get_window_parents => req_window::get_window_parents(ctx, request),
        g::REQ_get_window_list => req_window::get_window_list(ctx, caller, request),
        g::REQ_get_class_windows => req_window::get_class_windows(ctx, request),
        g::REQ_get_msg_queue => req_msg::get_msg_queue(ctx, caller),
        g::REQ_get_msg_queue_handle => req_msg::get_msg_queue_handle(ctx, caller, request),
        g::REQ_get_process_idle_event => req_input::get_process_idle_event(ctx, caller, request),
        g::REQ_set_queue_mask => req_msg::set_queue_mask(ctx, caller, request),
        g::REQ_get_queue_status => req_msg::get_queue_status(ctx, caller, request),
        g::REQ_post_quit_message => req_msg::post_quit_message(ctx, caller, request),
        g::REQ_send_message => req_msg::send_message(ctx, caller, request),
        g::REQ_get_message => req_msg::get_message(ctx, caller, request),
        g::REQ_reply_message => req_msg::reply_message(ctx, caller, request),
        g::REQ_get_message_reply => req_msg::get_message_reply(ctx, caller, request),
        g::REQ_set_win_timer => req_msg::set_win_timer(ctx, caller, request),
        g::REQ_kill_win_timer => req_msg::kill_win_timer(ctx, caller, request),
        g::REQ_is_window_hung => req_msg::is_window_hung(ctx, request),
        g::REQ_send_hardware_message => req_input::send_hardware_message(ctx, caller, request),
        g::REQ_accept_hardware_message => req_input::accept_hardware_message(ctx, caller, request),
        g::REQ_attach_thread_input => req_input::attach_thread_input(ctx, caller, request),
        g::REQ_get_thread_input => req_input::get_thread_input(ctx, caller, request),
        g::REQ_set_user_input_time => req_input::set_user_input_time(ctx, caller, request),
        g::REQ_get_key_state => req_input::get_key_state(ctx, caller, request),
        g::REQ_set_key_state => req_input::set_key_state(ctx, caller, request),
        g::REQ_set_keyboard_repeat => req_input::set_keyboard_repeat(ctx, caller, request),
        g::REQ_set_foreground_window => req_input::set_foreground_window(ctx, caller, request),
        g::REQ_set_focus_window => req_input::set_focus_window(ctx, caller, request),
        g::REQ_set_active_window => req_input::set_active_window(ctx, caller, request),
        g::REQ_set_capture_window => req_input::set_capture_window(ctx, caller, request),
        g::REQ_set_caret_window => req_input::set_caret_window(ctx, caller, request),
        g::REQ_set_caret_info => req_input::set_caret_info(ctx, caller, request),
        g::REQ_set_cursor => req_input::set_cursor(ctx, caller, request),
        g::REQ_get_cursor_history => req_input::get_cursor_history(ctx, caller),
        g::REQ_register_hotkey => req_input::register_hotkey(ctx, caller, request),
        g::REQ_unregister_hotkey => req_input::unregister_hotkey(ctx, caller, request),
        g::REQ_set_hook => hook::set_hook(ctx, caller, request),
        g::REQ_remove_hook => hook::remove_hook(ctx, caller, request),
        g::REQ_start_hook_chain => hook::start_hook_chain(ctx, caller, request),
        g::REQ_finish_hook_chain => hook::finish_hook_chain(ctx, caller, request),
        g::REQ_get_hook_info => hook::get_hook_info(ctx, caller, request),
        g::REQ_open_clipboard => clipboard::open_clipboard(ctx, caller, request),
        g::REQ_close_clipboard => clipboard::close_clipboard(ctx, caller),
        g::REQ_empty_clipboard => clipboard::empty_clipboard(ctx, caller),
        g::REQ_set_clipboard_data => clipboard::set_clipboard_data(ctx, caller, request),
        g::REQ_get_clipboard_data => clipboard::get_clipboard_data(ctx, caller, request),
        g::REQ_get_clipboard_formats => clipboard::get_clipboard_formats(ctx, caller, request),
        g::REQ_enum_clipboard_formats => clipboard::enum_clipboard_formats(ctx, caller, request),
        g::REQ_release_clipboard => clipboard::release_clipboard(ctx, caller, request),
        g::REQ_get_clipboard_info => clipboard::get_clipboard_info(ctx, caller),
        g::REQ_set_clipboard_viewer => clipboard::set_clipboard_viewer(ctx, caller, request),
        g::REQ_add_clipboard_listener => clipboard::add_clipboard_listener(ctx, caller, request),
        g::REQ_remove_clipboard_listener => clipboard::remove_clipboard_listener(ctx, caller, request),
        g::REQ_update_rawinput_devices => req_input::update_rawinput_devices(ctx, caller, request),
        g::REQ_get_rawinput_buffer => req_input::get_rawinput_buffer(ctx, caller, request),
        g::REQ_alloc_user_handle => req_window::alloc_user_handle(ctx, caller, request),
        g::REQ_free_user_handle => req_window::free_user_handle(ctx, caller, request),
        _ => Reply::status(wire::STATUS_NOT_IMPLEMENTED),
    };
    if reply.error == wire::STATUS_NOT_IMPLEMENTED && ctx.first_use(id) {
        ctx.log.push(format!(
            "winsrvd: unimplemented request {name} pid={pid} tid={tid} data={}",
            request.data.len()
        ));
    }
    if reply.error != wire::STATUS_SUCCESS
        && reply.error != wire::STATUS_NOT_IMPLEMENTED
        && ctx.failure_loggable(id, reply.error)
    {
        ctx.log.push(format!(
            "winsrvd: request {name} failed status={:#x} pid={pid} tid={tid} data={}",
            reply.error,
            request.data.len()
        ));
    }
    reply
}
