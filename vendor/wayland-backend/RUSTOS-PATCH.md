# RustOS patch to wayland-backend 0.3.15

Upstream `dispatch_single_client` drains a client until `WouldBlock`, so a chatty
client (Chrome) cannot be bounded by the compositor. This copy of the unmodified
0.3.15 crate adds exactly two entry points (rust backend only):

- `Backend::dispatch_single_client_limited(data, client, max_requests) -> io::Result<(dispatched, exhausted)>`
  dispatches at most `max_requests` requests; `exhausted` says the limit (not an
  empty socket) stopped it, so the client may still hold requests in the
  backend's in-memory buffer that the poll fd will not report again.
- `Backend::ready_clients(max) -> io::Result<Vec<ClientId>>`
  non-consuming, level-triggered readiness query of the backend's poll set.

Every other file is byte-identical to the registry crate. Diff against
`wayland-backend-0.3.15`: `src/rs/server_impl/common_poll.rs`, `src/server_api.rs`.
Owner contract: `docs/ai/abi/wayland.md` (work budget). Drop this directory and the
`[patch.crates-io]` entry in the root `Cargo.toml` once upstream offers a bounded
dispatch.
