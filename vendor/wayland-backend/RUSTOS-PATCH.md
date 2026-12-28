# RustOS patch to wayland-backend 0.3.15

Upstream `dispatch_single_client` drains a client until `WouldBlock`, so a chatty
client cannot be bounded by the compositor. This vendored crate adds two entry
points (rust backend only):

- `Backend::dispatch_single_client_limited(data, client, max_requests) -> io::Result<(dispatched, exhausted)>`
  dispatches at most `max_requests` requests; `exhausted` says the limit (not an
  empty socket) stopped it, so the client may still hold requests in the
  backend's in-memory buffer that the poll fd will not report again.
- `Backend::ready_clients(max) -> io::Result<Vec<ClientId>>`
  services blocked output on writable readiness and reports clients needing
  input dispatch without reading their socket. `EPOLLOUT` is armed only while
  a flush is blocked; it cannot trigger an input dispatch by itself.
- `common_poll.rs` tolerates a newly created object already removed from
  `client.map` when a request/bind handler sends a destructor event on it
  before returning its `ObjectData`.

The patch touches `src/rs/server_impl/{client,common_poll,handle}.rs` and
`src/server_api.rs`. Owner contract: `docs/ai/abi/wayland.md`. Remove this patch
when upstream provides bounded dispatch and equivalent blocked-output progress.
