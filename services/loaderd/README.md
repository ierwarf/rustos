# PE image preparation

The loader receiver owns each executable snapshot ticket from OPEN through
terminal POLL or CANCEL. Only vfsd's snapshot workers run ahead. No ticket,
prepare handle, mutable image, placement loan or reply authority moves to a
helper thread.

After launch authorization, `pe_loader` begins the DLL registry snapshot while
it admits and materializes the sealed main image. It then loads `ntdll` alone:
a direct Wine `LdrInitializeThunk` skips native preload and import binding.
Otherwise `pe_pipeline` selects unique startup DLLs in registry order and keeps
at most two snapshot requests outstanding. Parsing overlaps the next fetch;
placement, relocation, import binding, mapping and process commit remain ordered.

Each OPEN is capped by both the original request deadline and the snapshot
hard limit. Only an empty, validated OPEN `EAGAIN` permits one retry with the
same end instant. A refused lookahead reduces the rest of the batch to one
slot. Transport errors and terminal failures are not replayed. Dropping the
window cancels pending jobs and closes any unconsumed local descriptors.

Host checks: `cargo test -p loaderd --lib` and `cargo check -p loaderd --bin loaderd`.
