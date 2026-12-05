# DVM network TX custody witness

`dvm-network-tx-publication` executes the extracted production TX credit and
publication code with a concurrent modeled consumer. Loom tracks the actual
non-atomic test payload accesses; Shuttle checks the payload value. The test
also checks that a failed copy leaves the producer cursor unpublished.
`dvm-network-tx-custody` starts with an occupied one-slot ring, races consumer
retirement against a second production attempt and exact lease revocation, and
checks the production lease transitions and credit acquisition. Both use one
slot and one bounded attempt per participant; the producer serialization and
lease lock are model mutexes, not the kernel locks. The revocation witness does
not execute `authorized_lease`, publication guards, or actual grant/reset and
packet syscall callers. The second publication after revocation is prevented by
the modeled lock and production lease state, not established end-to-end.

The relay consumer is modeled, not Linux code. Neither proof covers RX, the
input ring, payload copying assembly, untrusted asynchronous shared-memory
writers, PCI/MMIO, IRQs, hardware cache coherence, or the scheduler. In
particular, the input drain's real mapping claim, record-copy lifetime and
revoke/unmap finish remain to be composed in an executable host seam; the
existing lower lifecycle and wake witnesses do not prove that composition.

The network zero-trust inventory still names `dvm_network.rs`, which retains
the lease import and revocation call. Its source-conformance checks do not pin
the ordering in the extracted `network_tx_ring.rs`; future source guards or
mutants for TX credit/publication must target that file and its production call
site rather than the former inline code.
