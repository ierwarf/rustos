# Opt-in patched passt for KVM

RustOS still defaults to slirp. This helper only changes the virtual Linux
DVM's `dvm-net` backend when explicitly used as `KVM_QEMU_BIN`. It uses QEMU
passt **stream** mode, IPv4, guest address `10.0.2.15`, and the existing
`10.0.2.2` host-loopback convention. It does not enable incoming port
forwarding. Use it only for a DVM trusted to reach the host's loopback services.

Obtain upstream [passt](https://passt.top/passt/) at tag
`2026_10_02.cba3570` (`cba357068dc586e7540971eb40bb56c5e62c4de1`), then:

```sh
tools/kvm-passt/build.sh /path/to/passt-checkout
KVM_QEMU_BIN="$PWD/tools/kvm-passt/qemu.sh" cargo xtask kvm-smoke \
    --gui-dvm-surfaces --dvm-network-shmem --dvm-block-shmem --exercise-network
```

The build verifies the exact source revision, exports that commit to a private
build directory and applies the patch there. It installs only
`build/kvm-passt/passt`, does not install a system package or alter the checkout,
and does not replace the signed RustOS or DVM images. Remove the
`KVM_QEMU_BIN` override to return to slirp.

## Why the patch exists

The upstream local/low-RTT path advertises the host TCP peer's receive window
without bounding it by available space in passt's own host socket send queue.
On a short nonblocking `sendmsg`, passt only ACKs the accepted prefix and
abandons the unforwarded bytes. The ACK can split a segment that was already
visible in QEMU's capture. Its duplicate-ACK pair may not reach the sender's
fast-retransmit threshold, so a healthy local transfer pauses for a full RTO.

The patch uses passt's existing send-queue-aware window calculation for local
and low-RTT connections too. Its scaled-credit subtraction saturates at zero
instead of wrapping when queued memory exceeds the usable budget. It makes no
change to RustOS's TCP retransmission policy or to the shared DVM rings. It is
specific to this upstream source revision; re-audit the window and short-write
semantics before carrying it to another version. See the RustOS
[session record](../../docs/ai/session-handoff.md#network-speed-distinguish-passt-partial-ack-from-link-loss-2026-12-02)
for benchmark scope and remaining limits.
