# Linux time ABI latency probe

The same dynamic ELF measures libc and explicit syscall paths for monotonic,
monotonic raw/coarse, realtime/coarse, boottime, and thread/process CPU time.
The probe pins to the same guest CPU and checks RDTSCP identity, exact timing
capacity and clock result contracts. It uses a serialized TSC bracket, not
the tested clock as the timer. The empty bracket and raw getpid are controls,
not values subtracted from quantiles. Three short in-guest calibration
intervals convert ticks to estimates; no cross-guest timestamp subtraction.
The writable result is flushed outside the cohort.

The auxv flag reports whether the ELF exposes a vDSO, not that each particular
libc call used it. If raw Linux and RustOS are similar but only Linux libc is
much faster, the relevant gap is the user fast path. See the
[Linux x86 ELF auxv documentation](https://docs.kernel.org/arch/x86/elf_auxvec.html)
and [Linux vDSO clock implementation](https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux.git/%2B/0275dc184aa007b260374af6d46fb15741c062a8/lib/vdso/gettimeofday.c).
An eventual RustOS vDSO must retain read-only authoritative time data, an
ordinary syscall fallback for clocks with no valid user source, and
clock-source switch/migration consistency. This benchmark does not add a vDSO.

As a separate untimed control, burn at least 20 ms of measured thread CPU
time on a sibling and join it. Check whether process CPU clock, self rusage and
times include the completed sibling. This separates lifetime accounting
correctness from syscall latency, and preserves any observed divergence.

In the matched 8-vCPU Cloud Hypervisor boot used for this investigation,
`clocksource-ready` reported a non-invariant-TSC source and SMP retained it
at the same approximately 3.99 GHz rate. The HAL uses KVM pvclock at this
rate when HPET is absent. A prototype that only exposes the calibrated TSC
is therefore not a measured fix for this configuration. A pvclock fast path
requires separately owned user-readable clock pages, a stable-flag and
sequence check, exact migration/source fallback, and the same exec/fork VMA
accounting as other user mappings. Never map the existing kernel slot array
as a shortcut.

Process time aggregates exact current-generation scheduler members and keeps
their settled execution when their slots are reclaimed. Linux process CPU
clock, `RUSAGE_SELF`, and `times()` share that source; thread reads retain the
thread source. This does not implement user/system attribution or waited
child accounting. The 8-vCPU signed comparison checks joined-worker retention,
not Linux-equivalent tail latency under concurrent readers.
