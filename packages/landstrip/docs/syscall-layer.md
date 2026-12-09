# Syscall layer evaluation

## Decision

Do not replace Landstrip's Linux syscall layer with rustix. Keep nix for process
and signal calls that must cooperate with libc. Consider rustix for individual
groups of host calls. The KVM backend still has to implement the Linux syscall
interface seen by the guest. This evaluation adds no dependency.

## What rustix can replace

rustix 1.1.6 has wrappers for host filesystem, descriptor, mount, and socket
operations. Its raw Linux backend supports Landstrip's Linux architectures,
x86-64 and AArch64. The wrappers can own file descriptors and check flags
without taking over process creation or signal handling.

rustix leaves `fork`, `clone`, `clone3`, `sigaction`, `sigaltstack`, and
`sigprocmask` out of its normal API because they interact with libc. The hidden
`runtime` module is unstable, and some of its calls cannot coexist with libc. Do
not use it to replace libc-aware calls in a program that uses Rust's standard
library.

## What stays

- `src/platform/linux/namespace.rs` uses `clone` to create the namespaces. The
  code that runs in the child must still meet the restrictions after `clone`.
- `src/platform/linux/signals.rs` preserves the calling thread's signal mask
  while forwarding signals through signalfd.
- The KVM backend reads guest registers, checks guest memory, lays out signal
  frames, and returns results using the guest's Linux ABI. Wrappers for host
  syscalls do not do any of that work.
- Selftests pass bad syscall arguments and faulting addresses to the kernel.
  Wrappers that reject those arguments first would test the wrapper instead.

At the time of this review, `src/platform/linux` had 16 direct `libc::syscall`
calls, including seccomp, mount, pidfd, `openat2`, namespace, and capability
operations. Counting only calls spelled `libc::syscall` does not measure how
much unsafe code a replacement removes.

## Requirements for a narrower change

1. Replace a group of related host calls together. Do not scatter conversions
   between nix errors, rustix errors, and raw errno across that group.
2. Preserve descriptor ownership, rejection of unknown flags, and kernel errno
   values. Keep host pointers distinct from guest addresses.
3. Keep the existing libc-aware process and signal calls. Do not use the hidden
   rustix runtime API.
4. Review the unsafe code and conversions removed, not just moved.
5. Run both Linux backend selftests and the existing cross-target checks.

Sources: rustix 1.1.6 [overview], [libc exclusions], and [runtime source]
(commit `4a563ad6`). This was a source review, not a port or a benchmark.

[overview]: https://docs.rs/crate/rustix/1.1.6
[libc exclusions]:
  https://docs.rs/rustix/1.1.6/rustix/not_implemented/libc_internals/
[runtime source]: https://docs.rs/crate/rustix/1.1.6/source/src/runtime.rs
