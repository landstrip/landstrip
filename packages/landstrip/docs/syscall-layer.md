# Linux system call wrappers

Landstrip uses nix for process and signal operations that interact with libc.
The KVM backend implements the guest Linux system call ABI independently of the
host wrappers.

## Host operations

The Varlink service uses rustix to receive file descriptors. Its ancillary
buffer owns the descriptors delivered by `recvmsg`, including those in a
truncated control message. Dropping the buffer closes unclaimed descriptors.

rustix leaves `fork`, `clone`, `clone3`, `sigaction`, `sigaltstack`, and
`sigprocmask` out of its normal API because they interact with libc. The hidden
`runtime` module is unstable, and some of its calls cannot coexist with libc. Do
not use it to replace libc-aware calls in a program that uses Rust's standard
library.

## Operations outside the wrapper API

- `src/platform/linux/namespace.rs` uses `clone` to create the namespaces. The
  code that runs in the child must still meet the restrictions after `clone`.
- `src/platform/linux/signals.rs` preserves the calling thread's signal mask
  while forwarding signals through signalfd.
- The KVM backend reads guest registers, checks guest memory, lays out signal
  frames, and returns results using the guest's Linux ABI. Wrappers for host
  syscalls do not do any of that work.
- Selftests pass bad syscall arguments and faulting addresses to the kernel.
  Wrappers that reject those arguments first would test the wrapper instead.

## Criteria for replacing wrappers

1. Replace a group of related host calls together. Do not scatter conversions
   between nix errors, rustix errors, and raw errno across that group.
2. Preserve descriptor ownership, rejection of unknown flags, and kernel errno
   values. Keep host pointers distinct from guest addresses.
3. Keep the existing libc-aware process and signal calls. Do not use the hidden
   rustix runtime API.
4. Review the unsafe code and conversions removed, not just moved.
5. Run both Linux backend selftests and the existing cross-target checks.

Sources: rustix 1.1.6 [overview], [libc exclusions], and [runtime source]
(commit `4a563ad6`).

[overview]: https://docs.rs/crate/rustix/1.1.6
[libc exclusions]:
  https://docs.rs/rustix/1.1.6/rustix/not_implemented/libc_internals/
[runtime source]: https://docs.rs/crate/rustix/1.1.6/source/src/runtime.rs
