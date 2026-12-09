# Syscall layer evaluation

## Decision

Do not adopt rustix as Landstrip's **single** syscall layer. Keep nix for
libc-coordinated process and signal operations, and keep the explicit guest ABI
boundary. Consider migrations of individual host operations separately.
This evaluation does not introduce another syscall dependency.

## Evidence

The rustix 1.1.6 sources served by GitHits at commit `4a563ad6` describe
safe, descriptor-owning wrappers, typed flags, and `Result`-based errors.
Its raw Linux backend supports both Landstrip Linux architectures. These
properties suit filesystem, descriptor, mount, and socket operations.

However, rustix explicitly lists `fork`, `clone`, `clone3`, `sigaction`,
`sigaltstack`, and `sigprocmask` among operations outside its normal API because
they interact with libc internals. Its experimental `runtime` module is hidden,
unstable, and warns that some operations cannot coexist with libc. That module
is not an acceptable replacement in a Rust standard-library process.

Local requirements include:

- `platform/linux/namespace.rs`: namespace creation with `clone` and an explicit
  child execution contract.
- `platform/linux/signals.rs`: blocking and restoring the libc signal mask while
  forwarding signals through signalfd.
- The machine broker: guest registers, guest-memory validation, kernel signal
  frames, and raw syscall return encoding. A safe host wrapper does not replace
  these guest ABI obligations.
- The selftest probes: deliberately malformed syscall arguments and faulting
  memory. Replacing these with wrappers that reject inputs before the kernel
  would change what the tests exercise.

There are 16 direct `libc::syscall` call sites in `src/platform/linux` at this
review, not the original task's crate-wide estimate of 77. They include seccomp,
mount operations, pidfds, `openat2`, namespace creation, and capabilities.
Eliminating that spelling alone is not evidence that the underlying unsafe
contracts have disappeared.

## Acceptance criteria for a narrower migration

1. Replace an entire host-operation family, rather than adding conversions
   between nix, rustix, and syscalls errno types at every call site.
2. Preserve descriptor ownership, unknown flag rejection, kernel errno values,
   and the distinction between host pointers and guest addresses.
3. Retain libc-aware signal and process operations. Do not use rustix's hidden
   runtime APIs to claim complete coverage.
4. Measure removed unsafe blocks and conversion code; do not count merely
   relocated unsafe code as a reduction.
5. Pass both Linux backend selftests and the existing cross-target checks.

Sources: rustix [overview], [libc exclusions], and [runtime source]. The source
inspection establishes API constraints; no rustix migration or runtime benchmark
was performed.

[overview]: https://docs.rs/crate/rustix/1.1.6
[libc exclusions]:
  https://docs.rs/rustix/1.1.6/rustix/not_implemented/libc_internals/
[runtime source]: https://docs.rs/crate/rustix/1.1.6/source/src/runtime.rs
