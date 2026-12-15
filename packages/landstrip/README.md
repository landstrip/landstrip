# landstrip

The native `landstrip` command runs a program in a sandbox on Linux, macOS and
Windows. The npm CLI and the Node.js API use this same executable. Each run has
its own filesystem and network policy. Landstrip does not save the policy or
permission decisions for later runs.

Use `landstrip doctor` to check the host and `landstrip check -p policy.json` to
validate a [JSON or YAML policy](../../README.md#usage). See
[landstrip(1)](man/man1/landstrip.1) for the rules each platform can enforce.

`run --monitor ENDPOINT` connects to a Varlink monitor supplied by the caller.
On Linux the monitor can answer permission requests during a policy run. On
macOS and Windows it receives only failure notifications.

## Linux

The Linux releases for x86-64 and arm64 are glibc AppImages. Each includes
`libssl.so.3`, `libcrypto.so.3` and a separate KVM broker. On systems without
FUSE, set `APPIMAGE_EXTRACT_AND_RUN=1` before starting Landstrip.

The default `container` backend requires Landlock ABI 6 or newer (upstream Linux
6.12 or later). It can also run a headless application with a private runtime
and application directory instead of a policy. The `machine` backend requires
read and write access to `/dev/kvm`. Check it with
`landstrip doctor --backend machine`.

The supervisor uses OpenSSL to generate the sandbox ID and fresh `AT_RANDOM`
bytes for each guest executable. The broker can restart on guest `exec` without
loading the bundled libraries. Guest `getrandom()` calls still use the kernel.

Both backends support `linux.resources` in the policy. `doctor` reports the
available cgroup controllers. A run fails before launch if the host cannot
enforce the requested memory, CPU or process limits.

`landstrip serve --listen unix:/absolute/path` starts an optional Varlink
service. [Diagnostics] runs the same host check as `doctor`. [Instances] lets
clients list, inspect, identify and stop the user's running sandboxes. Neither
`run` nor its monitor requires this service.

[Diagnostics]: ../landstrip-api/varlink/io.github.landstrip.Diagnostics.varlink
[Instances]: ../landstrip-api/varlink/io.github.landstrip.Instances.varlink

## Build

On Linux, install `pkg-config` and the OpenSSL development files (`libssl-dev`
on Debian and Ubuntu) before building from source.

```sh
make all
```

To build a Linux release, run `make package PLATFORMS=linux-arm64` or use
`linux-x64` from a clean checkout. The build runs in a Debian 12 container and
requires Docker with BuildKit or Apple `container`. The result in `artifacts/`
requires glibc 2.36 or later.

Default builds and release packages omit `selftest` and its Hegel dependency. To
run the generated tests from this directory:

```sh
cargo run --features selftest -- selftest
```

On Linux, pass `--backend container` or `--backend machine` after `selftest`.
Use `--seed` to repeat a run, `--cases` to set cases per scenario, or
`--reproduce BLOB SCENARIO` to replay a failure.

## License

Licensed under [LGPL-2.1-or-later](LICENSE).
