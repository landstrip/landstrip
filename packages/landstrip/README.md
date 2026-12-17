# landstrip

The native `landstrip` executable runs commands under a file and network policy.
[landstrip(1)] documents the command line, policy fields, monitor protocol, and
Varlink service.

## Build

Use the Rust toolchain in [rust-toolchain.toml]. Linux builds also require
`pkg-config` and the OpenSSL development files (`libssl-dev` on Debian and
Ubuntu). From `packages/landstrip`, run:

```sh
make all
```

Check the debug build on your host:

```sh
# Linux
target/debug/landstrip doctor container

# macOS
target/debug/landstrip doctor seatbelt

# Windows
target/debug/landstrip.exe doctor appcontainer
```

## Install on Unix

```sh
make install PREFIX="$HOME/.local"
```

`make install` builds the release executable and installs these files under
`PREFIX` (default `/usr/local`):

- `bin/landstrip`
- `share/man/man1/landstrip.1`
- `share/landstrip/varlink/*.varlink`

Set `DESTDIR` to stage a package. Use the same settings for `make uninstall`.

## Varlink interfaces

The [interface definitions](varlink) describe the wire format for clients in any
language. `Sandbox` defines command replies and errors. `Monitor` defines
per-run messages. Neither interface requires a running service.

`serve` provides `Diagnostics` on all platforms and `Instances` on Linux. Call
`org.varlink.service.GetInterfaceDescription` to read a service interface from
the running executable.

## Linux runtime requirements

- `container` uses Landlock ABI 6 or later (upstream Linux 6.12) and seccomp.
- `machine` requires read and write access to `/dev/kvm` on x86-64 or AArch64.
- `container,machine` applies Landlock and seccomp before VM creation.
  `machine,container` applies them after the broker loads the guest.

All four selections use user, PID, and mount namespaces. `doctor` reports the
available cgroup controllers for `linux.resources`.

### Private application tree

Use `run container` with a runtime and an application directory to launch a
headless ELF program in a fresh root:

```sh
landstrip run container --runtime /opt/runtime --app /opt/demo \
  -- /app/bin/demo
```

The program sees `/opt/runtime` at `/usr` and `/opt/demo` at `/app`, both
read-only. It starts in `/app` with an empty, writable `/tmp`.

### AppImages

```sh
make package PLATFORMS=linux-arm64
make package PLATFORMS=linux-x64
```

Packaging requires a clean checkout and either Docker with BuildKit or Apple
`container`. The build runs in Debian 12 and writes to `../../artifacts/`. Each
AppImage includes `libssl.so.3`, `libcrypto.so.3`, and a separate KVM broker.
The host needs glibc 2.36 or later. Set `APPIMAGE_EXTRACT_AND_RUN=1` to run from
an extracted image as an alternative to a FUSE mount.

## Tests

Enable the `selftest` feature to build the test runner and its Hegel dependency:

```sh
# Linux
cargo run --features selftest -- selftest container

# macOS
cargo run --features selftest -- selftest seatbelt

# Windows
cargo run --features selftest -- selftest appcontainer
```

Use `--cases N` to set the number of cases per scenario, `--seed N` to repeat a
run, or `--reproduce BLOB SCENARIO` to replay a failure. `make ci` at the
repository root also checks the npm packages and extensions.

## License

[LGPL-2.1-or-later](LICENSE)

[landstrip(1)]: man/man1/landstrip.1
[rust-toolchain.toml]: ../../rust-toolchain.toml
