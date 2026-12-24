# landstrip

Landstrip runs commands on Linux, macOS and Windows. It manages each command's
process tree, applies the resource limits you set, and uses optional shields to
restrict file and network access.

[landstrip(1)] documents the CLI, policy fields, monitor protocol and Varlink
service.

## Build

Use the Rust toolchain in [rust-toolchain.toml]. From `packages/landstrip`, run:

```sh
make all
```

Check the debug build on your host:

```sh
# Linux
target/debug/landstrip doctor -s container

# macOS
target/debug/landstrip doctor -s seatbelt

# Windows
target/debug/landstrip.exe doctor -s appcontainer
```

## Source layout

Keep shared modules in `src/`. For platform-specific code, preserve the module's
relative path under the most specific directory that applies:

- `src/host/posix/`: code shared by Unix hosts.
- `src/host/{apple,linux,windows}/`: code for one host.
- `src/arch/{arm64,x64}/`: CPU-specific code shared across hosts.
- `src/host/<host>/arch/<cpu>/`: code specific to both a host and a CPU.

`src/host/linux/machine/vm.rs` defines the common KVM interface and selects
`src/host/linux/arch/<cpu>/machine/vm.rs` for `arm64` (AArch64) or `x64`
(x86-64). ELF machine IDs live in `src/arch/<cpu>/elf.rs`.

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
per-run messages. Both interfaces work directly with the CLI.

`serve` provides `Diagnostics` and `Jobs` on all platforms. Linux also provides
`Attestation` for PID namespace and cgroup inspection. Call
`org.varlink.service.GetInterfaceDescription` to read a service interface from
the running executable.

Change `Sandbox` errors in `src/protocol/failure/schema.rs`, then regenerate the
interface from `packages/landstrip`:

```sh
interface=varlink/io.github.landstrip.Sandbox.varlink
cargo run --example sandbox_interface > "$interface.tmp" &&
  mv "$interface.tmp" "$interface"
```

## Linux runtime requirements

- `container` uses Landlock ABI 6 or later (upstream Linux 6.12) and seccomp.
- `machine` requires read and write access to `/dev/kvm` on x86-64 or AArch64.
- `-s container -s machine` applies Landlock and seccomp before VM creation.
  `-s machine -s container` applies them after the broker loads the guest.

Landstrip uses user, PID and mount namespaces to manage every Linux process
tree. For resource limits it tries a systemd scope, then a delegated cgroup,
then PID-only supervision. Each available cgroup controller applies its
`resources.memory`, `resources.cpu` or `resources.pids` limit. Run
`landstrip doctor` to see which controllers the host provides.

### Private application tree

Use `run -s container` with a runtime and an application directory to launch a
headless ELF program in a fresh root:

```sh
landstrip run -s container --runtime /opt/runtime --app /opt/demo \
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
`container`. The Debian 12 builder runs natively on the host CPU. For other
architectures, it uses a GNU cross-compiler and runs smoke tests under QEMU.
Both `landstrip` and the KVM broker link with mold. The AppImage in
`../../artifacts/` requires glibc 2.36 or later. Set
`APPIMAGE_EXTRACT_AND_RUN=1` to extract and run it without FUSE.

## Tests

Enable the `selftest` feature to build the randomized test runner:

```sh
# Linux
cargo run --features selftest -- selftest -s container

# macOS
cargo run --features selftest -- selftest -s seatbelt

# Windows
cargo run --features selftest -- selftest -s appcontainer
```

Use `--cases N` to set the number of cases per scenario and `--seed N` to repeat
a run. A failed case prints its own seed: use `--reproduce N SCENARIO` to rerun
just that case with the same build and shield. `make ci` at the repository root
also checks the npm packages and extensions.

## License

[LGPL-2.1-or-later](LICENSE)

[landstrip(1)]: man/man1/landstrip.1
[rust-toolchain.toml]: ../../rust-toolchain.toml
