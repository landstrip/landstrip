# landstrip

Native Landstrip CLI for Linux, macOS and Windows. See [landstrip(1)] for
commands, launch settings, policies, and protocols.

## Build

Use the Rust toolchain in [rust-toolchain.toml]. From `crates/landstrip`, run:

```sh
make all
```

Use `container` on Linux, `seatbelt` on macOS, or `appcontainer` on Windows. For
example, check the Linux debug build:

```sh
../../target/debug/landstrip doctor -s container
```

On Windows, use `../../target/debug/landstrip.exe`.

## Source layout

- `crates/landstrip-sandbox/`: policy documents, their lowering to access rules,
  and the traits every sandbox backend implements.
- `crates/landstrip-protocol/`: Varlink interfaces, their wire types, the launch
  document, and the monitor encoding.
- `crates/landstrip-linux/`: shared Linux kernel interfaces for path
  resolution, mediation, namespaces, supervision, and placement.
- `crates/landstrip-container/`: Landlock and seccomp mediation for the
  container shield.
- `crates/landstrip-machine/`: the KVM machine shield, guest memory, and
  syscall broker.
- `crates/landstrip-macos/`: the Seatbelt backend and native process
  supervision.
- `crates/landstrip-windows/`: the AppContainer and restricted-user
  backends.
- `crates/landstrip/`: the CLI, jobs, Varlink service, and sandbox backends.

Keep platform-specific code of this crate under the most specific directory that
applies:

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

See the [interface definitions](../landstrip-protocol/varlink) and [service
reference][Varlink service]. `Sandbox` defines the errors reported by
`Monitor.Fail`. See [Jobs] for an example `Jobs.Start` request.

Resolve an inline YAML policy:

```sh
printf '%s\0' '{"method":"io.github.landstrip.Policy.Resolve",
  "parameters":{"input":{"cwd":"/tmp","sources":[
    {"format":"yaml","document":"network: {allowNetwork: false}"}]}}}' |
  landstrip serve --stdio
```

See [manual examples] for Unix socket and Windows named pipe listeners.

Change `Sandbox` errors in `crates/landstrip-protocol/src/failure/schema.rs`,
then regenerate the interface from the repository root:

```sh
interface=crates/landstrip-protocol/varlink/io.github.landstrip.Sandbox.varlink
cargo run -p landstrip-protocol --example sandbox_interface > "$interface.tmp" &&
  mv "$interface.tmp" "$interface"
```

## Linux runtime requirements

See [Linux shields] for prerequisites and layering order. Run
`landstrip doctor -s machine` to check KVM access or `landstrip doctor` for the
[resource tier and cgroup controllers][resource limits]. See [Private
application tree] for `--runtime` and `--app` requirements.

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

Enable the `selftest` feature to build the randomized test runner. Use the same
shield as for `doctor` under [Build](#build). On Linux, for example:

```sh
cargo run --features selftest -- selftest -s container
```

Use `--cases N` to set the number of cases per scenario and `--seed N` to repeat
a run. A failed case prints its own seed: use `--reproduce N SCENARIO` to rerun
just that case with the same build and shield. `make ci` at the repository root
also checks the npm packages and extensions.

## License

[LGPL-2.1-or-later](LICENSE)

[landstrip(1)]: https://landstrip.github.io/landstrip.1.html
[Varlink service]: https://landstrip.github.io/landstrip.1.html#Varlink_service
[Jobs]: https://landstrip.github.io/landstrip.1.html#Jobs
[manual examples]: https://landstrip.github.io/landstrip.1.html#EXAMPLES
[Linux shields]: https://landstrip.github.io/landstrip.1.html#Linux
[resource limits]: https://landstrip.github.io/landstrip.1.html#Resource_limits
[Private application tree]:
  https://landstrip.github.io/landstrip.1.html#Private_application_tree
[rust-toolchain.toml]: ../../rust-toolchain.toml
