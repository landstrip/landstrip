# landstrip

Run a command with restricted file and network access.

Landstrip supports Linux, macOS and Windows.

[landstrip(1)] documents the CLI, launch settings, access policies, monitor
protocol and Varlink service.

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

See the [interface definitions](varlink) and the [Varlink service] reference.
`Sandbox` defines the error names and parameters reported by `Monitor.Fail`.

See [Jobs] for a `Jobs.Start` request that captures output and limits memory.

Resolve an inline YAML policy:

```sh
printf '%s\0' '{"method":"io.github.landstrip.Policy.Resolve",
  "parameters":{"input":{"cwd":"/tmp","sources":[
    {"format":"yaml","document":"network: {allowNetwork: false}"}]}}}' |
  landstrip serve --stdio
```

See [manual examples] for Unix socket and Windows named pipe listeners.

Change `Sandbox` errors in `src/protocol/failure/schema.rs`, then regenerate the
interface from `packages/landstrip`:

```sh
interface=varlink/io.github.landstrip.Sandbox.varlink
cargo run --example sandbox_interface > "$interface.tmp" &&
  mv "$interface.tmp" "$interface"
```

## Linux runtime requirements

See [Linux shields] for prerequisites and layering order. Check KVM access with
`landstrip doctor -s machine`. Run `landstrip doctor` to see the host's
[resource tier and cgroup controllers][resource limits].

### Private application tree

See [Private application tree] for requirements and [manual examples] for a
`run -s container --runtime ... --app ...` example.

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

[landstrip(1)]: https://landstrip.github.io/landstrip.1.html
[Varlink service]: https://landstrip.github.io/landstrip.1.html#Varlink_service
[Jobs]: https://landstrip.github.io/landstrip.1.html#Jobs
[manual examples]: https://landstrip.github.io/landstrip.1.html#EXAMPLES
[Linux shields]: https://landstrip.github.io/landstrip.1.html#Linux
[resource limits]: https://landstrip.github.io/landstrip.1.html#Resource_limits
[Private application tree]:
  https://landstrip.github.io/landstrip.1.html#Private_application_tree
[rust-toolchain.toml]: ../../rust-toolchain.toml
