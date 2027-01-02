# landstrip

Native Landstrip CLI for Linux, macOS and Windows. See [landstrip(1)] for
commands, launch settings, policies, and protocols.

## Build

Use the Rust toolchain in [rust-toolchain.toml]. From the repository root, run:

```sh
make all
```

Use `container` on Linux, `seatbelt` on macOS, or `appcontainer` on Windows. For
example, check the Linux debug build:

```sh
target/debug/landstrip doctor -s container
```

On Windows, use `target/debug/landstrip.exe`.

## Source layout

All workspace packages live under `crates/`. From the repository root,
`cargo build` and `cargo run` select `landstrip` by default.

- `landstrip/`: CLI, jobs, Varlink service, selftest and host dispatcher.
- `landstrip-sandbox/`: policies, access rules, and common backend traits.
- `landstrip-protocol/`: Varlink interfaces, wire types, launch document, and
  monitor encoding.
- `landstrip-linux/`: shared kernel interfaces for path resolution, mediation,
  namespaces, supervision, and placement in `src/host/linux/`. Both brokers use
  `landstrip_linux::mutations`: `mutations.rs` declares the common filesystem
  operations; `src/host/linux/arch/x64/` adds x86-64 calls to the same table.
- `landstrip-container/`: Landlock and seccomp mediation in `src/host/linux/`.
  Its `arch/arm64/` and `arch/x64/` modules select the syscall ABI, seccomp
  rules, and native ELF machine ID at compile time.
- `landstrip-machine/`: KVM shield with a syscall broker and guest memory in
  `src/host/linux/`, plus a payload loader. `src/host/linux/arch/<cpu>/` holds
  KVM, ptrace, and syscall ABI code. Host-independent ELF machine IDs live in
  `src/arch/<cpu>/elf.rs` for `arm64` (AArch64) and `x64` (x86-64).
- `landstrip-apple/`: Seatbelt profiles and native process supervision in
  `src/host/apple/`, shared across both CPUs.
- `landstrip-windows/`: `AppContainer` and restricted-user backends, plus Win32
  support, in `src/host/windows/`, shared across both CPUs.

## Install on Unix

`make install` builds in release mode and uses `jq` to find the executable
in Cargo's JSON output.

```sh
make install PREFIX="$HOME/.local"
```

It installs these files under `PREFIX` (default `/usr/local`):

- `bin/landstrip`
- `share/man/man1/landstrip.1`
- `share/landstrip/varlink/*.varlink`

Set `DESTDIR` to stage a package. Use the same settings for `make uninstall`.

## Varlink interfaces

See the [interface definitions](../crates/landstrip-protocol/varlink) and
[service reference][Varlink service]. `Sandbox` defines the errors reported by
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
varlink=crates/landstrip-protocol/varlink
interface=$varlink/io.github.landstrip.Sandbox.varlink
cargo run -p landstrip-protocol --example sandbox_interface \
  > "$interface.tmp" &&
  mv "$interface.tmp" "$interface"
```

## Native packages

Run `make package PLATFORMS=darwin-arm64` to build one target, or omit
`PLATFORMS` to build all six. Packaging uses Bash, Git, Cargo, `jq`, tar and
either `sha256sum` or `shasum`. Creating Darwin and Windows archives also
requires gzip. Non-Linux cross builds use cargo-zigbuild. Staging prebuilt
archives skips the cross-compiler check. Packaging does not read npm manifests.

Each file under `artifacts/` has a SHA-256 receipt and a source commit ID
in adjacent `.sha256` and `.commit` files. Darwin and Windows archives
contain one executable. Linux ships an AppImage.

### Publish

For a coordinated release of all five repositories, follow the
[Landstrip release guide](../release/README.md). The targets below apply
only to the native repository.

Run `make publish-check VERSION=X.Y.Z` at the clean release commit before
creating the tag. Use `.git/releases/X.Y.Z/` or pass `ASSETS=/absolute/path`
to both targets. The directory must contain only the six packages and their
twelve receipts. The check uses Bash, Git, `jq`, `gh`, Cargo, tar, curl and
`sha256sum` or `shasum`. It runs `cargo owner --list` to check credential
lookup, not permission to publish. It creates no release and uploads nothing.

If the crates.io index returns 404, both targets allow a first publication
only if the crates.io API also returns 404 and names that crate as missing.

The signed tag `X.Y.Z` must point to `HEAD`. Include `landstrip: <full SHA>`
and the output of `LC_ALL=C shasum -a 256 *` from the asset directory in its
message. Once the same tag is on `origin` and verified by GitHub, run
`make publish VERSION=X.Y.Z`. This checks the draft assets and publishes the
eight crates in dependency order before making the release public.

Retry with the same checkout, toolchain and assets after an interruption.
The publisher compares downloaded assets with the signed checksums and checks
crates.io index checksums against freshly packaged `.crate` files. It never
replaces an existing upload.

## Linux runtime requirements

All jobs require cgroup v2 and either a systemd manager that can create a
scope or a writable delegated cgroup. This also applies without a shield.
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
Both `landstrip` and the KVM broker link with mold. See the [launcher guide]
for runtime requirements.

## Tests

Enable the `selftest` feature to build the randomized test runner. Use the same
shield as for `doctor` under [Build](#build). On Linux, for example:

```sh
cargo run --features selftest -- selftest -s container
```

Use `--cases N` to set the number of cases per scenario and `--seed N` to repeat
a run. A failed case prints its own seed: use `--reproduce N SCENARIO` to rerun
just that case with the same build and shield.

`make ci` checks the native CLI, Varlink service, interface definitions,
formatting and lints. It uses Bash, Git, `jq` and `timeout`. On Windows, run
it in Git Bash with GNU `timeout` on your path before the Windows command.

## License

[LGPL-2.1-or-later](../LICENSE)

[landstrip(1)]: https://landstrip.github.io/landstrip.1.html
[launcher guide]:
  https://www.npmjs.com/package/@landstrip/landstrip#installation
[Varlink service]: https://landstrip.github.io/landstrip.1.html#Varlink_service
[Jobs]: https://landstrip.github.io/landstrip.1.html#Jobs
[manual examples]: https://landstrip.github.io/landstrip.1.html#EXAMPLES
[Linux shields]: https://landstrip.github.io/landstrip.1.html#Linux
[resource limits]: https://landstrip.github.io/landstrip.1.html#Resource_limits
[Private application tree]:
  https://landstrip.github.io/landstrip.1.html#Private_application_tree
[rust-toolchain.toml]: ../rust-toolchain.toml
