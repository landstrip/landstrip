# landstrip

`landstrip` runs a program in a sandbox on Linux, macOS, or Windows. The npm
launcher and Node.js API use this executable. See [landstrip(1)] for command
syntax, policy rules, and exit status.

## Build

Use the Rust toolchain specified in [rust-toolchain.toml]. On Linux, install
`pkg-config` and the OpenSSL development files (`libssl-dev` on Debian and
Ubuntu).

```sh
make all
target/debug/landstrip doctor container
```

On Unix, `make install` builds the release executable and installs it and the
manual under `/usr/local`. Set `PREFIX` to change the installation prefix or
`DESTDIR` to stage the files. `make uninstall` removes both files.

## Commands

Specify `container`, `machine` or both on Linux, `container` on macOS, or
`appcontainer` or `restricted-user` on Windows. The examples below use
`container` on Linux and macOS.

```sh
landstrip check container -p policy.json
landstrip run container -p policy.json -- cargo test
```

See the [example policy](../../README.md#usage) for Linux and macOS.
`run SHIELD --monitor ENDPOINT` connects to the caller's monitor. Only Linux
policy runs support permission requests. Other runs report failures only.

## Varlink service

`serve` runs in the foreground. Neither `run` nor its monitor requires the
service. Specify a new socket path in a private directory on Unix or a local
pipe name on Windows:

```sh
# Linux and macOS
landstrip serve container --listen unix:/absolute/path

# Windows
landstrip serve appcontainer --listen pipe:landstrip
```

[Diagnostics] reports the same capabilities as `doctor`. On Linux, [Instances]
also provides access to running sandboxes. Query `org.varlink.service.GetInfo`
for the interfaces available on the host.

## Linux

The `container` shield requires Landlock ABI 6 or later (upstream Linux 6.12).
The `machine` shield requires read and write access to `/dev/kvm`. Use
`landstrip doctor machine` to check it. Both shields enforce `linux.resources`
limits through cgroups.

Use `container,machine` to confine VM setup or `machine,container` to apply
container restrictions after loading the guest. Both activate before guest
execution. Syscalls always reach the machine broker before host enforcement.
Private filesystems require `container` alone.

The x86-64 and arm64 release AppImages require glibc 2.36 or later. Each
includes `libssl.so.3`, `libcrypto.so.3`, and a separate KVM broker. Without
FUSE, set `APPIMAGE_EXTRACT_AND_RUN=1`.

To build an AppImage, run `make package PLATFORMS=linux-arm64` or substitute
`linux-x64`. The build uses a clean checkout, a Debian 12 container, and either
Docker with BuildKit or Apple `container`. Output goes to `../../artifacts/`.

## Tests

Default and release builds omit `selftest` and its Hegel dependency. From this
directory, run:

```sh
cargo run --features selftest -- selftest container
```

Replace `container` with the shield you want to test. Use `--seed` to repeat a
run, `--cases` to set cases per scenario, or `--reproduce BLOB SCENARIO` to
replay a failure. `make ci` at the repository root also checks the extensions.

## License

[LGPL-2.1-or-later](LICENSE)

[landstrip(1)]: man/man1/landstrip.1
[rust-toolchain.toml]: ../../rust-toolchain.toml
[Diagnostics]: ../landstrip-api/varlink/io.github.landstrip.Diagnostics.varlink
[Instances]: ../landstrip-api/varlink/io.github.landstrip.Instances.varlink
