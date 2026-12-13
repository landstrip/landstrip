# landstrip

This directory builds `landstrip`, the program that runs a command under a
filesystem and network policy. The npm CLI and Node.js API use this binary. See
[landstrip(1)](man/man1/landstrip.1) for policy rules and options.

Run `landstrip doctor` to check whether the sandbox can run on this host. On
Linux, use `landstrip doctor --backend machine` to check the optional KVM mode,
which needs read and write access to `/dev/kvm`. The default mode needs Landlock
ABI 6 or newer (upstream Linux 6.12 or later).

On Linux, `landstrip serve --listen unix:/absolute/path` serves the same check
as the [Diagnostics] Varlink interface, and lists, identifies, and stops the
caller's running sandboxes through the [Instances] interface. Clients such as
`varlinkctl` can query it until the process receives SIGINT, SIGTERM, or SIGHUP.

[Diagnostics]: ../landstrip-api/varlink/io.github.landstrip.Diagnostics.varlink
[Instances]: ../landstrip-api/varlink/io.github.landstrip.Instances.varlink

## Build

```sh
make all
```

Source builds include `landstrip selftest`. Release packages omit it and its
Hegel dependency. To omit both in a source build:

```sh
cargo build --no-default-features
```

## License

Licensed under [LGPL-2.1-or-later](LICENSE).
