# landstrip

This package builds the `landstrip` binary that the CLI and the Node.js API run,
and ships its [man page](man/man1/landstrip.1). The binary enforces the policy
with KVM or Landlock/seccomp on Linux, Seatbelt on macOS, and AppContainer on
Windows. Run `landstrip --help` for the command list.

## Build

```sh
make all
```

Source builds enable the `selftest` feature by default. To build without the
`landstrip selftest` command or its Hegel dependency, run
`cargo build --no-default-features`. Release packages omit this feature.

## License

Licensed under [LGPL-2.1-or-later](LICENSE).
