# @landstrip/landstrip

This package installs the native `landstrip` command for Linux, macOS or Windows
on x64 or arm64. The npm wrapper requires Node.js 18 or newer. The native
command runs each program in a new sandbox without a background service.

## Install

```sh
npm install --save-dev @landstrip/landstrip
```

On Linux the package installs an AppImage for glibc 2.36 or later. If FUSE is
unavailable, run `APPIMAGE_EXTRACT_AND_RUN=1 npx landstrip doctor` to check the
host without mounting the image.

## Usage

The command accepts JSON or YAML policies. On Linux or macOS, save the
[example policy](../../README.md#usage) as `policy.json`. Check the host and the
policy, then run the command:

```sh
npx landstrip doctor
npx landstrip check -p policy.json
npx landstrip run -p policy.json -- cargo test
```

`doctor`, `check` and `resolve` write a single NUL-terminated Varlink reply to
standard output. `run` passes through the program's standard output and error.
Use `run --monitor ENDPOINT` for separate diagnostics and, on Linux, permission
requests. The optional Linux `serve` command is independent of the monitor.

See [landstrip(1)](../landstrip/man/man1/landstrip.1) for policy rules, monitor
endpoints and platform limits. For Node.js programs, install
[`@landstrip/landstrip-api`](../landstrip-api/README.md) instead. It includes
this package as a dependency.

## License

[Apache-2.0](LICENSE); native binaries are
[LGPL-2.1-or-later](../landstrip/LICENSE).
