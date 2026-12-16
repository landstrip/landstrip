# @landstrip/landstrip

The `landstrip` command runs a program in a new sandbox for each invocation. It
neither installs nor requires a daemon.

## Installation

```sh
npm install --save-dev @landstrip/landstrip
```

The npm wrapper requires Node.js 18 or later. Leave optional dependencies
enabled so npm can install the native executable for Linux, macOS, or Windows on
x64 or arm64.

On Linux, the executable is an AppImage that requires glibc 2.36 or later. To
check the host without FUSE, run:

```sh
APPIMAGE_EXTRACT_AND_RUN=1 npx landstrip doctor
```

## Commands

On Linux or macOS, save the [example policy](../../README.md#usage) as
`policy.json`. Check the host, validate the policy, then run the test suite:

```sh
npx landstrip doctor
npx landstrip check -p policy.json
npx landstrip run -p policy.json -- cargo test
```

`-p` reads JSON by default. For YAML, add `--policy-format yaml`. Repeat `-p` to
merge policies in order. `resolve` prints the merged policy with paths resolved,
without checking host support.

`doctor`, `check`, and `resolve` each write one Varlink reply to standard
output: UTF-8 JSON followed by a NUL byte. `run` passes the standard streams to
the program and returns its exit status.

## Per-run monitor

`run --monitor ENDPOINT` connects to a monitor supplied by the caller. If the
connection fails, the program does not start. On Linux, the monitor can receive
denial reports and answer permission requests while the program runs. On macOS
and Windows, it receives only Landstrip failures.

Use `unix:/absolute/path` on Linux or macOS, or `pipe:NAME` on Windows. The npm
wrapper forwards standard input, output, and error, but **does not forward extra
inherited file descriptors**. For `--monitor fd:N` or `--inherit` on Linux or
macOS, invoke the native executable directly. To locate it, run:

```sh
node -p "require('@landstrip/landstrip').binaryPath()"
```

## Varlink service

`serve --listen ENDPOINT` listens for clients in the foreground. It does not
provide the monitor used by `run`. It serves one client at a time, disconnects
idle clients after 5 seconds, and limits each request to 64 KiB including the
terminating NUL byte.

- Linux and macOS: `npx landstrip serve --listen unix:/absolute/path` creates a
  Unix domain stream socket with mode `0600`. The path must not already exist.
  `SIGINT`, `SIGTERM`, or `SIGHUP` stops the service and removes the socket.
- Windows: `npx landstrip serve --listen pipe:NAME` creates a local duplex named
  pipe at `\\.\pipe\NAME` for the current user only. Press Ctrl+C to stop the
  service. For both `--listen` and `--monitor`, use a bare name of 1 to 247
  ASCII letters, digits, hyphens, underscores, or periods, excluding `.` and
  `..`.

On all platforms, `io.github.landstrip.Diagnostics.Doctor` returns the same
report as `landstrip doctor`. `org.varlink.service` provides introspection. Only
Linux supports `--backend`, file descriptor passing in service requests, and
`io.github.landstrip.Instances` to list, inspect, identify, or stop running
sandboxes.

## See also

- [landstrip(1)](../landstrip/man/man1/landstrip.1) describes policy rules,
  monitor messages, and platform limits.
- For Node.js applications, install
  [`@landstrip/landstrip-api`](../landstrip-api/README.md). It depends on this
  package.

## License

The wrapper is [Apache-2.0](LICENSE). The native executables are
[LGPL-2.1-or-later](../landstrip/LICENSE).
