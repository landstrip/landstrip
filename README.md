# Landstrip

Landstrip runs a command in an operating system sandbox on Linux, macOS and
Windows. Like [Bubblewrap](https://github.com/containers/bubblewrap), it sets up
a new sandbox for each invocation. No background service is required.

A JSON or YAML policy specifies which files the command may read or write and
which network connections it may make. The format extends the policy used by
[Anthropic Sandbox Runtime](https://github.com/anthropics/sandbox-runtime). The
rules Landstrip can enforce depend on the operating system.

On Linux, Landstrip can pause a system call and ask the program that launched it
for permission over [Varlink](https://varlink.org/). A coding agent, for
example, can ask the user before letting a build write outside the project. If
the user agrees, the build continues without a restart. Neither the policy nor
the decision carries over to the next run.

Landstrip 0.24 is experimental. Do not rely on it as the sole security boundary
for untrusted code. The policy format and interfaces may change between 0.x
releases.

## Install

    npm install --save-dev @landstrip/landstrip

## Usage

Save this as `policy.json`. Windows also needs explicit read grants for the
executable and its dependencies.

```json
{
  "filesystem": {
    "allowWrite": ["."],
    "denyWrite": ["**/.env", "**/*.pem"],
    "denyRead": ["~/.ssh"],
    "allowRead": ["~/.ssh/config"]
  },
  "network": {
    "allowNetwork": false,
    "allowLocalBinding": false
  }
}
```

```sh
npx landstrip run -p policy.json -- cargo test
npx landstrip check -p policy.json
npx landstrip doctor
```

`run` leaves the command's stdout and stderr alone. `check` and `doctor` write
Varlink replies: JSON followed by a NUL byte. Use `run --monitor ENDPOINT` to
send run events to a caller-owned Unix socket or Windows named pipe. Linux
policy runs can also request permission over this endpoint. On Linux,
`serve --listen unix:/absolute/path` serves the host check and the caller's
running sandboxes to Varlink clients such as `varlinkctl`.

The Linux container backend can run an app against a caller-supplied runtime
instead of the host filesystem:

```sh
landstrip run --runtime /path/to/runtime --app /path/to/app -- /app/bin/demo
```

This mode mounts the runtime at `/usr` and the app at `/app`, both read-only,
and provides a fresh writable `/tmp` on each launch. To exchange bytes with the
program, pass one already-connected Unix stream socket with `--inherit FD`. The
program gets the same descriptor number; ancillary messages, including file
descriptor passing, are blocked. `--monitor` remains for diagnostics only. This
mode does not replace Bubblewrap for desktop apps.

See [landstrip(1)](packages/landstrip/man/man1/landstrip.1) for policy rules,
platform limits, and the monitor protocol.

## Packages

- [`landstrip`](packages/landstrip): native sandbox and man page
  (LGPL-2.1-or-later).
- [`@landstrip/landstrip`](packages/landstrip-cli): npm command-line installer
  (Apache-2.0).
- [`@landstrip/landstrip-api`](packages/landstrip-api): Node.js library
  (Apache-2.0).
- [`opencode-landstrip`](packages/opencode-landstrip): OpenCode plugin
  (Apache-2.0).
- [`pi-landstrip`](packages/pi-landstrip): Pi extension (Apache-2.0).
