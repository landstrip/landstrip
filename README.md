# Landstrip

Landstrip runs commands in an OS-level sandbox for Linux, macOS and Windows:

1. Comparable to [Bubblewrap](https://github.com/containers/bubblewrap), and
   similar command-line sandbox tools.
2. Does not carry a persistent state, which makes it fluid and robust. Every
   single run must be parametrized.
3. Has a JSON/YML sandbox policy format, which is a superset of
   [srt](https://github.com/anthropics/sandbox-runtime)'s (Anthropic Sandbox
   Runtime) policy schema.
4. Landstrip uses a [Varlink](https://varlink.org/) protocol for communicating
   with the host.
5. On Linux, Landstrip can trap syscalls without exit. E.g., an AI coding agent
   prompt permissions within the run, and continue, instead of restarting the
   tool command.
6. Security is a process and not a feature. Landstrip is by definition unstable
   and insecure up until 1.0. This also means that backwards compatibility can
   regularly break between the 0.x releases.
7. LGPL-2.1 license for sweet spot governance for the sandbox itself, while
   being compatible with proprietary app stores, when distributed as a binary
   (e.g., iOS App Store).

It is not very user-forwarding to list OS-features that are being used, and that
type of promotion is mostly just a sign of a sandbox that you never should use
for anything.

What I can say, however, is that I'm continuisly seeking for the best sauce
instead of ingredients because that is the best service for the users. Linux
backend is also a test lab for me to see how kernel features work in a real
environment, as I'm also a Linux kernel hacker and maintainer.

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
