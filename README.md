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

Save this policy as `policy.json` on Linux or macOS. It allows writes in the
working directory except to files named `.env` or ending in `.pem`. It also
blocks direct TCP and UDP access and allows reads of `~/.ssh/config` but not
other files under `~/.ssh`.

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

Windows requires explicit read grants for the executable and its dependencies.
Use literal paths to existing files or directories instead of glob patterns in
Windows deny rules.

Check the host and the policy, then run the command:

```sh
npx landstrip doctor
npx landstrip check -p policy.json
npx landstrip run -p policy.json -- cargo test
```

`doctor`, `check` and `resolve` each write one Varlink reply to standard output:
JSON followed by a NUL byte. `run` passes through the command's standard output
and error. To receive diagnostics separately, use `run --monitor ENDPOINT` with
a Unix socket or a Windows named pipe. Linux policy runs also use this
connection for permission requests.

See [landstrip(1)](packages/landstrip/man/man1/landstrip.1) for policy rules,
platform limits and the monitor protocol.

## Linux

Set `linux.resources` in the policy to limit memory, CPU time and the number of
processes and threads across the sandbox. `doctor` reports the available cgroup
controllers. If Landstrip cannot enforce a requested limit, it does not start
the command.

The optional `serve --listen unix:/absolute/path` command lets Varlink clients
check the host and list, inspect or stop the user's running sandboxes.

The container backend can also run a headless application in a private
filesystem. Supply the runtime and application directories instead of a policy:

```sh
npx landstrip run --runtime /path/to/runtime --app /path/to/app -- /app/bin/demo
```

Landstrip mounts the runtime at `/usr` and the application at `/app`, both
read-only, and provides an empty, writable `/tmp` on each launch. The program
must be a native ELF executable. Use `--inherit FD` to pass one connected Unix
stream socket for byte transfers. The monitor reports startup failures only.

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
