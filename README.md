# Landstrip

`landstrip` runs a command with restricted file and network access on Linux,
macOS, and Windows. Each `run` creates a sandbox. No daemon is required.

A JSON or YAML policy specifies the paths and connections the command may use.
The format extends the policy used by [Anthropic Sandbox Runtime]. See
[landstrip(1)] for policy rules and platform limits.

Landstrip is experimental. Do not rely on it as the sole security boundary for
untrusted code. Interfaces may change between 0.x releases.

## Installation

```sh
npm install --save-dev @landstrip/landstrip
```

The npm package installs the native executable for x64 or arm64. For source
builds, see the [build instructions](packages/landstrip/README.md#build).

## Usage

Specify the shields to activate after `run`, `check`, `doctor`, `serve`, or
`selftest`. There is no default or automatic fallback.

| Platform | Shield                                              |
| -------- | --------------------------------------------------- |
| Linux    | `container`, `machine`, or both in activation order |
| macOS    | `container` (Seatbelt)                              |
| Windows  | `appcontainer` or `restricted-user`                 |

`restricted-user` requires `landstrip windows install`. Installing it does not
change how `appcontainer` runs. `resolve` and `windows` take no shield. On Linux
or macOS, save this policy as `policy.json`:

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

The policy permits writes in the working directory except to `.env` and `*.pem`
files. It permits reads of `~/.ssh/config` but not other files under `~/.ssh`.
It blocks direct TCP and UDP access.

On Windows, grant read access to the executable and its dependencies. Use
literal paths to existing files or directories instead of globs in deny rules.

```sh
# Linux and macOS
npx landstrip doctor container
npx landstrip check container -p policy.json
npx landstrip run container -p policy.json -- cargo test
```

`doctor`, `check`, and `resolve` each write one [Varlink] reply to standard
output: UTF-8 JSON followed by a NUL byte. `run` passes the standard streams to
the program and returns its exit status.

## Monitoring a command

`run SHIELD --monitor ENDPOINT` connects to the caller's monitor. On Linux, the
monitor can authorize a pending system call without restarting the program.
Decisions apply only to that run. On macOS and Windows, the monitor receives
only failure notifications.

## Varlink service

`serve SHIELD --listen ENDPOINT` accepts local connections in the foreground. It
does not launch programs or answer monitor requests. Start it as the user whose
sandbox capabilities you want to check:

```sh
# Linux
npx landstrip serve container --listen "unix:$XDG_RUNTIME_DIR/landstrip.sock"

# macOS
npx landstrip serve container --listen "unix:${TMPDIR%/}/landstrip.sock"

# Windows
npx landstrip serve appcontainer --listen pipe:landstrip
```

The Unix socket must not already exist. Use a private directory. On Windows, the
pipe `\\.\pipe\landstrip` accepts only local clients running as the same user.
Press Ctrl+C to stop the service.

- `org.varlink.service.GetInfo` lists the available interfaces.
- `io.github.landstrip.Diagnostics.Doctor` returns the `doctor` report.
- On Linux, `io.github.landstrip.Instances` lists, inspects, identifies, and
  stops the user's running sandboxes.

See the [interface definitions](packages/landstrip-api/varlink) for request and
reply fields.

## Linux shields

```sh
npx landstrip run container,machine -p policy.json -- cargo test
npx landstrip run machine,container -p policy.json -- cargo test
```

`container,machine` applies Landlock and seccomp before creating the VM.
`machine,container` applies them after creating the VM and loading the program.
Both shields are active before the first guest instruction. The order changes
which setup operations are confined, not the syscall path: the guest has no
kernel, so its calls always reach the machine broker before the host kernel.
`container` and `machine` (KVM) support `linux.resources` limits on memory, CPU
time, and the number of processes and threads. `doctor` reports the available
cgroup controllers. If the host cannot enforce a limit, `run` fails before
starting the program.

The standalone `container` shield can run a headless application in a private
filesystem instead of applying a policy:

```sh
npx landstrip run container --runtime /path/to/runtime --app /path/to/app \
  -- /app/bin/demo
```

Landstrip mounts the runtime at `/usr` and the application at `/app`, both
read-only, and supplies an empty, writable `/tmp`. The program must be a native
ELF executable. The monitor reports startup failures only.

## Packages

- [Native command and manual](packages/landstrip) (LGPL-2.1-or-later)
- [npm launcher](packages/landstrip-cli) (Apache-2.0)
- [Node.js API](packages/landstrip-api) (Apache-2.0)
- [OpenCode plugin](packages/opencode-landstrip) (Apache-2.0)
- [Pi extension](packages/pi-landstrip) (Apache-2.0)

[Anthropic Sandbox Runtime]: https://github.com/anthropics/sandbox-runtime
[landstrip(1)]: packages/landstrip/man/man1/landstrip.1
[Varlink]: https://varlink.org/
