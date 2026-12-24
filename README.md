# <img src="packages/landstrip.github.io/logo.png" alt="Landstrip" width="384">

Landstrip runs commands on Linux, macOS and Windows. It manages each command's
process tree, applies the [resource limits](#resource-limits) you set, and uses
optional [shields](#usage) to restrict file and network access.

```mermaid
---
config:
  block:
    padding: 4
---
block-beta
    columns 6
    extensionsTitle["Extensions"]:6
    pi["Pi"]:3 opencode["OpenCode"]:3
    interfacesTitle["Interfaces"]:6
    cli["CLI"]:2 varlink["Varlink"]:2 nodeApi["Node.js API"]:2
    coreTitle["Runtime"]:6
    policy["Filesystem and<br/>network policy"]:2
    supervisor["Launch and<br/>supervision"]:2
    resources["Resources"]:2
    shieldsTitle["Shields"]:6
    linux["Linux"]:2 macos["macOS"]:2 windows["Windows"]:2
    linuxShields["container<br/>machine"]:2 macosShields["seatbelt"]:2
    windowsShields["appcontainer<br/>restricted-user"]:2

    classDef heading font-weight:bold,font-size:18px
    classDef sky fill:#28247D,color:#FFEDBF,stroke:none
    classDef saucer fill:#9696CD,color:#101739,stroke:none
    classDef dusk fill:#80528B,color:#FFEDBF,stroke:none
    classDef smoke fill:#C6B6D6,color:#162745,stroke:none
    classDef sunset fill:#FFB642,color:#162745,stroke:none
    classDef moon fill:#FFEDBF,color:#162745,stroke:none
    classDef lake fill:#304B99,color:#FFEDBF,stroke:none
    classDef fish fill:#90CBD2,color:#162745,stroke:none,font-weight:bold
    classDef splash fill:#D0EFEC,color:#162745,stroke:none

    class extensionsTitle,interfacesTitle,coreTitle,shieldsTitle heading
    class extensionsTitle sky
    class pi,opencode saucer
    class interfacesTitle dusk
    class cli,varlink,nodeApi smoke
    class coreTitle sunset
    class policy,supervisor,resources moon
    class shieldsTitle lake
    class linux,macos,windows fish
    class linuxShields,macosShields,windowsShields splash
```

Landstrip is experimental. Use an additional isolation boundary for untrusted
code. The policy format and interfaces may change between 0.x releases.

## Installation

```sh
npm install --save-dev @landstrip/landstrip
```

npm installs the native executable for x64 or arm64. See the
[build instructions](packages/landstrip/README.md#build) for source builds.

## Usage

The CLI uses **native supervision** by default. It manages the command and its
child processes, then returns the command's exit status.

```sh
npx landstrip run -- node --version
```

Use `start` to launch a background job. It returns `parameters.job.id` when the
supervisor registers the job. The program can still fail to start. To capture
standard output and error in a new file, save this as `build.json`:

```json
{
  "execution": { "output": "build.log" },
  "supervision": { "timeoutMs": 60000 }
}
```

```sh
npx landstrip start --launch build.json -- npm run build
npx landstrip list
npx landstrip get JOB_ID
npx landstrip wait --timeout-ms 5000 JOB_ID
```

`list` shows running jobs. `get` returns the current job record. Use
`stop JOB_ID` to request cancellation and `wait JOB_ID` to get the final record.
`wait` waits indefinitely by default. Set `--timeout-ms 0` to check immediately.
If the wait expires, `wait` returns `Jobs.WaitTimeout` without stopping the job.

In this example, `wait` gives the job five seconds to finish. The supervisor
cancels the job after one minute (`supervision.timeoutMs`). By default, `run`
stops the job when its parent exits. `start` leaves the job running after the
client exits.

The job registry reports these states. `exited` includes nonzero exit codes.

![Run or start registers a running job. Command exit, a stop request or owner
exit, a timeout, and a launch or supervision error lead to exited, stopped,
timedOut, and failed, respectively.][job-lifecycle]

A **policy** sets file and network rules. Load it with `--policy` (`-p`) and
select a **shield** with `--shield` (`-s`) to enforce those rules. Without a
shield, `check` validates policy syntax only and `run` enforces no access rules.
The CLI reads JSON policies by default. For YAML, add `--policy-format yaml`.

| Platform | Shield            | Execution environment                    |
| -------- | ----------------- | ---------------------------------------- |
| Linux    | `container`       | Host process in new namespaces           |
| Linux    | `machine`         | KVM guest with a host system call broker |
| macOS    | `seatbelt`        | Process with a Seatbelt profile          |
| Windows  | `appcontainer`    | Windows AppContainer                     |
| Windows  | `restricted-user` | Separate local account                   |

### Linux and macOS

Save this policy as `policy.json` in a project directory:

```json
{
  "filesystem": {
    "allowWrite": ["."],
    "denyWrite": ["**/.env", "**/*.pem"],
    "denyRead": ["~/.ssh"],
    "allowRead": ["~/.ssh/config"]
  },
  "network": { "allowNetwork": false, "allowLocalBinding": false }
}
```

The command can write in the project tree. The policy protects `.env` and
`*.pem` files from writes, limits reads under `~/.ssh` to `config`, and blocks
direct TCP and UDP traffic.

Check the host and the policy, then write a checksum inside the sandbox:

```sh
# Linux
npx landstrip doctor -s container
npx landstrip check -s container -p policy.json
npx landstrip run -s container -p policy.json -- sh -c 'cksum policy.json > sum'
```

```sh
# macOS
npx landstrip doctor -s seatbelt
npx landstrip check -s seatbelt -p policy.json
npx landstrip run -s seatbelt -p policy.json -- sh -c 'cksum policy.json > sum'
```

`run` passes the standard streams to the program and returns its exit status.
See [landstrip(1)] for path matching, policy merging, and exit codes.

### Windows

```powershell
npx landstrip doctor -s appcontainer
```

List the executable and its dependencies in `filesystem.allowRead`. Use literal
paths to existing files or directories for Windows deny rules.

For `restricted-user`, run `npx landstrip windows install` and approve elevation
as the requesting user. Policy grants extend the account's existing rights. Set
`windows.allowAdditiveGrants` to `true` to accept these permissions.

## Linux isolation

`container` requires Landlock ABI 6 or later. `machine` requires read and write
access to `/dev/kvm`. To combine them, repeat `--shield` (or `-s`) in layering
order:

- `-s container -s machine` applies Landlock and seccomp before VM creation.
- `-s machine -s container` applies them to the broker after it loads the guest.

Both shields take effect before the first guest instruction. The broker handles
guest system calls on the host in either order.

## Resource limits

Set `resources` in the launch file for `run` or `start`, with or without
shields. Landstrip rejects `resources` in access policies, including policies
attached to executables. Save this example as `limits.json`:

```json
{
  "resources": { "memory": "2G", "cpu": 0.5, "pids": 64 }
}
```

```sh
npx landstrip run -l limits.json -- node --version
```

This requests 2 GiB of memory, half a CPU and up to 64 processes. Linux counts
threads toward `pids`. Run `landstrip doctor` to see which cgroup controllers
are available. Windows uses a Job Object. macOS applies only the memory limit,
to each process's data segment. Landstrip applies the limits the host supports
and starts the command even if some limits are unavailable.

Pass `--launch` (`-l`) at most once. The file must contain strict JSON and fit
in 64 KiB. See [landstrip(1)] for `execution`, `supervision` and `resources`.

## Monitoring and diagnostics

`run --monitor ENDPOINT` reports failures for one run. On Linux, a shielded run
with a policy can also ask the monitor to approve an operation. Use a monitor
client from the same release as `landstrip`.

`start`, `list`, `get`, `stop` and `wait` use the [Varlink] `Jobs` interface.
`doctor` calls `Diagnostics.Probe` with the selected shields. `check` and
`resolve` call `Policy.Check` and `Policy.Resolve`. Each command prints one
NUL-terminated JSON reply. By default, each starts `serve --stdio` on demand
with the client's environment and working directory.

To use a persistent `serve --listen` service, put `--endpoint` after the
command. Use `unix:/absolute/path` on Unix or `pipe:NAME` on Windows:

```powershell
npx landstrip serve --listen pipe:landstrip
# In another terminal:
npx landstrip doctor --endpoint pipe:landstrip -s appcontainer
npx landstrip windows status --endpoint pipe:landstrip
npx landstrip list --endpoint pipe:landstrip
```

Jobs use the service's environment and resolve relative paths from its working
directory. If the endpoint is unavailable, the command fails without falling
back to `--stdio`.

Both transports expose `Jobs`, `Policy` and `Diagnostics`. Windows also exposes
`Windows.Status`. Linux exposes `Attestation` only on Unix sockets. See the
[service examples].

## Packages

| Package                    | Description                | License           |
| -------------------------- | -------------------------- | ----------------- |
| [landstrip]                | Native CLI and manual      | LGPL-2.1-or-later |
| [@landstrip/landstrip]     | npm launcher for the CLI   | Apache-2.0        |
| [@landstrip/landstrip-api] | Node.js and TypeScript API | Apache-2.0        |
| [opencode-landstrip]       | OpenCode plugin            | Apache-2.0        |
| [pi-landstrip]             | Pi extension               | Apache-2.0        |

The `landstrip` crate also ships the [Varlink interfaces] (Apache-2.0).

The [Landstrip wordmark] is © 2026 Jarkko Sakkinen ([CC BY-SA 4.0]). It uses IBM
Plex Mono ([SIL OFL 1.1]).

[Landstrip wordmark]: packages/landstrip.github.io/logo.png
[job-lifecycle]: packages/landstrip/docs/job-lifecycle.svg
[CC BY-SA 4.0]: https://creativecommons.org/licenses/by-sa/4.0/
[SIL OFL 1.1]: https://openfontlicense.org/open-font-license-official-text/
[landstrip]: packages/landstrip
[@landstrip/landstrip]: packages/landstrip-cli
[@landstrip/landstrip-api]: packages/landstrip-api
[opencode-landstrip]: packages/opencode-landstrip
[pi-landstrip]: packages/pi-landstrip
[Varlink interfaces]: packages/landstrip/varlink
[landstrip(1)]: packages/landstrip/man/man1/landstrip.1
[Varlink]: https://varlink.org/
[service examples]: packages/landstrip/README.md#varlink-interfaces
