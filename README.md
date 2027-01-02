<img src="artwork/landstrip-shield.png" width="96" align="left" alt="">
<img src="artwork/readme-title.svg" width="281" alt="Landstrip"><br>
<img src="artwork/readme-tagline.svg" width="577"
     alt="Restrict a command's file and network access on Linux, macOS or Windows."><br clear="left">

[Install](#installation) | [Usage](#usage) | [Resource limits](#resource-limits)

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
    supervisor["Job control"]:2
    resources["Resources"]:2
    shieldsTitle["Shields"]:6
    linux["Linux"]:2 apple["Apple"]:2 windows["Windows"]:2
    linuxShields["container<br/>machine"]:2 appleShields["seatbelt"]:2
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
    class linux,apple,windows fish
    class linuxShields,appleShields,windowsShields splash
```

Landstrip is experimental. Use an additional isolation boundary for untrusted
code. The policy format and interfaces may change between 0.x releases.

## Installation

The npm launcher requires Node.js 18 or later on x64 or arm64.

On Linux, the AppImage requires glibc 2.36 or later and uses FUSE by default.
See the [launcher guide] to run without FUSE. Each job needs a cgroup v2
scope from systemd or a writable delegated cgroup. After installation, run
`npx landstrip doctor` to check placement.

```sh
npm install --save-dev @landstrip/landstrip
```

To build from source, follow the [build guide](docs/build.md#build). Run
`make help` in the repository root to list targets.

## Usage

`run` tracks a command and its children and returns the command's exit status.
By default, the command runs without a shield:

```sh
npx landstrip run -- node --version
```

To restrict file and network access,
[select a shield and load a policy](#file-and-network-access).

### Background jobs

`start` returns a job record before startup is confirmed.

Save this policy as `sandbox.json` to give the build a one-minute deadline.

```json
{
  "linux": { "limits": { "timeoutMs": 60000 } },
  "apple": { "limits": { "timeoutMs": 60000 } },
  "windows": { "limits": { "timeoutMs": 60000 } }
}
```

Start the build and capture its output in `build.log`. The file must not
already exist. Replace `JOB_ID` with `parameters.job.id` from the `start` reply.

```sh
npx landstrip start -p sandbox.json --output build.log -- npm run build
npx landstrip list
npx landstrip get JOB_ID
npx landstrip wait --timeout-ms 5000 JOB_ID
```

`--timeout-ms 5000` limits the wait to five seconds. The job keeps its
one-minute deadline. Use `stop JOB_ID` to request cancellation.

If `parameters.job.state` is `exited`, read the command's exit status from
`parameters.job.exitCode`.

See the [Jobs reference] for states and wait errors. [Job ownership] explains
what happens when the client exits.

![A running job ends as exited when the command exits, stopped on request or
owner exit, timedOut at the deadline, or failed on a Landstrip
error.][job-lifecycle]

### File and network access

Load a policy with `--policy` (`-p`). Use `--shield` (`-s`) to enforce its file
and network rules. Pass the same shield to `check` and `run`. Without a shield,
`check` validates syntax only.

Policy files default to JSON. See [policy input] for YAML and standard input.

| Platform | Shield            | Execution environment                    |
| -------- | ----------------- | ---------------------------------------- |
| Linux    | `container`       | Host process in new namespaces           |
| Linux    | `machine`         | KVM guest with a host system call broker |
| macOS    | `seatbelt`        | Process with a Seatbelt profile          |
| Windows  | `appcontainer`    | Windows AppContainer                     |
| Windows  | `restricted-user` | Separate local account                   |

See [Linux shields] for prerequisites and layering order.

#### Linux and macOS

Save this policy as `sandbox.json` in a project directory:

```json
{
  "filesystem": {
    "allowWrite": ["."],
    "denyWrite": ["**/.env", "**/*.pem"],
    "denyRead": ["~/.ssh"],
    "allowRead": ["~/.ssh/config"]
  },
  "network": { "allowedDomains": ["github.com"] },
  "linux": { "limits": { "timeoutMs": 30000, "graceMs": 1000 } },
  "apple": { "limits": { "timeoutMs": 30000, "graceMs": 1000 } }
}
```

The policy permits project writes except to `.env` and `*.pem` files, limits
reads under `~/.ssh` to `config`, and allows HTTP and HTTPS to `github.com`
through a local proxy. The command must honor the proxy environment variables.

In a POSIX shell, set `shield=container` on Linux or `shield=seatbelt` on macOS.
Check the host and policy, then write a checksum inside the sandbox:

```sh
npx landstrip doctor -s "$shield"
npx landstrip check -s "$shield" -p sandbox.json
npx landstrip run -s "$shield" -p sandbox.json -- sh -c 'cksum sandbox.json > sum'
```

See the manual for [path matching], [policy merging], and [exit codes].

#### Windows

See the [Windows walkthrough] and the manual's [Windows file access] rules.

## Resource limits

Save this policy as `sandbox.json` to set a one-minute deadline on all three
platforms. On Linux and Windows it also limits the job to 2 GiB of memory,
half a CPU and 64 processes. Linux counts threads toward that limit.

```json
{
  "linux": {
    "limits": { "memory": "2G", "cpu": 0.5, "pids": 64, "timeoutMs": 60000 }
  },
  "apple": { "limits": { "timeoutMs": 60000 } },
  "windows": {
    "limits": { "memory": "2G", "cpu": 0.5, "pids": 64, "timeoutMs": 60000 }
  }
}
```

```sh
npx landstrip run -p sandbox.json -- node --version
```

Landstrip enforces the host's limits with or without a shield. If the host
cannot enforce a requested limit, the command does not start. See
[platform support] for available fields and [policy merging] for how
Landstrip combines limits.

## Monitoring and diagnostics

Use `run --monitor ENDPOINT` to send sandbox failures and denial reports to a
[monitor] from the same release as `landstrip`. On Linux, a shielded run with
a policy can also ask the monitor to approve an operation.

`check`, `resolve`, `doctor`, `windows status`, and the job commands each print
one [NUL-terminated JSON reply]. By default, they start `serve --stdio`.
To use a persistent service, pass `--endpoint` after the command. On Windows:

```powershell
npx landstrip serve --listen pipe:landstrip
# In another terminal:
npx landstrip doctor --endpoint pipe:landstrip -s appcontainer
npx landstrip windows status --endpoint pipe:landstrip
npx landstrip list --endpoint pipe:landstrip
```

Keep the endpoint private: clients can launch jobs with the service's
privileges. See [service options] for path and environment handling and the
[Varlink service] reference for available interfaces.

## Packages

| Package                    | Description                | License           |
| -------------------------- | -------------------------- | ----------------- |
| [landstrip]                | Native CLI and manual      | LGPL-2.1-or-later |
| [@landstrip/landstrip]     | npm launcher for the CLI   | Apache-2.0        |
| [@landstrip/landstrip-api] | Node.js and TypeScript API | Apache-2.0        |
| [opencode-landstrip]       | OpenCode plugin            | Apache-2.0        |
| [pi-landstrip]             | Pi extension               | Apache-2.0        |

The [Varlink interfaces] use Apache-2.0 and ship in the `landstrip-protocol`
crate.

See [Artwork](ARTWORK.md) for image and diagram licenses and font credits.

[job-lifecycle]: docs/job-lifecycle.svg
[landstrip]: docs/build.md
[@landstrip/landstrip]: https://www.npmjs.com/package/@landstrip/landstrip
[@landstrip/landstrip-api]:
  https://www.npmjs.com/package/@landstrip/landstrip-api
[launcher guide]:
  https://www.npmjs.com/package/@landstrip/landstrip#installation
[Windows walkthrough]:
  https://www.npmjs.com/package/@landstrip/landstrip#windows
[opencode-landstrip]: https://github.com/landstrip/opencode-landstrip
[pi-landstrip]: https://github.com/landstrip/pi-landstrip
[Varlink interfaces]: crates/landstrip-protocol/varlink
[Jobs reference]: https://landstrip.github.io/landstrip.1.html#Jobs
[job ownership]:
  https://landstrip.github.io/landstrip.1.html#Job_ownership_and_timeouts
[policy input]: https://landstrip.github.io/landstrip.1.html#Policy_input
[path matching]: https://landstrip.github.io/landstrip.1.html#Paths
[policy merging]: https://landstrip.github.io/landstrip.1.html#POLICY
[exit codes]: https://landstrip.github.io/landstrip.1.html#EXIT_STATUS
[Windows file access]: https://landstrip.github.io/landstrip.1.html#File_access
[Linux shields]: https://landstrip.github.io/landstrip.1.html#Linux
[platform support]: https://landstrip.github.io/landstrip.1.html#Resource_limits
[monitor]: https://landstrip.github.io/landstrip.1.html#Monitor_protocol
[NUL-terminated JSON reply]: https://landstrip.github.io/landstrip.1.html#OUTPUT
[service options]: https://landstrip.github.io/landstrip.1.html#Service_options
[Varlink service]: https://landstrip.github.io/landstrip.1.html#Varlink_service
