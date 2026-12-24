# <img src="packages/landstrip.github.io/logo.png" alt="Landstrip" width="384">

Run a command with restricted file and network access.

Landstrip supports Linux, macOS and Windows. See [Usage](#usage) and
[Resource limits](#resource-limits).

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

`run` starts the command, tracks its child processes and returns the command's
exit status. By default, it runs without shields.

```sh
npx landstrip run -- node --version
```

`start` registers a background job and returns its ID in `parameters.job.id`.
The program can still fail to start. To capture standard output and error in a
new file, save this as `build.json`:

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

Use the returned job ID in place of `JOB_ID`. The example waits up to five
seconds for a final record. The job's own deadline is one minute. Use
`stop JOB_ID` to request cancellation. See the [Jobs reference] for states and
wait errors and [job ownership] for what happens on client exit.

The job registry reports these states. `exited` includes nonzero exit codes.

![A running job ends as exited when the command exits, stopped on request or
owner exit, timedOut at the deadline, or failed on a Landstrip
error.][job-lifecycle]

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

See the manual for [path matching], [policy merging], and [exit codes].

### Windows

```powershell
npx landstrip doctor -s appcontainer
```

See [Windows file access] for policy requirements. For `restricted-user`, run
`npx landstrip windows install` and approve elevation as the requesting user.
Set `windows.allowAdditiveGrants` to `true` only if you accept that policy
grants add to the account's existing rights.

## Linux isolation

See [Linux shields] for `container` and `machine` prerequisites and the effect
of repeating `--shield` in either order.

## Resource limits

Set `resources` in the launch file, not in an access policy. Save this example
as `limits.json`:

```json
{
  "resources": { "memory": "2G", "cpu": 0.5, "pids": 64 }
}
```

```sh
npx landstrip run -l limits.json -- node --version
```

This requests 2 GiB of memory, half a CPU and up to 64 processes. Landstrip
starts the command even if some limits are unavailable. See the manual for
[platform support] and other [launch settings].

## Monitoring and diagnostics

`run --monitor ENDPOINT` reports failures for one run. On Linux, a shielded run
with a policy can also ask the monitor to approve an operation. Use a monitor
client from the same release as `landstrip`.

Varlink-based commands print one NUL-terminated JSON reply. They start a local
service by default. To use a persistent service instead, pass `--endpoint` after
the command:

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

The `landstrip` crate also ships the [Varlink interfaces] (Apache-2.0).

See [Artwork](ARTWORK.md) for image and diagram licenses and font credits.

[job-lifecycle]: packages/landstrip/docs/job-lifecycle.svg
[landstrip]: packages/landstrip
[@landstrip/landstrip]: packages/landstrip-cli
[@landstrip/landstrip-api]: packages/landstrip-api
[opencode-landstrip]: packages/opencode-landstrip
[pi-landstrip]: packages/pi-landstrip
[Varlink interfaces]: packages/landstrip/varlink
[Jobs reference]: https://landstrip.github.io/landstrip.1.html#Jobs
[job ownership]:
  https://landstrip.github.io/landstrip.1.html#Job_ownership_and_timeouts
[path matching]: https://landstrip.github.io/landstrip.1.html#Paths
[policy merging]: https://landstrip.github.io/landstrip.1.html#POLICY
[exit codes]: https://landstrip.github.io/landstrip.1.html#EXIT_STATUS
[Windows file access]: https://landstrip.github.io/landstrip.1.html#File_access
[Linux shields]: https://landstrip.github.io/landstrip.1.html#Linux
[platform support]: https://landstrip.github.io/landstrip.1.html#Resource_limits
[launch settings]: https://landstrip.github.io/landstrip.1.html#LAUNCH
[service options]: https://landstrip.github.io/landstrip.1.html#Service_options
[Varlink service]: https://landstrip.github.io/landstrip.1.html#Varlink_service
