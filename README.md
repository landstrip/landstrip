# <img src="packages/landstrip.github.io/logo.png" alt="Landstrip" width="384">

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
    policy["Policy"]:2 supervisor["Supervision"]:2 resources["Resources"]:2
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

`landstrip` runs a command in a fresh sandbox on Linux, macOS, or Windows. A
**shield** selects the operating system mechanism that enforces a JSON or YAML
policy. The policy controls file access and network connections.

Landstrip is experimental. Use an additional isolation boundary for untrusted
code. The policy format and interfaces may change between 0.x releases.

## Installation

```sh
npm install --save-dev @landstrip/landstrip
```

npm installs the native executable for x64 or arm64. See the
[build instructions](packages/landstrip/README.md#build) for source builds.

## Usage

Omit `--shield` to use native process supervision without file or network rules.
Use `doctor` to check the host and `check` to validate the policy.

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

Set `resources.memory`, `resources.cpu`, and `resources.pids` with or without
shields. Linux uses cgroup controllers; `doctor` lists the available ones.
Windows uses a Job Object. macOS limits each process's data segment only. The
command still runs if the host cannot apply a limit.

## Monitoring and diagnostics

`run --monitor ENDPOINT` reports failures for one run. On Linux, a shielded run
with a policy can also ask the monitor to approve an operation. Use a monitor
client from the same release as `landstrip`.

`serve --listen ENDPOINT` exposes `Doctor` over [Varlink]. On Linux, it also
lists, inspects, identifies, and stops managed runs. See the [service examples].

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
[service examples]: packages/landstrip-cli/README.md#varlink-service
