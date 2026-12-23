# Landstrip

```mermaid
---
config:
  block:
    padding: 4
---
block-beta
    columns 4
    block:extensions
        columns 1
        extensionsTitle["Extensions"]
        pi("Pi")
        opencode("OpenCode")
        space:3
    end
    block:interfaces
        columns 1
        interfacesTitle["Interfaces"]
        cli("CLI")
        varlink("Varlink")
        nodeApi("Node.js API")
        space:2
    end
    block:core
        columns 1
        coreTitle["Runtime"]
        policy("Policy")
        supervisor("Supervision")
        limits("Limits")
        space:2
    end
    block:shields
        columns 1
        shieldsTitle["Shields"]
        container("container")
        machine("machine")
        seatbelt("seatbelt")
        appcontainer("appcontainer")
        restricted("restricted-user")
    end

    classDef layer fill:#94a3b812,stroke:#94a3b870,rx:10,ry:10
    classDef heading fill:none,stroke:none,font-weight:bold
    classDef blue fill:#dbeafe,stroke:#6395d5,color:#173e70
    classDef teal fill:#d4f4ec,stroke:#54a795,color:#154e48
    classDef violet fill:#ebe5ff,stroke:#9983d0,color:#443178
    classDef slate fill:#e7edf3,stroke:#8b98a5,color:#24374a
    classDef inner rx:14px,ry:14px,padding-block:4px
    classDef center display:block,min-width:10em,text-align:center

    class extensions,interfaces,core,shields layer
    class extensionsTitle,interfacesTitle,coreTitle,shieldsTitle heading
    class pi,opencode blue
    class cli,varlink,nodeApi teal
    class policy,supervisor,limits violet
    class container,machine,seatbelt,appcontainer,restricted slate
    class extensionsTitle,interfacesTitle,coreTitle,shieldsTitle center
    class pi,opencode,cli,varlink,nodeApi center
    class policy,supervisor,limits center
    class container,machine,seatbelt,appcontainer,restricted center
    class pi,opencode,cli,varlink,nodeApi inner
    class policy,supervisor,limits inner
    class container,machine,seatbelt,appcontainer,restricted inner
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

[landstrip]: packages/landstrip
[@landstrip/landstrip]: packages/landstrip-cli
[@landstrip/landstrip-api]: packages/landstrip-api
[opencode-landstrip]: packages/opencode-landstrip
[pi-landstrip]: packages/pi-landstrip
[Varlink interfaces]: packages/landstrip/varlink
[landstrip(1)]: packages/landstrip/man/man1/landstrip.1
[Varlink]: https://varlink.org/
[service examples]: packages/landstrip-cli/README.md#varlink-service
