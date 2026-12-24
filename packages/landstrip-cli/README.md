# @landstrip/landstrip

The npm launcher starts the native Landstrip CLI on Linux, macOS and Windows
(x64 or arm64). It requires Node.js 18 or later.

## Installation

```sh
npm install --save-dev @landstrip/landstrip
```

Keep npm optional dependencies enabled to install the platform package. Linux
AppImages require glibc 2.36 or later. Choose a FUSE mount (the default) or set
`APPIMAGE_EXTRACT_AND_RUN=1` to extract the image at launch.

## Run a command

By default, `run` manages the command's process tree and returns its exit
status. This is **native supervision**:

```sh
npx landstrip run -- node --version
```

`run` and `start` accept `--launch` (`-l`) at most once. Use it to set the
working directory, supervision options and [resource limits]. For example, save
this as `launch.json`:

```json
{
  "supervision": { "timeoutMs": 30000 },
  "resources": { "memory": "2G" }
}
```

```sh
npx landstrip run -l launch.json -- node --version
```

The launch file must contain strict JSON and fit in 64 KiB. Landstrip applies
the limits the host supports. Linux checks cgroup controller availability at
launch.

Use `--policy` (`-p`) for file and network rules. Landstrip rejects `resources`
in access policies. Without a shield (`--shield` or `-s`), `run` enforces no
access rules.

- `doctor` checks host support for native supervision or the selected shields.
- `check` validates policy syntax only unless you select a shield. With shields,
  it also resolves paths and checks the policy against host capabilities.
- `run` starts the command.

Try the [example policy] on Linux or macOS:

```sh
# Linux
npx landstrip doctor -s container
npx landstrip check -s container -p policy.json
npx landstrip run -s container -p policy.json -- cksum policy.json

# macOS
npx landstrip doctor -s seatbelt
npx landstrip check -s seatbelt -p policy.json
npx landstrip run -s seatbelt -p policy.json -- cksum policy.json
```

Select one shield per `--shield` (or `-s`) option. Linux also supports `machine`
for KVM. Use `-s container -s machine` to confine VM setup or
`-s machine -s container` to confine the broker after it loads the guest.

On Windows, grant read access to the executable and its dependencies in
`filesystem.allowRead`. For example, with a policy for `tool.exe`:

```powershell
npx landstrip doctor -s appcontainer
npx landstrip check -s appcontainer -p policy.json
npx landstrip run -s appcontainer -p policy.json -- .\tool.exe
```

For a separate Windows account, run `npx landstrip windows install` with
elevation, set `windows.allowAdditiveGrants` to `true` in the policy, and select
`restricted-user`. Grants extend the account's existing permissions.

## Inspect a policy

`-p` reads JSON by default. `start` accepts one JSON policy file. For `run`,
`check` and `resolve`, repeat `-p` to merge policies in order. Use
`--policy-format yaml` for YAML files:

```sh
npx landstrip resolve -p base.yaml -p project.yaml --policy-format yaml
```

`resolve`, `check`, and `doctor` write a UTF-8 JSON reply followed by a NUL
byte. The [Node.js API] provides `parseCommandReply()` for this format.

## Monitor one command

Start a listener in the calling application. Pass its address to `run` with
`--monitor unix:/absolute/path` on Linux and macOS or `--monitor pipe:NAME` on
Windows. Landstrip connects before launch. The monitor receives sandbox failures
and, for Linux shielded runs, denial reports and permission requests.

The npm launcher forwards standard input, output, and error. To pass extra Unix
descriptors with `--inherit FD` (once per descriptor) or `--monitor fd:N`,
invoke the native executable directly. Print its path with:

```sh
node -p "require('@landstrip/landstrip').binaryPath()"
```

## Varlink service

`doctor`, `check`, `resolve`, `start`, `list`, `get`, `stop` and `wait` start
`serve --stdio` on demand. Each prints one NUL-terminated Varlink reply. `run`
stays in the foreground and returns the program's exit status.

Use `serve --listen` to accept job, policy and diagnostic requests:

```sh
# Linux
npx landstrip serve --listen "unix:$XDG_RUNTIME_DIR/landstrip.sock"

# macOS
npx landstrip serve --listen "unix:${TMPDIR%/}/landstrip.sock"

# Windows
npx landstrip serve --listen pipe:landstrip
```

Use a private directory for Unix sockets. On Windows, `pipe:landstrip` creates
`\\.\pipe\landstrip` for the current user. Press Ctrl+C to stop the service.

Pass `--endpoint` to `doctor`, `check`, `resolve`, `windows status` or a job
command to use that listener. For example, in another Windows terminal:

```powershell
npx landstrip doctor --endpoint pipe:landstrip -s appcontainer
npx landstrip list --endpoint pipe:landstrip
npx landstrip windows status --endpoint pipe:landstrip
```

Each `doctor` call selects its own shields. Omit `-s` for native supervision. If
the connection fails, the command fails without starting a local service.
Stopping the service leaves running jobs under their supervisors. See
[landstrip(1)] for request limits and Linux instance methods.

## License

The launcher uses [Apache-2.0](LICENSE) and the native executable uses
[LGPL-2.1-or-later](../landstrip/LICENSE).

[example policy]: ../../README.md#linux-and-macos
[resource limits]: ../../README.md#resource-limits
[Node.js API]: ../landstrip-api/README.md
[landstrip(1)]: ../landstrip/man/man1/landstrip.1
