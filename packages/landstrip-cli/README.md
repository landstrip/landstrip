# @landstrip/landstrip

The `landstrip` launcher runs the native executable for your platform. It
requires Node.js 18 or later on Linux, macOS, or Windows (x64 or arm64).

## Installation

```sh
npm install --save-dev @landstrip/landstrip
```

Keep npm optional dependencies enabled to install the platform package. Linux
AppImages require glibc 2.36 or later. Choose a FUSE mount (the default) or set
`APPIMAGE_EXTRACT_AND_RUN=1` to extract the image at launch.

## Run a command

`doctor` checks the selected shield. `check` validates a policy against that
shield. `run` starts the program and returns its exit status.

Use the [example policy] for Linux or macOS:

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

`-p` reads JSON by default. Repeat `-p` to merge policies in order. Use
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
and, for Linux policy runs, denial reports and permission requests.

The npm launcher forwards standard input, output, and error. To pass extra Unix
descriptors with `--inherit FD` (once per descriptor) or `--monitor fd:N`,
invoke the native executable directly. Print its path with:

```sh
node -p "require('@landstrip/landstrip').binaryPath()"
```

## Varlink service

`serve` listens for local diagnostic requests in the foreground:

```sh
# Linux
npx landstrip serve container --listen "unix:$XDG_RUNTIME_DIR/landstrip.sock"

# macOS
npx landstrip serve -s seatbelt --listen "unix:${TMPDIR%/}/landstrip.sock"

# Windows
npx landstrip serve -s appcontainer --listen pipe:landstrip
```

On Unix, choose a new socket path in a private directory. Landstrip creates the
socket with mode `0600` and removes it on `SIGINT`, `SIGTERM`, or `SIGHUP`. On
Windows, `pipe:landstrip` creates `\\.\pipe\landstrip` for the current user.
Press Ctrl+C to stop the service.

Call `org.varlink.service.GetInfo` to list interfaces and
`io.github.landstrip.Diagnostics.Doctor` to check the selected shield. Linux
also provides `io.github.landstrip.Instances` for managing running sandboxes.
See [landstrip(1)] for request limits and method arguments.

## License

The launcher uses [Apache-2.0](LICENSE) and the native executable uses
[LGPL-2.1-or-later](../landstrip/LICENSE).

[example policy]: ../../README.md#linux-and-macos
[Node.js API]: ../landstrip-api/README.md
[landstrip(1)]: ../landstrip/man/man1/landstrip.1
