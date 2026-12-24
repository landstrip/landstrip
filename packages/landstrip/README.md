# landstrip

Landstrip runs commands on Linux, macOS and Windows. It manages each command's
process tree, applies the resource limits you set, and uses optional shields to
restrict file and network access.

[landstrip(1)] documents the CLI, launch settings, access policies, monitor
protocol and Varlink service.

## Build

Use the Rust toolchain in [rust-toolchain.toml]. From `packages/landstrip`, run:

```sh
make all
```

Check the debug build on your host:

```sh
# Linux
target/debug/landstrip doctor -s container

# macOS
target/debug/landstrip doctor -s seatbelt

# Windows
target/debug/landstrip.exe doctor -s appcontainer
```

## Source layout

Keep shared modules in `src/`. For platform-specific code, preserve the module's
relative path under the most specific directory that applies:

- `src/host/posix/`: code shared by Unix hosts.
- `src/host/{apple,linux,windows}/`: code for one host.
- `src/arch/{arm64,x64}/`: CPU-specific code shared across hosts.
- `src/host/<host>/arch/<cpu>/`: code specific to both a host and a CPU.

`src/host/linux/machine/vm.rs` defines the common KVM interface and selects
`src/host/linux/arch/<cpu>/machine/vm.rs` for `arm64` (AArch64) or `x64`
(x86-64). ELF machine IDs live in `src/arch/<cpu>/elf.rs`.

## Install on Unix

```sh
make install PREFIX="$HOME/.local"
```

`make install` builds the release executable and installs these files under
`PREFIX` (default `/usr/local`):

- `bin/landstrip`
- `share/man/man1/landstrip.1`
- `share/landstrip/varlink/*.varlink`

Set `DESTDIR` to stage a package. Use the same settings for `make uninstall`.

## Varlink interfaces

The [interface definitions](varlink) describe the wire format for clients in any
language. `Sandbox` defines execution errors reported by `Monitor.Fail`.
`Monitor` defines per-run messages.

`serve --stdio` reads NUL-terminated UTF-8 JSON requests from standard input and
writes replies in the same format to standard output. For example, start a job
on Unix and capture its output in a new file:

```sh
printf '%s\0' '{"method":"io.github.landstrip.Jobs.Start",
  "parameters":{"program":"uname","args":["-s"],
    "launch":{"execution":{"output":"host.log"},
              "resources":{"memory":134217728}}}}' |
  landstrip serve --stdio
```

`Jobs.Start` requires `program`. The other fields in `parameters` are optional:
`args`, `shields`, `policy` (a JSON file path) and `launch`. Use the same
`execution`, `supervision` and `resources` objects as in `start --launch`, but
send `resources.memory` as an integer in bytes. The service resolves relative
`execution.cwd` and `execution.output` paths from its working directory.

Jobs are detached by default. `Jobs.Start` rejects `parent` mode. To stop a job
when process 1234 exits, set `launch.supervision.owner` to
`{"mode":"pid","pid":1234}`.

`Start` returns `parameters.job` when the supervisor registers the job. The
program can still fail to start. The supervisor manages the job after the
connection closes. Use `Get` with `parameters.job.id` as `id` to check its
state, or `Wait` to get the final record.

`doctor` calls `Diagnostics.Probe`. Each request requires a `shields` array in
activation order. Use `[]` for native supervision. The report includes `ok` and,
if the host is unavailable, an `error` message. `Diagnostics.ProbeFailed` means
the service could not produce a report.

`check` calls `Policy.Check` with the same `shields` selection. An empty array
checks policy syntax only. `resolve` calls `Policy.Resolve` without probing the
host. Both take an `input` object with an absolute `cwd` and an ordered array of
`sources`. Each source specifies `format` (`json` or `yaml`) and either an
absolute `path` or a `document` string:

```sh
printf '%s\0' '{"method":"io.github.landstrip.Policy.Resolve",
  "parameters":{"input":{"cwd":"/tmp","sources":[
    {"format":"yaml","document":"network: {allowNetwork: false}"}]}}}' |
  landstrip serve --stdio
```

Set `input.policyRoot` to override the base for filesystem rules. Set
`input.tool` to an object with `program` and `format` to merge the executable's
policy last. All sources together may contain up to 1 MiB. The CLI converts
`-p -` to an inline document. The entire request, including JSON escaping and
the final NUL, must fit in 64 KiB. Use a file for larger policies.

`doctor`, `check`, `resolve`, `start`, `list`, `get`, `stop` and `wait` start
`serve --stdio` on demand and print one Varlink reply. The service inherits the
client's environment and working directory. To use a persistent service, pass
`--endpoint` after the command. For example, on Linux:

```sh
landstrip serve --listen "unix:$XDG_RUNTIME_DIR/landstrip.sock"
```

In another terminal:

```sh
endpoint="unix:$XDG_RUNTIME_DIR/landstrip.sock"
landstrip doctor --endpoint "$endpoint" -s container
landstrip check --endpoint "$endpoint" -s container -p policy.json
landstrip list --endpoint "$endpoint"
landstrip wait --endpoint "$endpoint" --timeout-ms 5000 JOB_ID
```

In this example, `wait` gives the job five seconds to finish. If it is still
running, `wait` returns `Jobs.WaitTimeout` without stopping it. Use
`--timeout-ms 0` to check immediately or omit the option to wait indefinitely.

Use `unix:/absolute/path` on Unix or `pipe:NAME` on Windows. The client never
falls back to `--stdio`. Jobs inherit the service's environment and resolve
relative paths from its working directory. The listener serves multiple clients
concurrently, with one outstanding call per connection. Use a second connection
to call `Stop` while `Wait` is pending.

Both transports provide `Jobs`, `Policy` and `Diagnostics`. Only Unix socket
listeners on Linux provide `Attestation` for PID namespace and cgroup
inspection. Call `org.varlink.service.GetInterfaceDescription` to read an
interface definition.

On Windows, `windows status` calls `Windows.Status` over standard I/O or a named
pipe. The reply contains either `parameters.appContainer` or
`parameters.restrictedUser`. An unhealthy result has an `error` string inside
that object. The restricted-user result includes account counts, proxy ports and
runner details. `windows install`, `windows prepare-appcontainer` and
`windows uninstall` run locally and return the resulting status.

Change `Sandbox` errors in `src/protocol/failure/schema.rs`, then regenerate the
interface from `packages/landstrip`:

```sh
interface=varlink/io.github.landstrip.Sandbox.varlink
cargo run --example sandbox_interface > "$interface.tmp" &&
  mv "$interface.tmp" "$interface"
```

## Linux runtime requirements

- `container` uses Landlock ABI 6 or later (upstream Linux 6.12) and seccomp.
- `machine` requires read and write access to `/dev/kvm` on x86-64 or AArch64.
- `-s container -s machine` applies Landlock and seccomp before VM creation.
  `-s machine -s container` applies them after the broker loads the guest.

Landstrip uses user, PID and mount namespaces to manage every Linux process
tree. For resource limits it tries a systemd scope, then a delegated cgroup,
then PID-only supervision. Each available cgroup controller applies its
`resources.memory`, `resources.cpu` or `resources.pids` limit from the launch
file. Run `landstrip doctor` to see which controllers the host provides.

### Private application tree

Use `run -s container` with a runtime and an application directory to launch a
headless ELF program in a fresh root:

```sh
landstrip run -s container --runtime /opt/runtime --app /opt/demo \
  -- /app/bin/demo
```

The program sees `/opt/runtime` at `/usr` and `/opt/demo` at `/app`, both
read-only. It starts in `/app` with an empty, writable `/tmp`.

### AppImages

```sh
make package PLATFORMS=linux-arm64
make package PLATFORMS=linux-x64
```

Packaging requires a clean checkout and either Docker with BuildKit or Apple
`container`. The Debian 12 builder runs natively on the host CPU. For other
architectures, it uses a GNU cross-compiler and runs smoke tests under QEMU.
Both `landstrip` and the KVM broker link with mold. The AppImage in
`../../artifacts/` requires glibc 2.36 or later. Set
`APPIMAGE_EXTRACT_AND_RUN=1` to extract and run it without FUSE.

## Tests

Enable the `selftest` feature to build the randomized test runner:

```sh
# Linux
cargo run --features selftest -- selftest -s container

# macOS
cargo run --features selftest -- selftest -s seatbelt

# Windows
cargo run --features selftest -- selftest -s appcontainer
```

Use `--cases N` to set the number of cases per scenario and `--seed N` to repeat
a run. A failed case prints its own seed: use `--reproduce N SCENARIO` to rerun
just that case with the same build and shield. `make ci` at the repository root
also checks the npm packages and extensions.

## License

[LGPL-2.1-or-later](LICENSE)

[landstrip(1)]: man/man1/landstrip.1
[rust-toolchain.toml]: ../../rust-toolchain.toml
