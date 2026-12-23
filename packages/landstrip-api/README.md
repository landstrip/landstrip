# @landstrip/landstrip-api

Use Landstrip from Node.js 18 or later to run a command, build a sandbox policy,
and handle permission requests.

```sh
npm install --save-dev @landstrip/landstrip-api
```

The package installs the [launcher] and the native executable for your host.
`binaryPath()` returns the executable path and throws if the file is missing.
`packageName()` returns the name of the platform package.

## Run a command

Compute the checksum of `README.md` on Linux or macOS with the default shields.

```js
const { execFileSync } = require('node:child_process');
const { rmSync } = require('node:fs');
const { binaryPath } = require('@landstrip/landstrip-api');
const {
  buildLandstripPolicy,
  sandboxShields,
  writeLandstripPolicyFile,
} = require('@landstrip/landstrip-api/shared');

const shields = sandboxShields({});
const policy = buildLandstripPolicy({
  filesystem: { denyRead: ['~/.ssh'] },
  network: { allowNetwork: false },
});
const { dir, path } = writeLandstripPolicyFile(policy);
try {
  const shieldArgs = shields.flatMap((name) => ['--shield', name]);
  const args = ['run', ...shieldArgs, '-p', path, '--', 'cksum', 'README.md'];
  execFileSync(binaryPath(), args, { stdio: 'inherit' });
} finally {
  rmSync(dir, { recursive: true, force: true });
}
```

Set `linux.shields`, `macos.shields`, or `windows.shields` to an ordered array.
Linux accepts `container`, `machine`, or both in either order. macOS accepts
`seatbelt`; Windows accepts either `appcontainer` or `restricted-user`. The
respective defaults are `["container"]`, `["seatbelt"]`, and `["appcontainer"]`.
Use `[]` for a managed run without shields. Pass each selected name in its own
`--shield` option. On Windows, grant read access to the executable and its
dependencies when using shields. See [landstrip(1)] for setup.

Set `resources: { memory: '2G', cpu: 0.5, pids: 64 }` in the policy builder
options. Pi and OpenCode merge these limits individually across configuration
layers. Linux and Windows apply supported limits with or without shields. macOS
limits only the data segment of each process. Unsupported limits do not prevent
launch.

## Read a command reply

`doctor`, `check`, and `resolve` write one NUL-terminated JSON reply. Pass the
raw bytes (including the NUL) to `parseCommandReply()` from [`/shared`]. It
returns the `parameters` object or throws `VarlinkError` for a named error.

Use `parseDoctorReply()` to validate and return a typed [doctor report]. It
lists `shields` in activation order. `ShieldSelection` also allows an empty list
for native supervision. For example, `-s machine -s container` produces
`["machine", "container"]`. `supported` describes platform capabilities and
`available` reports the host's capabilities. When `ok` is false, `error` gives
the reason. Linux also reports the resource tier and cgroup controllers in
`placement`.

Use `probeHostReadiness(shields)` from [`/shared`] to check asynchronously. It
distinguishes an unavailable host from a probe that could not produce a report.

## Monitor a run

Create a listener before launching `run --shield NAME --monitor ENDPOINT`. The
[`/monitor`] module provides these transports:

- **Linux and macOS:** Pass `unix:/absolute/path` for a listening Unix socket.
  Alternatively, call `await createMonitorPair()`, pass one socket as child
  descriptor 3 and use `fd:3`. Close the parent's copy of that socket after
  spawning. Close the other socket when the run ends.
- **Windows:** Set `const pipe = await MonitorPipe.listen()` and pass
  `pipe.endpoint` to `--monitor`. `await pipe.accepted()` returns the first
  connected socket or `undefined` if the listener closed first. Close the
  listener with `pipe.close()` and destroy the accepted socket separately.

Pass each raw byte chunk to `MonitorDecoder.frames(chunk)`. It yields valid
events before throwing on a later framing error in the same chunk. Close the
stream on a framing error. All platforms report sandbox failures; on macOS the
connection closes when the program starts.

Linux policy runs also report denied operations. When `isQuestion(event)`
returns true, write `decisionReply(event.question, 'allow')` or
`decisionReply(event.question, 'deny')` to the stream in call order. The
decision applies to the same operation and target for the rest of the run. When
`pathBytes` or `targetBytes` is present, `path` or `target` is for display only.
Match policy against the exact bytes, or deny the question if you cannot.

Use matching releases of the native binary and the API.

## Query the Varlink service

Connect to the [foreground service] with `node:net` using the Unix socket path
or `\\.\pipe\NAME` on Windows. Send UTF-8 JSON followed by NUL, up to 64 KiB
including the terminator:

```js
socket.write('{"method":"io.github.landstrip.Diagnostics.Doctor"}\0');
```

Pass bytes through the first NUL to `parseDoctorReply()` and retain trailing
bytes for the next reply. The service does not reply to `oneway: true` requests.
`org.varlink.service.GetInfo` lists the available [interfaces].

## Filter HTTP traffic

`startFilterProxy()` from [`/proxy`] starts a local HTTP proxy. Configure the
allowed domains, methods, authentication, header substitutions, and upstream
routes. Direct the program to the proxy. Use `network.httpProxyPort` to limit
TCP access to that port on Linux, macOS, or Windows `restricted-user`.

## License

[Apache-2.0](LICENSE). Native binaries use
[LGPL-2.1-or-later](../landstrip/LICENSE).

[launcher]: ../landstrip-cli/README.md
[foreground service]: ../landstrip-cli/README.md#varlink-service
[landstrip(1)]: ../landstrip/man/man1/landstrip.1
[`/shared`]: lib/shared.d.ts
[`/monitor`]: lib/monitor.d.ts
[`/proxy`]: lib/proxy.d.ts
[doctor report]: lib/index.d.ts
[interfaces]: ../landstrip/varlink
