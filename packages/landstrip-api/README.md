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

Compute the checksum of `README.md` on Linux or macOS. The [`/shared`] module
selects `seatbelt` on macOS and reads `linux.shield` on Linux.

```js
const { execFileSync } = require('node:child_process');
const { rmSync } = require('node:fs');
const { binaryPath } = require('@landstrip/landstrip-api');
const {
  buildLandstripPolicy,
  sandboxShield,
  writeLandstripPolicyFile,
} = require('@landstrip/landstrip-api/shared');

const shield = sandboxShield({ linux: { shield: 'container' } });
const policy = buildLandstripPolicy({
  filesystem: { denyRead: ['~/.ssh'] },
  network: { allowNetwork: false },
});
const { dir, path } = writeLandstripPolicyFile(policy);
try {
  const args = ['run', shield, '-p', path, '--', 'cksum', 'README.md'];
  execFileSync(binaryPath(), args, { stdio: 'inherit' });
} finally {
  rmSync(dir, { recursive: true, force: true });
}
```

On Linux, `linux.shield` accepts `container`, `machine`, `container,machine`, or
`machine,container`. Pass the selection as one argument. To set resource limits,
include `linux: { resources: { cpu: 0.5, pids: 64, memory: '2G' } }` in the
policy builder options.

On macOS, `macos.shield` accepts only `seatbelt`, the default.

On Windows, select `appcontainer` or `restricted-user` in `windows.shield`.
Grant read access to the executable and its dependencies. See [landstrip(1)] for
account setup and network options.

## Read a command reply

`doctor`, `check`, and `resolve` write one NUL-terminated JSON reply. Pass the
complete UTF-8 string to `parseCommandReply()` from [`/shared`]. It returns the
`parameters` object or throws `VarlinkError` for a named error.

A [doctor report] lists `shields` in activation order. The `Shields` type covers
all platforms. For example, `machine,container` produces
`["machine", "container"]`. `supported` describes platform capabilities and
`available` reports the host's capabilities. When `ok` is false, `error` gives
the reason. Linux also reports the resource tier and cgroup controllers in
`placement`.

## Monitor a run

Create a listener before launching `run SHIELD --monitor ENDPOINT`. The
[`/monitor`] module provides these transports:

- **Linux and macOS:** Pass `unix:/absolute/path` for a listening Unix socket.
  Alternatively, call `await createMonitorPair()`, pass one socket as child
  descriptor 3 and use `fd:3`. Close the parent's copy of that socket after
  spawning. Close the other socket when the run ends.
- **Windows:** Set `const pipe = await MonitorPipe.listen()` and pass
  `pipe.endpoint` to `--monitor`. `await pipe.accepted()` returns the first
  connected socket or `undefined` if the listener closed first. Close the
  listener with `pipe.close()` and destroy the accepted socket separately.

Iterate `MonitorDecoder.frames(chunk)` for each chunk. It yields valid events
before throwing on a later framing error in the same chunk. Close the stream on
a framing error. All platforms report sandbox failures; on macOS the connection
closes when the program starts.

Linux policy runs also report denied operations. When `isQuestion(event)`
returns true, write `decisionReply(event.question, 'allow')` or
`decisionReply(event.question, 'deny')` to the stream in call order. The
decision applies to the same operation and target for the rest of the run. When
`pathBytes` or `targetBytes` is present, `path` or `target` is for display only.
Match policy against the exact bytes, or deny the question if you cannot.

The `Monitor` wire interface changed in place. Filesystem and network calls use
separate methods and flat parameters instead of `Ask` and `Report`. Use the same
release of the native binary and the API.

## Query the Varlink service

Start the [foreground service]. Connect with `node:net` using the absolute
socket path on Unix or `\\.\pipe\NAME` on Windows. Send a UTF-8 JSON request
terminated by a NUL byte (up to 64 KiB including the terminator):

```js
socket.write('{"method":"io.github.landstrip.Diagnostics.Doctor"}\0');
```

Accumulate data through the first NUL byte and pass that reply to
`parseCommandReply()`. Save trailing bytes for the next reply.
`org.varlink.service.GetInfo` lists the available [interfaces]. Linux clients
can use `io.github.landstrip.Instances` to inspect and stop running sandboxes.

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
