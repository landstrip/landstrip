# @landstrip/landstrip-api

`@landstrip/landstrip-api` provides the native executable path, policy helpers,
monitor protocol, and network proxy for Node.js 18 or later. It depends on
[`@landstrip/landstrip`](../landstrip-cli/README.md).

## Installation

```sh
npm install --save-dev @landstrip/landstrip-api
```

## Usage

`binaryPath()` returns the native executable path or throws if the executable is
missing. `packageName()` returns the platform package name without checking for
the executable.

On Linux or macOS, save the [example policy](../../README.md#usage) as
`policy.json` and pass it to `run`:

```js
const { execFileSync } = require('node:child_process');
const { binaryPath } = require('@landstrip/landstrip-api');

execFileSync(
  binaryPath(),
  ['run', 'container', '-p', 'policy.json', '--', 'cargo', 'test'],
  { stdio: 'inherit' },
);
```

## Policy and command replies

[`/shared`](lib/shared.d.ts) exports `buildLandstripPolicy()` and
`writeLandstripPolicyFile()`. The latter takes a `LandstripPolicy` and returns
`{ dir, path }`. Remove `dir` when the child exits or fails to start.

`buildLandstripPolicy({ linux: { resources: { cpu: 0.5, pids: 64 } } })` limits
the sandbox to half a CPU and 64 processes and threads in total. The policy also
accepts `memory` in bytes or with a `K`, `M`, `G`, or `T` suffix. Select
`container`, `machine`, `container,machine` or `machine,container` as a single
argument after `run`. List `container` first to confine VM setup or last to
apply it after loading the guest.

`parseCommandReply()` takes one NUL-terminated Varlink reply from `doctor`,
`check` or `resolve` and returns its parameters. A named failure throws
`VarlinkError`. Check `ok` in the `doctor` report: an unhealthy host returns
`ok: false` rather than a Varlink error. On Linux, `placement` reports the
resource tier (`systemd`, `cgroup` or `pid`) and available controllers. The
output of the sandboxed command is not a Varlink reply.

## Monitoring a run

[`/monitor`](lib/monitor.d.ts) decodes calls from
`run SHIELD --monitor ENDPOINT`. Only Linux policy runs can request access
through the monitor. On macOS and Windows the monitor receives only failure
notifications. On macOS the connection closes when the program starts.

On Linux and macOS, listen on a Unix socket and pass `unix:/absolute/path`.
Alternatively, use `createMonitorPair()` and pass one of its connected sockets
as fd 3 with `--monitor fd:3`. Close the parent's copy of the inherited endpoint
after spawning, and close the other endpoint when done.

On Windows, listen on a private, local, byte-mode named pipe and pass
`pipe:NAME` for `\\.\pipe\NAME`. Keep the listener inaccessible to untrusted
clients. `MonitorPipe.listen()` creates a pipe with a random name and keeps only
its first connection; pass its `endpoint` and read from the socket that
`accepted()` resolves to. Call `close()` on the listener when the run ends. If
Landstrip never connected, `accepted()` then resolves to `undefined`. Closing
the listener does not close an accepted socket.

Pass data from the connected stream to `MonitorDecoder.push()`. For each
returned event, use `isQuestion(event)` to see if it needs a reply. Write
`decisionReply(event.question, 'allow')` or
`decisionReply(event.question, 'deny')` to the stream. Copy the decimal ID
unchanged. Close the stream on a decoding error; a broken connection does not
grant access. Denied accesses are events, not exceptions.

## Varlink service

`serve SHIELD --listen ENDPOINT` accepts local clients independently of `run`.
It does not handle permission requests. Connect with `node:net` using the socket
path without `unix:` on Linux and macOS, or `\\.\pipe\NAME` for `pipe:NAME` on
Windows. Keep the connection open until the reply arrives.

Each request is a UTF-8 JSON object followed by a NUL byte. The limit is 64 KiB
including the NUL. For example, send this string to check the host:

```js
socket.write('{"method":"io.github.landstrip.Diagnostics.Doctor"}\0');
```

Buffer the reply through its terminating NUL before calling `parseCommandReply`.
A single `data` event need not contain exactly one reply. The result has the
[`DoctorReport`](lib/index.d.ts) shape. Only the `linux` variant includes
`backend` and `placement`. `backend` preserves the comma-separated activation
order, as do Linux instance records.

`org.varlink.service.GetInfo` lists the available interfaces. Only Linux
provides `io.github.landstrip.Instances`. See the
[interface definitions](varlink) and
[landstrip(1)](../landstrip/man/man1/landstrip.1).

## Network proxy

[`/proxy`](lib/proxy.d.ts) starts a separate local HTTP proxy with
`startFilterProxy()`. The caller decides which destination domains to allow and
can require proxy authentication. It can also restrict HTTP methods, replace
header tokens for named hosts, or forward local URL paths to configured servers.
The proxy checks only traffic sent through it. Use the sandbox policy to block
direct network access.

## Development

Run `make ci` from the repository root.

## License

[Apache-2.0](LICENSE); native binaries installed through `@landstrip/landstrip`
are [LGPL-2.1-or-later](../landstrip/LICENSE).
