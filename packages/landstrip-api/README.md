# @landstrip/landstrip-api

This library lets a Node.js program start and monitor a command in a Landstrip
sandbox. The native `landstrip` executable enforces the policy for each run. The
library requires Node.js 18 or newer and installs the executable through
[`@landstrip/landstrip`](../landstrip-cli/README.md).

## Install

```sh
npm install --save-dev @landstrip/landstrip-api
```

## Usage

Use `binaryPath()` to locate the installed binary. The call throws if it cannot
locate the binary. `packageName()` returns the platform package name without
looking up the binary.

Save the [example policy](../../README.md#usage) as `policy.json` on Linux or
macOS. Pass the file to `run` and inherit the command's standard streams:

```js
const { execFileSync } = require('node:child_process');
const { binaryPath } = require('@landstrip/landstrip-api');

execFileSync(
  binaryPath(),
  ['run', '-p', 'policy.json', '--', 'cargo', 'test'],
  { stdio: 'inherit' },
);
```

## Policy and command replies

[`/shared`](lib/shared.d.ts) provides helpers for building policies, merging
extension settings and parsing macOS sandbox profiles. Pass a `LandstripPolicy`
to `writeLandstripPolicyFile()` to get `{ dir, path }`. Remove `dir` when the
child exits.

On Linux, set `linux.resources` in the policy to limit memory, CPU time or the
number of processes and threads in the sandbox. The `linux.backend` setting in
extension configuration is separate: pass it to `run --backend` to select
`container` (the default) or `machine`.

`parseCommandReply()` takes one NUL-terminated Varlink reply from `doctor`,
`check` or `resolve` and returns its parameters. A named failure throws
`VarlinkError`. Check `ok` in the `doctor` report: an unhealthy host returns
`ok: false` rather than a Varlink error. On Linux, `placement` reports the
resource tier (`systemd`, `cgroup` or `pid`) and available controllers. The
output of the sandboxed command is not a Varlink reply.

## Monitoring a run

[`/monitor`](lib/monitor.d.ts) decodes calls from `run --monitor ENDPOINT`. Only
Linux policy runs can request access through the monitor. On macOS and Windows
the monitor receives only failure notifications. On macOS the connection closes
when the program starts.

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

The optional Linux `serve` command provides a separate Varlink service for host
diagnostics and running sandboxes. It does not handle permission requests. See
the [Varlink interfaces](varlink) for message fields and
[landstrip(1)](../landstrip/man/man1/landstrip.1) for platform limits. The
[root declarations](lib/index.d.ts) list the exported types.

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
