# @landstrip/landstrip-api

Use this library to start and monitor Landstrip from a Node.js program. The
library does not enforce the sandbox; the native `landstrip` process does. This
package requires Node.js 18 or newer and installs the binary through
[`@landstrip/landstrip`](../landstrip-cli/README.md).

## Install

```sh
npm install --save-dev @landstrip/landstrip-api
```

## Usage

Use `binaryPath()` to locate the installed binary. The call throws if it cannot
locate the binary. `packageName()` returns the platform package name without
looking up the binary.

Save a [policy file](../../README.md#usage), then pass it to the command:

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

[`/shared`](lib/shared.d.ts) has helpers for building policies, reading and
merging extension configuration, and parsing macOS sandbox profiles.
`writeLandstripPolicyFile()` returns `{ dir, path }`; remove `dir` when the
child exits. `linux.backend` selects `container` (default) or `machine` for
callers that pass it to `landstrip run --backend`.

`parseCommandReply()` reads one NUL-terminated Varlink reply from `check`,
`resolve`, or `doctor`. A named failure throws `VarlinkError` with the reply's
parameters. The child program's output is not a Varlink reply.

## Monitoring a run

[`/monitor`](lib/monitor.d.ts) reads calls from `run --monitor ENDPOINT`. On
Linux and macOS, listen on a Unix socket and pass `unix:/absolute/path`, or use
`createMonitorPair()` and pass one of its connected sockets as fd 3 with
`--monitor fd:3`. Close the parent's copy of the inherited endpoint after
spawning, and close the other endpoint when done.

On Windows, listen on a private, local, byte-mode named pipe and pass
`pipe:NAME` for `\\.\pipe\NAME`. Keep the listener inaccessible to untrusted
clients. `MonitorPipe.listen()` creates a pipe with a random name and keeps only
its first connection; pass its `endpoint` and read from the socket that
`accepted()` resolves to. Close it after the run so that `accepted()` settles
when Landstrip never connected. Windows sends failure notifications but does not
ask for permission.

Pass data from the connected stream to `MonitorDecoder.push()`. For each
returned event, use `isQuestion(event)` to see if it needs a reply. Write
`decisionReply(event.question, 'allow')` or
`decisionReply(event.question, 'deny')` to the stream. Copy the decimal ID
unchanged. Close the stream on a decoding error; a broken connection does not
grant access. Denied accesses are events, not exceptions.

See the [Varlink interfaces](varlink) for message fields and
[landstrip(1)](../landstrip/man/man1/landstrip.1) for when each platform sends
notifications or asks for permission. The [root declarations](lib/index.d.ts)
list the binary lookup functions and exported types.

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
