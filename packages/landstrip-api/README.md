# @landstrip/landstrip-api

TypeScript APIs for Landstrip. Requires Node.js ≥18 and depends on
[`@landstrip/landstrip`](../landstrip-cli/README.md) to install the executable
for Linux, macOS, and Windows (x64/arm64).

## Install

```sh
npm install --save-dev @landstrip/landstrip-api
```

## Usage

```sh
npx landstrip run -p policy.json -- cargo test
npx landstrip check -p policy.json
npx landstrip doctor
```

See [usage](../../README.md#usage) for a policy example and
[landstrip(1)](../landstrip/man/man1/landstrip.1) for policy rules and platform
limits.

## Node.js API

```js
const { execFileSync } = require('node:child_process');
const { binaryPath } = require('@landstrip/landstrip-api');

execFileSync(
  binaryPath(),
  ['run', '-p', 'policy.json', '--', 'cargo', 'test'],
  { stdio: 'inherit' },
);
```

- `.`: binary lookup and policy/monitor types ([declarations](lib/index.d.ts)).
- `./proxy`: authenticated filtering proxies ([declarations](lib/proxy.d.ts)).
- `./shared`: policy/config helpers and Seatbelt parsing
  ([declarations](lib/shared.d.ts)).
- `./monitor`: Varlink framing and monitor service helpers
  ([declarations](lib/monitor.d.ts)).

- `binaryPath(platform?, arch?)` resolves an official installed binary or
  throws; `packageName(platform?, arch?)` returns its package name.
- `startFilterProxy` gates proxied domains and supports `allowedMethods`,
  host-scoped `headerRules` (`replaceTokens`, `upgradeHttps`), and loopback
  `upstreams` gateways so guests never need raw upstream credentials.
- `writeLandstripPolicyFile(policy, prefix?)` writes a temporary policy file and
  returns `{ dir, path }`. Remove `dir` with
  `rmSync(dir, { recursive: true, force: true })` after use; failed cleanup
  reports both errors and `dir` in an `AggregateError`.
- `parseSandboxConfig` and `deepMergeSandboxConfig` validate and merge
  `SandboxConfigFile` layers, including `macos.logTag` (forwarded by
  `buildLandstripPolicy`) and `linux.backend` (`'container'` by default, or
  `'machine'`, passed as `--backend` to `landstrip run`).
- `parseCommandReply` decodes one NUL-terminated Sandbox reply and throws
  `VarlinkError` for a named failure, preserving its structured parameters.
- `MonitorDecoder` incrementally decodes `Report`, `Ask`, and `Fail` calls,
  rejecting malformed UTF-8/JSON, oversized frames, and truncated EOF.
- `isQuestion` narrows an event to a pending question; write
  `decisionReply(event.question, 'allow' | 'deny')` to answer it. IDs are
  decimal strings and must be copied unchanged. Close the socket on decoder
  errors; the broker fails closed.
- `createMonitorPair()` returns two caller-owned connected Unix sockets in a
  private directory, avoiding a TCP listener race. Pass one endpoint to the
  child as fd 3 with `run --socket 3`; destroy the parent's copy after spawn and
  destroy the responder endpoint during cleanup.

The [Varlink interfaces](varlink) define the wire contract. Monitor failures
carry named Sandbox errors; denied accesses are separate typed events, not
exceptions. The former stanza protocol and `--trap` option are removed.

See [landstrip(1)](../landstrip/man/man1/landstrip.1) for `--socket` transport,
`macos.logTag` constraints, and platform enforcement details.

## Development

Run `make ci` from the repository root.

## License

[Apache-2.0](LICENSE); native binaries installed through `@landstrip/landstrip`
are [LGPL-2.1-or-later](../landstrip/LICENSE).
