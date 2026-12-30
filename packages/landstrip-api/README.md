# @landstrip/landstrip-api

Use Landstrip from Node.js 18 or later to run commands, set resource limits,
select shields and handle permission requests.

```sh
npm install --save-dev @landstrip/landstrip-api
```

The package installs the [launcher] and the native executable for your host.
`binaryPath()` returns the executable path and throws if the file is missing.
`packageName()` returns the name of the platform package.

## Run a command

On Linux or macOS, `sandboxShields({})` selects a shield for `cksum`. The CLI
runs without shields by default.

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

`sandboxShields()` reads the ordered list for the current host. Set it to `[]`
to disable shields. Pass each selected shield in its own `--shield` option.

- `linux.shields` defaults to `["container"]`. Linux also accepts `machine` or
  both shields in either order.
- `macos.shields` defaults to `["seatbelt"]`. On Apple silicon, set
  `macos.allowMetal` to `true` to let sandboxed commands use the GPU and Metal
  shader compiler. Access is off by default.
- `windows.shields` defaults to `["appcontainer"]`. For `["restricted-user"]`,
  see [Windows setup]. Grant read access to the executable and its dependencies.

`buildLandstripPolicy()` sets access rules. Set [resource limits] separately in
the launch object.

## Manage jobs

[`/jobs`](lib/jobs.d.ts) provides `runJob()` for foreground commands and
`startJob()` for background jobs. Both accept a `Launch` object with [execution,
supervision and resource settings][launch settings]. The client converts memory
sizes such as `'2G'` to a safe integer byte count.

```js
import { once } from 'node:events';
import { runJob, startJob, waitJob } from '@landstrip/landstrip-api/jobs';

const run = runJob(['run', '--', 'cksum', 'README.md'], {
  stdio: 'inherit',
  launch: {
    supervision: { timeoutMs: 30_000 },
    resources: { memory: '2G', cpu: 0.5, pids: 64 },
  },
});
const [code] = await once(run.child, 'close');
if (code === 124 && (await run.get()).state === 'timedOut') {
  console.error('cksum timed out');
}

const job = await startJob({
  program: 'cksum',
  args: ['README.md'],
  launch: { execution: { output: 'checksum.log' } },
});
console.log(await waitJob(job.id));
```

`runJob()` takes CLI arguments starting with `run` and returns a handle with
`id` and `child` (for streams and events). `run.get()` reads the current record.
`run.get()` and `run.stop()` use the launcher environment.

`await run.stop()` has five seconds to request a stop (including retries) and
confirm that the launcher exited. If the deadline expires, it rejects without
killing the launcher. Concurrent calls share one attempt. You can retry after
failure or call again after exit.

With the default `{ mode: 'parent' }`, the job stops when Node exits. Set the
owner to `{ mode: 'detached' }` to keep it running or `{ mode: 'pid', pid }` to
track another process.

On Linux, set `payloadEnv` in `runJob()` to replace a native or `container`
command's environment. Use an absolute command path and pass `payloadEnv: {}`
for an empty environment. Landstrip reads the values from a separate descriptor
and closes it before launch. `env` still sets the launcher and job-control
environment.

`startJob(request, context)` accepts a [Jobs.Start request][Jobs] and returns a
promise for the job record. Only `startJob()` accepts `launch.execution.output`.
Background jobs are detached by default. To attach one to Node, set
`launch.supervision.owner` to `{ mode: 'pid', pid: process.pid }`.

Manage jobs by ID with `getJob(id)`, `waitJob(id, timeoutMs)` and `stopJob(id)`.
`listJobs()` returns running jobs only, oldest first.

`waitJob()` and `run.wait()` return a terminal record. Omit the limit to wait
indefinitely or pass a nonnegative integer in milliseconds (zero to check now).
A wait timeout rejects the promise without stopping the job.

`exitCode` is absent for `running`, optional for `failed` and required for
`exited`, `stopped` and `timedOut`. Check `state` to distinguish a stop (143) or
timeout (124) from a program returning the same code.

### Jobs transport

Each Jobs request starts `landstrip serve --stdio` by default. In the final
`context` argument, set `cwd`, `env`, `uid` and `gid` for that process or use
`endpoint` alone to connect to a running service (`'unix:/absolute/path'` on
Unix, `'pipe:NAME'` on Windows). The client never falls back to a subprocess.
See [service options] for launch path resolution.

Reuse `context` to reach the same registry. For example, pass
`{ endpoint: 'unix:/run/user/1000/landstrip.sock' }` to both
`startJob(request, context)` and `waitJob(job.id, undefined, context)`.

Named errors reject with `VarlinkError` from [`/shared`]. Check `error.error`
for the [Varlink error name][Jobs] and `error.parameters.message` for details.

## Check host readiness

Call `probeHostReadiness(shields, options)` from [`/shared`] with shield names
in activation order or `[]` for an unshielded check.

```js
import {
  probeHostReadiness,
  sandboxShields,
} from '@landstrip/landstrip-api/shared';

const result = await probeHostReadiness(sandboxShields({}));
if (result.status !== 'ready') console.error(result.status, result.reason);
```

The default stdio probe includes `binary` once it resolves the executable. As
with [Jobs](#jobs-transport), `{ endpoint }` uses a running service without
binary lookup. Pass `signal` to cancel. Both transports limit probes to 10
seconds and replies to 64 KiB including the final NUL.

- `ready`: the host can run the selection.
- `unavailable`: the probe completed with `ok: false`. `reason` gives the error.
- `probe-failed`: no valid report for the selection. `reason` explains why,
  including cancellation or timeout.

## Read a command reply

Pass the raw [command reply][output] bytes (including the NUL) to
`parseCommandReply()` from [`/shared`]. It returns the `parameters` object or
throws `VarlinkError` for a named error.

For `doctor` or `Diagnostics.Probe`, `parseProbeReply()` returns a flat
[`ProbeReport`] with `ok`, `platform`, the ordered `shields` list, and platform
(`supported`) and host (`available`) capabilities. Only Linux includes
`placement` (resource tier and cgroup controllers). Only `ok: false` includes
`error`.

On Windows, `await restrictedUserProxyPortRange(signal)` from [`/shared`] calls
`Windows.Status` over standard I/O. It returns `{ low, high }` for a healthy
restricted-user installation and rejects if only AppContainer is available or
the installation is unhealthy.

## Monitor a run

Set up a [`/monitor`] transport before launching
`run --shield NAME --monitor ENDPOINT`:

- **Linux and macOS:** Pass `unix:/absolute/path` for a listening Unix socket.
  Or call `await createMonitorPair()`, pass one socket as child descriptor 3 and
  use `fd:3`. Close the parent's copy after spawning and the other socket when
  the run ends.
- **Windows:** Set `const pipe = await MonitorPipe.listen()` and pass
  `pipe.endpoint` to `--monitor`. `await pipe.accepted()` returns the first
  connected socket or `undefined` if the listener closed first. Close the
  listener with `pipe.close()` and destroy the accepted socket separately.

Call `attachMonitor(socket, handlers)` on the connected socket before any I/O.
It handles the [monitor protocol]. `onReport` receives reports and sandbox
failures as they arrive, even while a question is pending.

Return `'allow'` or `'deny'` from `onQuestion(question, signal)`. Without a
handler, the session denies all questions. Landstrip reuses each decision for
the same operation and target until the run ends.

If `pathBytes` or `targetBytes` is present, match policy against those exact
bytes, not the display text in `path` or `target`. Deny the request if you
cannot match the bytes.

The session answers in call order and allows up to 1,024 unanswered questions
and 4 MiB of pending question frames. Implement `onError` for protocol, socket
or decision-handler errors. `onClose` runs once after the question's signal is
aborted. Destroy the socket to cancel; never write to it directly.

Use matching releases of the native binary and the API.

## Query the Varlink service

For calls outside the API, connect with `node:net` using the Unix socket path or
`\\.\pipe\NAME` on Windows. The [Varlink service] reference covers framing,
request limits and interface discovery.

```js
const method = 'io.github.landstrip.Diagnostics.Probe';
socket.write(JSON.stringify({ method, parameters: { shields: [] } }) + '\0');
```

Pass bytes through the first NUL to `parseProbeReply()` and retain trailing
bytes for the next reply.

## Filter HTTP traffic

`startFilterProxy()` from [`/proxy`] starts a local HTTP proxy. Configure the
allowed domains, methods, authentication, header substitutions, and upstream
routes. Direct the program to the proxy. Use `network.httpProxyPort` to limit
TCP access to that port on Linux, macOS, or Windows `restricted-user`.

## License

[Apache-2.0](LICENSE). Native binaries use
[LGPL-2.1-or-later](../landstrip/LICENSE).

[launcher]: https://www.npmjs.com/package/@landstrip/landstrip
[Windows setup]: https://landstrip.github.io/landstrip.1.html#Windows
[resource limits]: https://landstrip.github.io/landstrip.1.html#Resource_limits
[launch settings]: https://landstrip.github.io/landstrip.1.html#LAUNCH
[Jobs]: https://landstrip.github.io/landstrip.1.html#Jobs
[service options]: https://landstrip.github.io/landstrip.1.html#Service_options
[output]: https://landstrip.github.io/landstrip.1.html#OUTPUT
[monitor protocol]:
  https://landstrip.github.io/landstrip.1.html#Monitor_protocol
[Varlink service]: https://landstrip.github.io/landstrip.1.html#Varlink_service
[`/shared`]: lib/shared.d.ts
[`/monitor`]: lib/monitor.d.ts
[`/proxy`]: lib/proxy.d.ts
[`ProbeReport`]: lib/index.d.ts
