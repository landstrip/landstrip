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

This example runs `cksum` with the shield that `sandboxShields({})` selects for
Linux or macOS. The CLI itself defaults to native supervision.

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
for native supervision. Pass each selected shield in its own `--shield` option.

- `linux.shields` defaults to `["container"]`. Linux also accepts `machine` or
  both shields in either order.
- `macos.shields` defaults to `["seatbelt"]`.
- `windows.shields` defaults to `["appcontainer"]`. Windows also accepts
  `["restricted-user"]`. Grant read access to the executable and its
  dependencies. See [landstrip(1)] for setup.

`buildLandstripPolicy()` sets access rules. Set [resource limits] separately in
the launch object for both native and shielded jobs. The CLI accepts `--launch`
(`-l`) with a JSON file path or inline `json:{...}` on `run` and `start`.

## Manage jobs

Use [`/jobs`](lib/jobs.d.ts) to run a foreground process with `runJob()` or
start a background job with `startJob()`. Both accept an optional `launch`
object of type `Launch`:

- `execution.cwd` sets the command's working directory. Only `startJob()`
  accepts `execution.output`.
- `supervision` sets `owner`, a positive `timeoutMs` and a nonnegative `graceMs`
  in whole milliseconds. Landstrip enforces the deadline and stops the process
  tree.
- `resources` sets `memory`, `cpu` and `pids`. Memory accepts bytes or a `K`,
  `M`, `G` or `T` suffix. The client sends the byte count as a safe integer.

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

`runJob()` takes the full CLI argument list starting with `run`. It returns a
handle with `id` and the Node `child` process. Use `child` for streams and
events. `run.get()` reads the current record and `run.wait()` waits for the
final record. `await run.stop()` stops the job and is safe to call again or
after exit. These calls use the launcher environment. By default,
`launch.supervision.owner` is `{ mode: 'parent' }`, so the job stops when Node
exits. Set `{ mode: 'detached' }` to let it continue or `{ mode: 'pid', pid }`
to track another process.

On Linux, set `payloadEnv` to replace the environment of the command in a native
or `container` job. Use an absolute command path. `env` still sets the launcher
and job-control environment. Pass `payloadEnv: {}` for an empty command
environment. Landstrip reads the values from a separate descriptor and closes it
before starting the command.

`startJob(request, context)` returns a promise for the job record. Pass
`program` and optional `args`, `shields`, `policy` (a file path) and `launch` in
the request. Background jobs default to `{ mode: 'detached' }` and reject
`parent`. Set `launch.supervision.owner` to `{ mode: 'pid', pid: process.pid }`
to attach one to Node. Standard streams default to the null device.
`launch.execution.output` directs stdout and stderr to a new file.

Use `getJob(id)`, `waitJob(id, timeoutMs)` and `stopJob(id)` to manage jobs by
ID. `listJobs()` returns running jobs only, oldest first. `waitJob()` and
`run.wait()` return a terminal record. Omit the wait limit to wait indefinitely
or pass a nonnegative integer in milliseconds. Zero checks immediately. A wait
timeout rejects the promise without stopping the job.

A `running` record has no `exitCode`. An `exited`, `stopped` or `timedOut`
record always has one. A `failed` record may have one. Check `state` to tell a
stop (143) or timeout (124) from a program that returned the same code.

### Jobs transport

By default, each Jobs request starts `landstrip serve --stdio`, writes one
Varlink request, closes stdin and reads one reply. The optional final `context`
argument sets `cwd`, `env`, `uid` and `gid` for that local service process. Use
the same context for subsequent calls so they find the same registry.

To use a running service, pass `{ endpoint: 'unix:/absolute/path' }` on Linux or
macOS or `{ endpoint: 'pipe:NAME' }` on Windows. The client connects directly
and never falls back to a subprocess. The service uses its own working
directory, environment and credentials. Do not combine `endpoint` with `cwd`,
`env`, `uid` or `gid` in the context. `launch.execution.cwd` sets the command's
working directory. Relative policy and output paths resolve from the service
directory.

```js
const context = { endpoint: 'unix:/run/user/1000/landstrip.sock' };
const job = await startJob(
  { program: 'pwd', launch: { execution: { cwd: '/tmp' } } },
  context,
);
console.log(await waitJob(job.id, undefined, context));
```

Requests are limited to 64 KiB and replies to 16 MiB, including the final NUL.
Named errors reject with `VarlinkError` from [`/shared`]. Check `error.error`
for `io.github.landstrip.Jobs.NotFound`, `io.github.landstrip.Jobs.WaitTimeout`
or `io.github.landstrip.Jobs.Failed` and `error.parameters.message` for details.
Invalid parameters can produce `org.varlink.service.InvalidParameter`.

## Check host readiness

Use `probeHostReadiness(shields, options)` from [`/shared`] to check the host.
Pass shield names in activation order or `[]` for native supervision.

```js
import {
  probeHostReadiness,
  sandboxShields,
} from '@landstrip/landstrip-api/shared';

const result = await probeHostReadiness(sandboxShields({}));
if (result.status !== 'ready') console.error(result.status, result.reason);
```

By default, the probe starts `landstrip serve --stdio` and includes `binary` in
its result once it resolves the executable path. Pass `{ endpoint }` to use a
running service as for [Jobs](#jobs-transport). The client skips binary lookup
and never falls back to a subprocess. Pass `signal` in the options to cancel.
Both transports limit the probe to 10 seconds and the reply to 64 KiB including
the final NUL.

- `ready`: the host can run the selection.
- `unavailable`: the probe completed with `ok: false`. `reason` gives the
  reported error.
- `probe-failed`: the client could not obtain a valid report for the selection.
  `reason` describes the failure, including cancellation or timeout.

## Read a command reply

`doctor`, `check`, `resolve` and `windows status` write one NUL-terminated JSON
reply. Pass the raw bytes (including the NUL) to `parseCommandReply()` from
[`/shared`]. It returns the `parameters` object or throws `VarlinkError` for a
named error.

Use `parseProbeReply()` for a `doctor` or `Diagnostics.Probe` reply. It returns
the flat [`ProbeReport`] with `ok`, `platform` and the ordered `shields` list.
`supported` describes platform capabilities and `available` reports the host's
capabilities. Only Linux includes `placement`, with the resource tier and cgroup
controllers. Only `ok: false` includes `error`.

On Windows, `await restrictedUserProxyPortRange(signal)` from [`/shared`] calls
`Windows.Status` over standard I/O. It returns `{ low, high }` for a healthy
restricted-user installation and rejects if only AppContainer is available or
the installation is unhealthy.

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

Call `attachMonitor(socket, handlers)` on the connected socket before reading or
writing. It owns framing, replies and teardown. `onReport` receives reports and
sandbox failures as they arrive, even while a question is pending. All platforms
report sandbox failures; on macOS the connection closes when the program starts.

On Linux, shielded runs with a policy can also ask for a decision. Return
`'allow'` or `'deny'` from `onQuestion(question, signal)`; without a handler,
the session denies all questions. The decision applies to the same operation and
target for the rest of the run. When `pathBytes` or `targetBytes` is present,
`path` or `target` is for display only. Match policy against the exact bytes, or
deny the question if you cannot.

The session answers in call order, with at most 1,024 unanswered questions and 4
MiB of pending question frames. Implement `onError` to handle protocol, socket
or decision-handler errors. `onClose` runs once after the question's signal is
aborted. Destroy the socket to cancel a session explicitly; do not write to it
directly.

Use matching releases of the native binary and the API.

## Query the Varlink service

Connect to the [foreground service] with `node:net` using the Unix socket path
or `\\.\pipe\NAME` on Windows. Send UTF-8 JSON followed by NUL, up to 64 KiB
including the terminator:

```js
const method = 'io.github.landstrip.Diagnostics.Probe';
socket.write(JSON.stringify({ method, parameters: { shields: [] } }) + '\0');
```

`Probe` requires `shields`, an array of CLI names in activation order. Invalid
selections produce `org.varlink.service.InvalidParameter`. If the service cannot
run the probe, it returns `io.github.landstrip.Diagnostics.ProbeFailed` with a
string `message`.

Pass bytes through the first NUL to `parseProbeReply()` and retain trailing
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
[resource limits]: ../../README.md#resource-limits
[foreground service]: ../landstrip-cli/README.md#varlink-service
[landstrip(1)]: ../landstrip/man/man1/landstrip.1
[`/shared`]: lib/shared.d.ts
[`/monitor`]: lib/monitor.d.ts
[`/proxy`]: lib/proxy.d.ts
[`ProbeReport`]: lib/index.d.ts
[interfaces]: ../landstrip/varlink
