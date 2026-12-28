// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

import assert from 'node:assert/strict';
import { execFile, spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { createConnection, createServer } from 'node:net';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const [binary] = process.argv.slice(2);
const timeout = 15_000;
const exitTimeout = 5_000;
const maxReplyBytes = 16 * 1024 * 1024;
const maxCliReplyBytes = 64 * 1024; // doctor and windows status
const windows = process.platform === 'win32';
const linux = process.platform === 'linux';
const env = { ...process.env, RUST_LOG: 'off' };
const service = 'org.varlink.service';
const diagnostics = 'io.github.landstrip.Diagnostics';
const jobs = 'io.github.landstrip.Jobs';
const policy = 'io.github.landstrip.Policy';
const attestation = 'io.github.landstrip.Attestation';
const windowsInterface = 'io.github.landstrip.Windows';
const info = { method: `${service}.GetInfo` };
const probe = { method: `${diagnostics}.Probe`, parameters: { shields: [] } };
const input = { cwd: process.cwd(), sources: [{ format: 'json', document: '{}' }] };
const checkPolicy = { method: `${policy}.Check`, parameters: { input, shields: [] } };
const resolvePolicy = { method: `${policy}.Resolve`, parameters: { input } };
const describe = {
  method: `${service}.GetInterfaceDescription`,
  parameters: { interface: diagnostics },
};
const missing = { method: 'org.example.Missing.Ping' };
const unknown = { method: `${service}.Unknown` };
const invalid = { ...probe, parameters: { unexpected: true } };
const frame = (value) => `${JSON.stringify(value)}\0`;
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function decodeReply(payload) {
  assert.ok(payload.length > 0, 'empty Varlink reply');
  const reply = JSON.parse(utf8.decode(payload));
  assert.ok(isObject(reply), 'expected a Varlink reply object');
  return reply;
}

function cliParameters(output) {
  assert.ok(output.length <= maxCliReplyBytes, 'CLI reply exceeds the frame limit');
  assert.ok(
    output.length > 1 && output.indexOf(0) === output.length - 1,
    'expected exactly one nonempty NUL-terminated CLI reply',
  );
  const reply = decodeReply(output.subarray(0, -1));
  assert.ok(Object.keys(reply).every((key) => key === 'parameters' || key === 'continues'));
  assert.ok(reply.continues === undefined || reply.continues === false, 'expected a final CLI reply');
  assert.ok(isObject(reply.parameters), 'expected CLI reply parameters');
  return reply.parameters;
}

// Exercise the real CLI against replies independent of the host's health.
async function checkClientReply(path, endpoint, args, request, parameters, status) {
  const server = createServer();
  const listening = once(server, 'listening');
  server.listen(path);
  await listening;

  const abort = new AbortController();
  let socket;
  try {
    const exchange = once(server, 'connection', { signal: abort.signal }).then(async ([peer]) => {
      socket = peer;
      const chunks = [];
      let size = 0;
      for await (const chunk of peer.iterator({ destroyOnReturn: false })) {
        size += chunk.length;
        assert.ok(size <= 1024, 'expected a small Varlink request');
        const end = chunk.indexOf(0);
        if (end === -1) {
          chunks.push(chunk);
          continue;
        }
        assert.equal(end, chunk.length - 1, 'unexpected extra request bytes');
        chunks.push(chunk.subarray(0, end));
        assert.deepEqual(decodeReply(Buffer.concat(chunks)), request);
        peer.end(frame({ parameters }));
        return;
      }
      assert.fail('CLI disconnected without a request');
    });
    const cli = new Promise((resolve, reject) => {
      execFile(
        binary,
        [...args, '--endpoint', endpoint],
        { env, timeout, signal: abort.signal, encoding: 'buffer' },
        (error, stdout, stderr) => {
          if (error && typeof error.code !== 'number') reject(error);
          else resolve({ status: error?.code ?? 0, stdout, stderr });
        },
      );
    });
    const [result] = await Promise.all([cli, exchange]);
    assert.equal(result.status, status, result.stderr.toString());
    assert.deepEqual(cliParameters(result.stdout), parameters);
  } finally {
    abort.abort();
    socket?.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
}

async function checkStatusClients(dir, name, report) {
  const unavailable = {
    ...report,
    ok: false,
    error: 'test host unavailable',
    available: {
      filesystemTiers: [],
      networkMediation: false,
      unixSocketFiltering: false,
      processIsolation: false,
    },
  };
  const cases = [[['doctor'], probe, unavailable, 1]];
  if (windows) {
    const request = { method: `${windowsInterface}.Status` };
    for (const ok of [true, false]) {
      const args = ['windows', 'status'];
      const error = ok ? {} : { error: unavailable.error };
      const restrictedUser = {
        version: 3,
        complete: true,
        restrictedAccounts: 4,
        unrestrictedAccounts: 1,
        proxyPortLow: 40000,
        proxyPortHigh: 40015,
        runner: 'C:\\landstrip\\runner.exe',
        runnerHealthy: true,
        accountsHealthy: ok,
        ...error,
      };
      cases.push(
        [args, request, { appContainer: error }, Number(!ok)],
        [args, request, { restrictedUser }, Number(!ok)],
      );
    }
  }
  for (const [index, [args, request, parameters, status]] of cases.entries()) {
    const id = `${name}-${index}`;
    const path = windows ? `\\\\.\\pipe\\${id}` : join(dir, `client-${index}`);
    const endpoint = windows ? `pipe:${id}` : `unix:${path}`;
    await checkClientReply(path, endpoint, args, request, parameters, status);
  }
}

async function connect(path, signal) {
  const deadline = performance.now() + timeout;
  for (;;) {
    signal.throwIfAborted();
    const socket = createConnection({ path, signal });
    socket.setTimeout(timeout, () => socket.destroy(new Error('Varlink exchange timed out')));
    try {
      await once(socket, 'connect');
      return socket;
    } catch (error) {
      socket.destroy();
      if (
        performance.now() >= deadline ||
        !['ENOENT', 'ECONNREFUSED', 'EBUSY'].includes(error.code)
      ) {
        throw error;
      }
      await delay(25, undefined, { signal });
    }
  }
}

async function checkIncompleteRequest(path, signal) {
  const socket = await connect(path, signal);
  // Keep the connection active without completing the request.
  const trickle = setInterval(() => socket.write(' '), 250);
  try {
    socket.write(frame(info).slice(0, -1));
    socket.resume();
    const [hadError] = await once(socket, 'close', { signal: AbortSignal.timeout(timeout) });
    assert.equal(hadError, false);
    assert.equal(socket.bytesRead, 0, 'an incomplete frame must not get a reply');
  } finally {
    clearInterval(trickle);
    socket.destroy();
  }
}

async function check(path, expectedProbe, signal) {
  const socket = await connect(path, signal);
  try {
    const request = frame(info);
    const oneway = [probe, missing, unknown, invalid].map((call) => ({ ...call, oneway: true }));
    const calls = [
      ...oneway,
      missing,
      unknown,
      invalid,
      { ...probe, more: true },
      describe,
      { ...describe, parameters: { interface: jobs } },
      { method: `${jobs}.List` },
      { method: `${jobs}.Start`, parameters: { program: 42 } },
      { ...describe, parameters: { interface: policy } },
      checkPolicy,
      resolvePolicy,
      { ...checkPolicy, parameters: { input } },
      { ...resolvePolicy, parameters: { input, shields: [] } },
    ];
    if (linux) calls.push({ method: `${attestation}.List` });
    if (windows) {
      calls.push(
        { ...describe, parameters: { interface: windowsInterface } },
        { method: `${windowsInterface}.Status` },
        { method: `${windowsInterface}.Status`, parameters: { unexpected: true } },
      );
    }
    socket.write(request.slice(0, 12));
    socket.write(request.slice(12) + calls.map(frame).join(''));
    const checkReply = [
      (reply) => {
        assert.ok(reply.parameters.interfaces.includes(diagnostics));
        assert.ok(reply.parameters.interfaces.includes(jobs));
        assert.ok(reply.parameters.interfaces.includes(policy));
        assert.equal(reply.parameters.interfaces.includes(attestation), linux);
        assert.equal(reply.parameters.interfaces.includes(windowsInterface), windows);
        assert.ok(!reply.parameters.interfaces.includes('io.github.landstrip.Sandbox'));
        assert.ok(!reply.parameters.interfaces.includes('io.github.landstrip.Instances'));
      },
      ...['InterfaceNotFound', 'MethodNotFound', 'InvalidParameter'].map((error) => (reply) => {
        assert.equal(reply.error, `${service}.${error}`);
      }),
      (reply) => {
        assert.notEqual(reply.continues, true);
        assert.deepEqual(reply.parameters, expectedProbe);
      },
      (reply) => assert.match(reply.parameters.description, /method Probe\(shields: \[\]string\)/),
      (reply) => {
        assert.deepEqual(
          [...reply.parameters.description.matchAll(/^method (\w+)\(/gm)].map((match) => match[1]),
          ['Start', 'List', 'Get', 'Stop', 'Wait'],
        );
      },
      (reply) => assert.ok(Array.isArray(reply.parameters.jobs)),
      (reply) => assert.equal(reply.error, `${service}.InvalidParameter`),
      (reply) => {
        assert.match(reply.parameters.description, /method Check\(input: Input, shields: \[\]string\)/);
        assert.match(reply.parameters.description, /method Resolve\(input: Input\)/);
      },
      (reply) => assert.deepEqual(reply, { parameters: {} }),
      (reply) => assert.ok(Array.isArray(reply.parameters.policy.writeRoots)),
      (reply) => assert.equal(reply.error, `${service}.InvalidParameter`),
      (reply) => assert.equal(reply.error, `${service}.InvalidParameter`),
    ];
    if (linux) {
      checkReply.push((reply) => assert.ok(Array.isArray(reply.parameters.records)));
    }
    if (windows) {
      checkReply.push(
        (reply) => {
          assert.deepEqual(
            [...reply.parameters.description.matchAll(/^method (\w+)\(/gm)].map((match) => match[1]),
            ['Status'],
          );
        },
        (reply) => {
          const status = reply.parameters.restrictedUser ?? reply.parameters.appContainer;
          assert.equal(Object.keys(reply.parameters).length, 1);
          assert.ok(status);
          for (const args of [[], ['--endpoint', endpoint]]) {
            const cli = spawnSync(binary, ['windows', 'status', ...args], { env, timeout });
            assert.ifError(cli.error);
            assert.equal(cli.status, Number(status.error !== undefined));
            assert.deepEqual(cliParameters(cli.stdout), reply.parameters);
          }
        },
        (reply) => assert.equal(reply.error, `${service}.InvalidParameter`),
      );
    }
    let pending = Buffer.alloc(0);
    let length = 0;
    let received = 0;
    for await (const chunk of socket) {
      let start = 0;
      while (start < chunk.length) {
        assert.ok(received < checkReply.length, 'unexpected extra reply');
        const end = chunk.indexOf(0, start);
        let part = chunk.subarray(start, end === -1 ? chunk.length : end);
        const size = length + part.length;
        assert.ok(size < maxReplyBytes, 'Varlink reply exceeds the frame limit');
        if (end === -1 || length > 0) {
          if (size > pending.length) {
            const capacity = Math.min(maxReplyBytes, Math.max(size, pending.length * 2));
            const next = Buffer.allocUnsafe(capacity);
            pending.copy(next, 0, 0, length);
            pending = next;
          }
          part.copy(pending, length);
          length = size;
          if (end === -1) break;
          part = pending.subarray(0, length);
          length = 0;
        }
        checkReply[received++](decodeReply(part));
        start = end + 1;
      }
      if (received === checkReply.length) return;
    }
    assert.equal(length, 0, 'service disconnected with an unterminated Varlink reply');
    assert.fail(`service disconnected after ${received} of ${checkReply.length} replies`);
  } finally {
    socket.destroy();
  }
}

async function stopService(child, closed) {
  if (child.pid === undefined) return;

  const timer = new AbortController();
  const waitForExit = () =>
    Promise.race([closed, delay(exitTimeout, undefined, { signal: timer.signal })]);
  try {
    child.kill();
    if (await waitForExit()) return;
    child.kill('SIGKILL');
    if (!(await waitForExit())) throw new Error('Varlink service did not exit after SIGKILL');
    throw new Error('Varlink service did not exit after SIGTERM; sent SIGKILL');
  } finally {
    timer.abort();
    child.unref();
  }
}

const cli = spawnSync(binary, ['doctor'], { env, timeout });
assert.ifError(cli.error);
const expectedProbe = cliParameters(cli.stdout);
const { platform, ok, error } = expectedProbe;
assert.equal(platform, windows ? 'windows' : linux ? 'linux' : 'macos');
assert.deepEqual(expectedProbe.shields, probe.parameters.shields);
assert.equal(typeof ok, 'boolean');
if (ok) {
  assert.equal(error, undefined);
} else {
  assert.ok(typeof error === 'string' && error.length > 0, 'unhealthy Probe must report an error');
}
assert.equal(cli.status, Number(!ok));
const dir = windows ? undefined : await mkdtemp('/tmp/ls-vl-');
const name = `landstrip-ci-${process.pid}`;
const path = windows ? `\\\\.\\pipe\\${name}` : join(dir, 's');
const endpoint = windows ? `pipe:${name}` : `unix:${path}`;
const abort = new AbortController();
const failures = [];
try {
  await checkStatusClients(dir, name, expectedProbe);
  const child = spawn(binary, ['serve', '--listen', endpoint], { env, stdio: 'inherit' });
  const closed = once(child, 'close');
  try {
    await Promise.race([
      checkIncompleteRequest(path, abort.signal).then(() =>
        check(path, expectedProbe, abort.signal),
      ),
      closed.then(([code, signal]) => assert.fail(`service exited early (${code ?? signal})`)),
    ]);
  } catch (error) {
    failures.push(error);
  } finally {
    abort.abort();
    await stopService(child, closed);
  }
} catch (error) {
  failures.push(error);
} finally {
  if (dir) await rm(dir, { recursive: true, force: true }).catch((error) => failures.push(error));
}
if (failures.length === 1) throw failures[0];
if (failures.length > 1) throw new AggregateError(failures, 'Varlink smoke test failed');
