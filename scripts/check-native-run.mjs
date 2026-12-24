// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) Jarkko Sakkinen 2026

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, parse } from 'node:path';

const [binary] = process.argv.slice(2);
const options = {
  encoding: 'utf8',
  env: { ...process.env, RUST_LOG: 'off' },
  timeout: 15_000,
};
const result = spawnSync(
  binary,
  [
    'run',
    '--',
    process.execPath,
    '-e',
    'process.stdout.write(process.argv[1]); process.exitCode = 37;',
    '--',
    'native',
  ],
  options,
);
assert.ifError(result.error);
assert.equal(result.status, 37, result.stderr);
assert.equal(result.stdout, 'native');
assert.equal(result.stderr, '');

const nativeDoctor = spawnSync(binary, ['doctor'], options);
assert.ifError(nativeDoctor.error);
assert.equal(nativeDoctor.status, 0, nativeDoctor.stdout || nativeDoctor.stderr);
const { parameters: native } = JSON.parse(nativeDoctor.stdout.split('\0', 1)[0]);
assert.equal(native.ok, true);
assert.deepEqual(native.shields, []);
assert.deepEqual(native.available, {
  filesystemTiers: [],
  networkMediation: false,
  unixSocketFiltering: false,
  processIsolation: process.platform === 'linux',
});

for (const memory of [0, '128M']) {
  const check = spawnSync(binary, ['check', '-p', '-', '--policy-format', 'json'], {
    ...options,
    input: JSON.stringify({ resources: { memory } }),
  });
  assert.ifError(check.error);
  const reply = JSON.parse(check.stdout.split('\0', 1)[0]);
  assert.equal(check.status, 1, check.stdout);
  assert.equal(reply.error, 'io.github.landstrip.Policy.ParseFailed');
  const run = spawnSync(binary, [
    'run', '-l', `json:${JSON.stringify({ resources: { memory } })}`, '--', binary, '--version',
  ], options);
  assert.ifError(run.error);
  assert.equal(run.status, memory === 0 ? 2 : 0, run.stderr);
}

function runWithPolicy(shields, launch, command, policy = {}) {
  const run = spawnSync(
    binary,
    [
      'run',
      ...shields.flatMap((shield) => ['-s', shield]),
      '--launch',
      `json:${JSON.stringify(launch)}`,
      '-p',
      '-',
      '--policy-format',
      'json',
      '--',
      ...command,
    ],
    { ...options, input: JSON.stringify(policy) },
  );
  assert.ifError(run.error);
  return run;
}

if (process.platform === 'linux') {
  const { tier, controllers } = native.placement;
  assert.match(tier, /^(systemd|cgroup|pid)$/);
  assert.ok(Array.isArray(controllers));
  if (tier === 'pid') assert.deepEqual(controllers, []);
  const limits = [
    { controller: 'pids', launch: { resources: { pids: 2 } }, expected: '2' },
    { controller: 'memory', launch: { resources: { memory: '128M' } }, expected: '134217728' },
  ];
  for (const { controller, launch, expected } of limits) {
    for (const shields of controller === 'memory' ? [[], ['container']] : [[]]) {
      const available = controllers.includes(controller);
      const command = available
        ? [
            '/bin/sh',
            '-eu',
            '-c',
            'IFS=: read -r _ _ group < /proc/self/cgroup; ' +
              `read -r limit < "/sys/fs/cgroup$group/${controller}.max"; printf "%s" "$limit"`,
          ]
        : ['/bin/echo', 'native'];
      const run = runWithPolicy(shields, launch, command);
      assert.equal(run.status, 0, run.stderr);
      assert.equal(run.stdout, available ? expected : 'native\n');
      assert.equal(run.stderr, '');
    }
  }
} else if (process.platform === 'darwin') {
  for (const shields of [[], ['seatbelt']]) {
    const launch = { resources: { memory: '128M', cpu: 0.5, pids: 64 } };
    const run = runWithPolicy(shields, launch, ['/bin/echo', 'native']);
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.stdout, 'native\n');
  }
} else if (process.platform === 'win32') {
  const temp = mkdtempSync(join(tmpdir(), 'landstrip-memory-'));
  try {
    const probe = join(temp, 'probe.exe');
    copyFileSync(binary, probe);
    const selections = [[], ['appcontainer']];
    const doctor = spawnSync(binary, ['doctor', '-s', 'restricted-user'], options);
    assert.ifError(doctor.error);
    if (doctor.status === 0) selections.push(['restricted-user']);
    for (const shields of selections) {
      const policy =
        shields.length === 0
          ? {}
          : {
              filesystem: {
                denyRead: [{ literal: parse(temp).root }],
                allowRead: [{ literal: temp }],
              },
              windows: { allowAdditiveGrants: shields[0] === 'restricted-user' },
            };
      function commit(memory, mib) {
        const run = runWithPolicy(
          shields,
          { execution: { cwd: temp }, resources: { memory } },
          [probe, '__worker', JSON.stringify({ CommitMemory: { bytes: mib * 1024 ** 2 } })],
          policy,
        );
        assert.equal(run.status, 0, run.stderr);
        return JSON.parse(run.stdout);
      }
      assert.deepEqual(commit(undefined, 96), { Allowed: { output: [] } });
      assert.deepEqual(commit('64M', 4), { Allowed: { output: [] } });
      const overLimit = commit('64M', 96);
      assert.ok(overLimit.Denied, `${shields[0] ?? 'native'}: ${JSON.stringify(overLimit)}`);
    }
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}
