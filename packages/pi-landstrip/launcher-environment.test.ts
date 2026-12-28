// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';

import { withPiRpc } from './test-support/pi-rpc.ts';
import { temporaryDirectory } from './test-util.ts';

it.runIf(['darwin', 'linux', 'win32'].includes(process.platform))(
  'starts a shielded shell with the launcher environment and working directory',
  async () => {
    const root = realpathSync(temporaryDirectory('landstrip-pi-launcher-'));
    const cwd = join(root, 'work');
    const home = join(root, 'home');
    const agentDir = join(root, 'agent');
    const tempDir = join(root, 'temp');
    for (const dir of [cwd, home, agentDir, tempDir]) mkdirSync(dir);
    const fixture = join(cwd, 'launch-fixture.txt');
    const contents = 'launcher environment works';
    writeFileSync(fixture, contents);
    writeFileSync(
      join(agentDir, 'sandbox.json'),
      JSON.stringify({ filesystem: { denyWriteAlways: ['launch-fixture.txt'] } }),
    );

    await withPiRpc({ cwd, home, agentDir, tempDir }, async (pi) => {
      const { data } = await pi.request({
        type: 'bash',
        command: 'test -n "$PATH" && cat launch-fixture.txt',
        excludeFromContext: true,
      });
      expect(data.exitCode, data.output).toBe(0);
      expect(data.output).toBe(contents);

      const denied = await pi.request({
        type: 'bash',
        command: 'printf changed > launch-fixture.txt',
        excludeFromContext: true,
      });
      expect(denied.data.exitCode, denied.data.output).toBeGreaterThan(0);
      expect(readFileSync(fixture, 'utf8')).toBe(contents);
    });
  },
  35_000,
);
