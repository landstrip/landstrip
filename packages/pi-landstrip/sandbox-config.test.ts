// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { mkdirSync, realpathSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';

import { withPiRpc } from './test-support/pi-rpc.ts';
import { temporaryDirectory } from './test-util.ts';

const hostDefault: Partial<Record<NodeJS.Platform, string>> = {
  darwin: 'seatbelt',
  linux: 'container',
  win32: 'appcontainer',
};
const shield = hostDefault[process.platform];

it.runIf(shield !== undefined)(
  'reports merged sandbox settings and shield changes through Pi RPC',
  async () => {
    const root = realpathSync(temporaryDirectory('landstrip-pi-config-'));
    const cwd = join(root, 'work');
    const home = join(root, 'home');
    const agentDir = join(root, 'agent');
    const tempDir = join(root, 'temp');
    for (const dir of [cwd, home, agentDir, tempDir]) mkdirSync(dir);
    const config = join(agentDir, 'sandbox.json');

    await withPiRpc({ cwd, home, agentDir, tempDir }, async (pi) => {
      async function command(message: string): Promise<string> {
        const notices: string[] = [];
        const response = await pi.request({ type: 'prompt', message }, (event) => {
          if (event.type === 'extension_ui_request' && event.method === 'notify') {
            notices.push(event.message);
          }
        });
        expect(response.data.disposition).toBe('handled');
        return notices.join('\n');
      }

      expect(await command('/sandbox shields')).toContain(`Shields: ${shield}`);
      const summary = await command('/sandbox policy summary');
      const readCount = /Read rules: (\d+)/.exec(summary)?.[1];
      expect(readCount).toBeDefined();
      expect(summary).toContain(
        process.platform === 'win32' ? 'Workers and shell' : 'Workers only',
      );

      writeFileSync(
        config,
        JSON.stringify({
          shell: { readAccess: 'policy' },
          filesystem: { allowRead: ['extra-fixture', 'extra-fixture'] },
          obsoleteSetting: true,
        }),
      );
      const merged = await command('/sandbox policy summary');
      expect(merged).toContain(`Read rules: ${Number(readCount) + 1} (Workers and shell)`);

      expect(await command('/sandbox shields none')).toContain('Shield selection updated');
      expect(await command('/sandbox shields')).toContain('Shields: none');
      const doctor = await command('/sandbox doctor');
      expect(doctor).toContain('Ignored field:');
      expect(doctor).toContain('"obsoleteSetting"');
      expect(await command('/sandbox shields inherit')).toContain('Shield selection updated');
      expect(await command('/sandbox shields')).toContain(`Shields: ${shield}`);
    });
  },
  35_000,
);
