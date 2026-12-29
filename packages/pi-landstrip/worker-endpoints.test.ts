// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { expect, test } from 'vitest';

import {
  runFixtureTask,
  withTaskPi,
  withWorkerModel,
  workerKey,
  workerReply,
} from './test-support/pi-task.ts';
import { temporaryDirectory } from './test-util.ts';

// Authenticated workers require the private Unix auth pipe.
test
  .runIf(['linux', 'darwin'].includes(process.platform))
  .for(
    (['127.0.0.1', '::1'] as const).flatMap((host) =>
      [false, true].map((denied) => ({ host, denied })),
    ),
  )(
  'Pi subagent endpoint $host respects explicit denial: $denied',
  { timeout: 45_000 },
  async ({ host, denied }, context) => {
    const home = temporaryDirectory('pi-landstrip-endpoint-');
    const cwd = join(home, 'project');
    const agentDir = join(home, 'agent');
    const tempDir = join(home, 'tmp');
    for (const dir of [cwd, agentDir, tempDir]) mkdirSync(dir);
    writeFileSync(
      join(agentDir, 'sandbox.json'),
      JSON.stringify({
        network: { allowedDomains: [], deniedDomains: denied ? [host] : [] },
      }),
    );

    await withWorkerModel(host, async (baseUrl, requests) => {
      await withTaskPi({ cwd, home, agentDir, tempDir }, baseUrl, async (pi) => {
        const { task, ui } = await runFixtureTask(pi, context.signal);
        expect(ui.filter(({ method }) => method === 'select' || method === 'confirm')).toEqual([]);
        if (denied) {
          expect(task.isError).toBe(true);
          expect(task.result.content).toEqual([
            { type: 'text', text: expect.stringMatching(/403|forbidden/i) },
          ]);
          expect(requests).toEqual([]);
        } else {
          expect(task).toMatchObject({
            isError: false,
            result: { details: { state: 'completed', output: workerReply } },
          });
          expect(requests).toEqual([
            expect.objectContaining({
              path: '/v1/chat/completions',
              authorization: `Bearer ${workerKey}`,
              body: expect.objectContaining({ model: 'worker' }),
            }),
          ]);
        }
        const entries = await pi.request({ type: 'get_entries' });
        expect(JSON.stringify({ task, ui, entries })).not.toContain(workerKey);
      });
    }).catch((error: unknown) => {
      if (
        host === '::1' &&
        error instanceof Error &&
        'code' in error &&
        ['EAFNOSUPPORT', 'EPROTONOSUPPORT', 'EADDRNOTAVAIL'].includes(String(error.code))
      ) {
        context.skip(`IPv6 loopback unavailable: ${error.code}`);
      }
      throw error;
    });
  },
);
