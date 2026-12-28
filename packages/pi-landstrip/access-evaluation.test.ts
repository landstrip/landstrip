// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { quote } from 'shell-quote';
import { describe, expect, it } from 'vitest';
import { withPiRpc } from './test-support/pi-rpc.ts';
import { temporaryDirectory } from './test-util.ts';

type ShellCase = { path: string } & (
  | { outcome: 'allowed' | 'hard deny' }
  | { outcome: 'Keep blocked' | 'Allow once'; scope?: string }
);

const cases: Record<'read' | 'write', ShellCase[]> = {
  read: [
    { path: 'project/blocked/input.txt', outcome: 'hard deny' },
    { path: 'home/.cache/allowed/input.txt', outcome: 'allowed' },
    { path: 'project/review.txt', outcome: 'Keep blocked' },
    ...['.cache/example', '.config/example', '.local/share/example', '.cargo'].map(
      (dir): ShellCase => ({
        path: `home/${dir}/nested/input fixture.txt`,
        outcome: 'Keep blocked',
        scope: `home/${dir}`,
      }),
    ),
    {
      path: 'home/.cache/allowed/input.data',
      outcome: 'Keep blocked',
      scope: 'home/.cache/allowed/**/*.data',
    },
  ],
  write: [
    { path: 'project/blocked/output.txt', outcome: 'hard deny' },
    { path: 'project/restricted/output fixture.txt', outcome: 'Keep blocked' },
    { path: 'project/restricted/output fixture.txt', outcome: 'Allow once' },
    { path: 'project/output.fixture', outcome: 'Keep blocked', scope: 'project/**/*.fixture' },
    {
      path: 'home/.cache/example/output.fixture',
      outcome: 'Allow once',
      scope: 'home/.cache/example/**/*.fixture',
    },
    { path: 'project/output.txt', outcome: 'allowed' },
    { path: 'project/approved.fixture', outcome: 'allowed' },
    { path: 'outside/output.txt', outcome: 'Keep blocked' },
  ],
};

// These commands exercise the POSIX shell and its native shields.
describe.runIf(process.platform === 'darwin' || process.platform === 'linux')(
  'Pi RPC shell access',
  () => {
    it.each(['read', 'write'] as const)(
      'enforces %s policy',
      async (operation) => {
        const root = realpathSync(temporaryDirectory('pi-access-'));
        const cwd = join(root, 'project');
        const home = join(root, 'home');
        const agentDir = join(root, 'agent');
        const tempDir = join(root, 'tmp');
        for (const dir of [cwd, home, agentDir, tempDir]) mkdirSync(dir);
        const contents = 'rpc-access-fixture\n';
        for (const entry of cases[operation]) {
          const path = join(root, entry.path);
          mkdirSync(dirname(path), { recursive: true });
          if (operation === 'read') writeFileSync(path, contents);
        }
        writeFileSync(
          join(agentDir, 'sandbox.json'),
          JSON.stringify({
            shell: { readAccess: 'policy' },
            filesystem: {
              allowRead: [join(home, '.cache', 'allowed')],
              denyRead: [home, join(home, '**/*.data'), join(cwd, 'review.txt')],
              denyReadAlways: [join(cwd, 'blocked')],
              allowWrite: [join(home, '.cache', 'example'), join(cwd, 'approved.fixture')],
              denyWrite: [join(cwd, 'restricted'), '**/*.fixture'],
              denyWriteAlways: [join(cwd, 'blocked')],
            },
          }),
        );

        await withPiRpc({ cwd, home, agentDir, tempDir }, async (pi) => {
          for (const entry of cases[operation]) {
            const path = join(root, entry.path);
            const label = `${entry.path} (${entry.outcome})`;
            const choice =
              entry.outcome === 'Keep blocked' || entry.outcome === 'Allow once'
                ? entry.outcome
                : undefined;
            const shellPath = quote([path]);
            const action =
              operation === 'read' ? `cat ${shellPath}` : `echo ${contents.trim()} > ${shellPath}`;
            const command = `echo rpc-shell-start; ${action}`;
            let prompts = 0;
            const { data } = await pi.request(
              { type: 'bash', command, excludeFromContext: true },
              (event) => {
                if (event.type !== 'extension_ui_request' || event.method !== 'select') return;
                if (!choice)
                  throw new Error(`Unexpected permission prompt for ${label}: ${event.title}`);
                expect(++prompts, label).toBe(1);
                expect(event.title, label).toMatch(/^Filesystem permission\n/);
                expect(event.title, label).toContain(`${operation}: ${path}\n`);
                if ('scope' in entry && entry.scope) {
                  expect(event.title, label).toContain(
                    `${operation}: ${join(root, entry.scope)}\n`,
                  );
                }
                expect(event.options, label).toContain(choice);
                pi.reply({ type: 'extension_ui_response', id: event.id, value: choice });
              },
            );

            expect(prompts, label).toBe(choice ? 1 : 0);
            expect(data.cancelled, label).toBe(false);
            const starts = data.output.split('\n').filter((line) => line === 'rpc-shell-start');
            if (choice === 'Allow once') expect(starts.length, label).toBeGreaterThanOrEqual(1);
            else expect(starts, label).toHaveLength(1);
            if (entry.outcome === 'allowed' || choice === 'Allow once') {
              expect(data.exitCode, `${label}: ${data.output}`).toBe(0);
              if (operation === 'read') expect(data.output, label).toContain(contents);
              else expect(readFileSync(path, 'utf8'), label).toBe(contents);
            } else {
              expect(data.exitCode, `${label}: ${data.output}`).toBeGreaterThan(0);
              expect(data.output, label).toMatch(/Permission denied|Operation not permitted/i);
              if (operation === 'read') expect(data.output, label).not.toContain(contents);
              else expect(existsSync(path), label).toBe(false);
            }
          }
        });
      },
      60_000,
    );
  },
);
