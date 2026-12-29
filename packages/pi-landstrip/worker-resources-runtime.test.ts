// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

import { expect, test } from 'vitest';

import {
  runFixtureTask,
  withTaskPi,
  withWorkerModel,
  workerReply,
} from './test-support/pi-task.ts';

const choices = {
  once: 'Allow once',
  session: 'Allow for this session',
  global: 'Allow for all projects — save to ~/.pi/agent/sandbox.json',
  rejected: 'Keep blocked',
} as const;

test
  .runIf(['linux', 'darwin', 'win32'].includes(process.platform))
  .for([
    'default',
    'rejected',
    'broad-allow',
    'hard',
    'once',
    'session',
    'saved',
    'global',
  ] as const)(
  'Pi subagent startup resource grants: %s',
  { timeout: 75_000 },
  async (mode, context) => {
    const permitted = !['rejected', 'broad-allow', 'hard'].includes(mode);
    if (permitted && process.platform === 'win32') {
      context.skip('Authenticated worker launch requires a Unix auth pipe');
    }
    // Use the real home tree so the bundled home read policy applies.
    const root = mkdtempSync(join(realpathSync(homedir()), '.pi-landstrip-resource-test-'));
    try {
      const cwd = join(root, 'parent', 'project');
      const agentDir = join(root, 'agent');
      const tempDir = join(root, 'tmp');
      const extensionDir = join(root, 'external');
      const promptDir = join(root, 'external-prompts');
      const dependencyDir = join(root, 'node_modules', 'fixture-dependency');
      for (const dir of [cwd, agentDir, tempDir, extensionDir, promptDir, dependencyDir]) {
        mkdirSync(dir, { recursive: true });
      }
      writeFileSync(join(root, 'parent', 'AGENTS.md'), 'resource-ancestor-context-ok');
      writeFileSync(join(extensionDir, 'helper.ts'), 'export const value = "resource-import-ok";');
      writeFileSync(
        join(extensionDir, 'package.json'),
        JSON.stringify({ dependencies: { 'fixture-dependency': '*' } }),
      );
      writeFileSync(join(dependencyDir, 'package.json'), JSON.stringify({ main: 'index.js' }));
      writeFileSync(join(dependencyDir, 'index.js'), 'module.exports = "resource-dependency-ok";');
      const extension = join(extensionDir, 'hook.ts');
      writeFileSync(
        extension,
        `import { value } from './helper.ts';
      import dependency from 'fixture-dependency';
      export default function (pi) {
        pi.on('before_agent_start', (event) => ({
          systemPrompt: event.systemPrompt + '\\n' + JSON.stringify({ value, dependency, prompts:
            pi.getCommands().filter(({ source }) => source === 'prompt').map(({ name }) => name),
          }),
        }));
      }`,
      );
      const promptFile = join(promptDir, 'directory-resource.md');
      writeFileSync(promptFile, 'directory resource fixture');
      writeFileSync(join(promptDir, 'excluded.md'), 'excluded fixture');

      const sandboxPath = join(agentDir, 'sandbox.json');
      const filesystem = {
        denyRead: mode === 'default' || mode === 'hard' ? [] : [promptFile],
        denyReadAlways: mode === 'hard' ? [promptFile] : [],
        allowRead: mode === 'saved' ? [promptFile] : mode === 'broad-allow' ? [promptDir] : [],
      };
      writeFileSync(sandboxPath, JSON.stringify({ filesystem }));

      await withWorkerModel('127.0.0.1', async (baseUrl, requests) => {
        const dirs = { cwd, home: root, agentDir, tempDir };
        const settings = { extensions: [extension], prompts: [promptFile] };
        const attempts = ['once', 'session', 'global', 'saved'].includes(mode) ? 2 : 1;
        const checkAttempts = (count: number, reply: (attempt: number) => string | undefined) =>
          withTaskPi(
            dirs,
            baseUrl,
            async (pi) => {
              for (let attempt = 0; attempt < count; attempt++) {
                const choice = reply(attempt);
                const before = requests.length;
                const { task, ui } = await runFixtureTask(pi, context.signal, (request) => {
                  if (request.method === 'select') {
                    pi.reply({
                      type: 'extension_ui_response',
                      id: request.id,
                      ...(choice &&
                      request.title.includes(promptFile) &&
                      request.options.includes(choice)
                        ? { value: choice }
                        : { cancelled: true }),
                    });
                  } else if (request.method === 'confirm') {
                    pi.reply({
                      type: 'extension_ui_response',
                      id: request.id,
                      confirmed: choice === choices.global && request.message.includes(promptFile),
                    });
                  }
                });
                const selects = ui.filter(({ method }) => method === 'select');
                const confirms = ui.filter(({ method }) => method === 'confirm');
                if (choice) {
                  expect(selects).toEqual([
                    expect.objectContaining({
                      title: expect.stringContaining(promptFile),
                      options: expect.arrayContaining([choice]),
                    }),
                  ]);
                } else {
                  expect(selects).toEqual([]);
                }
                expect(confirms).toHaveLength(choice === choices.global ? 1 : 0);
                if (!permitted) {
                  expect(task.isError).toBe(true);
                  expect(task.result.content).toEqual([
                    { type: 'text', text: expect.stringMatching(/Worker startup read .*denied/) },
                  ]);
                  expect(task.result.content[0]).toMatchObject({
                    text: expect.stringContaining(promptFile),
                  });
                  expect(requests).toHaveLength(before);
                  continue;
                }
                expect(task).toMatchObject({
                  isError: false,
                  result: { details: { state: 'completed', output: workerReply } },
                });
                expect(requests).toHaveLength(before + 1);
                const systemPrompt = requests[before]?.body.messages.find(
                  ({ role }) => role === 'system',
                )?.content;
                expect(systemPrompt).toContain('resource-ancestor-context-ok');
                expect(systemPrompt).toContain(
                  JSON.stringify({
                    value: 'resource-import-ok',
                    dependency: 'resource-dependency-ok',
                    prompts: ['directory-resource'],
                  }),
                );
              }
            },
            settings,
          );

        await checkAttempts(attempts, (attempt) => {
          if (mode === 'rejected' || mode === 'broad-allow') return choices.rejected;
          if (mode === 'once') return choices.once;
          if (attempt === 0 && (mode === 'session' || mode === 'global')) return choices[mode];
        });
        if (mode === 'global') {
          const saved = JSON.parse(readFileSync(sandboxPath, 'utf8'));
          expect(saved.filesystem.allowRead).toEqual([promptFile]);
          await checkAttempts(1, () => undefined);
        }
      });
    } finally {
      rmSync(root, { force: true, recursive: true });
    }
  },
);
