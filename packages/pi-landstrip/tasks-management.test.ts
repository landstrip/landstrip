// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { RpcExtensionUIRequest } from '@earendil-works/pi-coding-agent';
import { expect, test } from 'vitest';

import { withPiRpc } from './test-support/pi-rpc.ts';
import { temporaryDirectory } from './test-util.ts';

type PiRpc = Parameters<Parameters<typeof withPiRpc>[1]>[0];
type Notification = Extract<RpcExtensionUIRequest, { method: 'notify' }>;

function createPiDirectories() {
  const root = temporaryDirectory('pi-landstrip-tasks-');
  const directories = {
    cwd: join(root, 'project'),
    home: join(root, 'home'),
    agentDir: join(root, 'agent'),
    tempDir: join(root, 'tmp'),
  };
  for (const directory of Object.values(directories)) mkdirSync(directory);
  return directories;
}

async function runAgents(
  pi: PiRpc,
  args: string,
  level: Notification['notifyType'],
  message: string | RegExp,
): Promise<void> {
  const prompt = `/agents ${args}`;
  const notifications: Notification[] = [];
  const { data } = await pi.request({ type: 'prompt', message: prompt }, (event) => {
    if (event.type === 'extension_ui_request' && event.method === 'notify')
      notifications.push(event);
  });
  expect(data.disposition, prompt).toBe('handled');
  expect(notifications, prompt).toContainEqual(
    expect.objectContaining({
      notifyType: level,
      message: typeof message === 'string' ? message : expect.stringMatching(message),
    }),
  );
}

const sessionId = 'c0d725a4-3cce-4b24-a154-912f6cf12547';
const finishedTask = 'bd0784a0-96d2-4064-854a-6b033fdecd01';
const interruptedTask = 'bd0784a1-e2f3-4753-a0cd-4ce571291f00';

// RPC has no model-free task launch. Resume a saved Pi session with a finished
// task and a second task that was running when its previous Pi process stopped.
function writeSavedSession(cwd: string): string {
  const timestamp = '2026-01-01T00:00:00.000Z';
  const savedTask = {
    type: 'custom',
    customType: 'landstrip.task',
    timestamp,
  };
  const taskData = { agent: 'scout', parentSessionId: sessionId, depth: 1 };
  const entries = [
    { type: 'session', version: 3, id: sessionId, timestamp, cwd },
    {
      type: 'message',
      id: '70c897f1',
      parentId: null,
      timestamp,
      message: {
        role: 'user',
        content: 'Review the project notes and examples.',
        timestamp: Date.parse(timestamp),
      },
    },
    {
      ...savedTask,
      id: '00d9317c',
      parentId: '70c897f1',
      data: {
        ...taskData,
        id: finishedTask,
        description: 'Read project notes',
        state: 'completed',
      },
    },
    {
      ...savedTask,
      id: 'ce7f4404',
      parentId: '00d9317c',
      data: {
        ...taskData,
        id: interruptedTask,
        description: 'Summarize examples',
        state: 'running',
      },
    },
  ];
  const sessionPath = join(cwd, 'tasks.jsonl');
  writeFileSync(sessionPath, `${entries.map((entry) => JSON.stringify(entry)).join('\n')}\n`);
  return sessionPath;
}

test('Pi exposes agent help, distinct roles, and the configured task limit', async () => {
  const directories = createPiDirectories();
  writeFileSync(join(directories.agentDir, 'landstrip.json'), JSON.stringify({ maxSubagents: 2 }));
  await withPiRpc(directories, async (pi) => {
    const { data } = await pi.request({ type: 'get_commands' });
    expect(data.commands).toEqual(
      expect.arrayContaining([expect.objectContaining({ name: 'agents', source: 'extension' })]),
    );
    await runAgents(
      pi,
      'help',
      'info',
      'Commands: /agents [tasks|logs|subagent|primary|settings|help]',
    );
    await runAgents(pi, 'primary', 'info', /^Primary agents: (?!.*@scout).*@build\b/);
    await runAgents(pi, 'subagent', 'info', /^Subagents: (?!.*@build).*@scout\b/);
    await runAgents(pi, 'settings', 'info', 'Settings: maxSubagents=2');
  });
}, 20_000);

test('task commands report which views require a TUI and reject missing arguments', async () => {
  await withPiRpc(createPiDirectories(), async (pi) => {
    await runAgents(pi, 'tasks list', 'warning', 'Agent management is available in TUI mode');
    await runAgents(pi, 'logs', 'info', 'Task logs are available in interactive TUI mode');
    await runAgents(pi, 'tasks cancel', 'error', 'Task ID required to cancel a task');
    await runAgents(pi, 'tasks inspect absent', 'error', 'No task found matching absent');
  });
}, 20_000);

test('resumed tasks resolve by ID or prefix and deletion survives reopening the session', async () => {
  const directories = createPiDirectories();
  const sessionPath = writeSavedSession(directories.cwd);
  await withPiRpc(directories, async (pi) => {
    expect((await pi.request({ type: 'switch_session', sessionPath })).data.cancelled).toBe(false);
    await runAgents(pi, 'tasks inspect bd0784a', 'error', 'Task ID prefix bd0784a matches 2 tasks');
    await runAgents(pi, 'tasks cancel bd0784a1', 'info', 'Cancelled 0 tasks');
    await runAgents(pi, `tasks delete ${finishedTask}`, 'info', 'Deleted 1 task');
    await runAgents(
      pi,
      'tasks inspect bd0784a',
      'warning',
      'Agent management is available in TUI mode',
    );

    expect((await pi.request({ type: 'switch_session', sessionPath })).data.cancelled).toBe(false);
    await runAgents(
      pi,
      `tasks inspect ${finishedTask}`,
      'error',
      `No task found matching ${finishedTask}`,
    );
    await runAgents(
      pi,
      `tasks inspect ${interruptedTask}`,
      'warning',
      'Agent management is available in TUI mode',
    );
  });
}, 20_000);
