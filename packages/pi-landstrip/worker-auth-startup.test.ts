// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { spawn } from 'node:child_process';
import { once } from 'node:events';
import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { delimiter, dirname, join } from 'node:path';
import { json } from 'node:stream/consumers';
import { fileURLToPath } from 'node:url';

import type {
  JsonAgentSessionEvent,
  RpcCommand,
  RpcResponse,
} from '@earendil-works/pi-coding-agent';
import { expect, test } from 'vitest';

import { temporaryDirectory } from './test-util.ts';

const parentProvider = 'landstrip-test-parent';
const workerProvider = 'landstrip-test-worker';
const parentKey = 'parent-auth-fixture';
const workerKey = 'worker-auth-fixture';
const workerText = 'worker-ok';
const endpoint = '/v1/chat/completions';

function writeJson(path: string, value: unknown): void {
  writeFileSync(path, JSON.stringify(value));
}

function stageExtension(root: string): string {
  const stage = join(root, 'extension');
  const dist = join(stage, 'dist');
  cpSync(new URL('./dist', import.meta.url), dist, { recursive: true });

  // Stage runtime dependencies only. The worker must find Pi through the host CLI.
  const require = createRequire(import.meta.url);
  const manifest = readFileSync(new URL('./package.json', import.meta.url), 'utf8');
  const { dependencies } = JSON.parse(manifest) as { dependencies: Record<string, string> };
  writeFileSync(join(stage, 'package.json'), manifest);
  for (const name of Object.keys(dependencies)) {
    const source = require.resolve
      .paths(name)
      ?.map((path) => join(path, name))
      .find((path) => existsSync(join(path, 'package.json')));
    if (!source) throw new Error(`Missing runtime dependency: ${name}`);
    const target = join(stage, 'node_modules', name);
    mkdirSync(dirname(target), { recursive: true });
    symlinkSync(source, target, 'dir');
  }
  const workerRequire = createRequire(join(dist, 'worker-auth-entry.js'));
  for (const peer of ['@earendil-works/pi-ai', '@earendil-works/pi-coding-agent']) {
    for (const path of workerRequire.resolve.paths(peer) ?? []) {
      expect(existsSync(join(path, peer, 'package.json'))).toBe(false);
    }
  }
  return join(dist, 'index.ts');
}

function modelFixture() {
  const requests: { model?: string; url?: string; authorization?: string }[] = [];
  let taskIssued = false;
  const server = createServer(async (request, response) => {
    const body = (await json(request).catch(() => undefined)) as
      | { model?: string; tools?: { function: { name: string } }[] }
      | undefined;
    const model = body?.model;
    const authorization = request.headers.authorization;
    requests.push({ model, url: request.url, authorization });
    const key = model === 'parent' ? parentKey : model === 'worker' ? workerKey : undefined;
    if (
      request.method !== 'POST' ||
      request.url !== endpoint ||
      !key ||
      authorization !== `Bearer ${key}`
    ) {
      response.writeHead(401).end();
      return;
    }

    const delegate = model === 'parent' && !taskIssued;
    if (delegate && !body?.tools?.some(({ function: tool }) => tool.name === 'task')) {
      response.writeHead(400).end('Pi did not expose the task tool');
      return;
    }
    if (delegate) taskIssued = true;
    const delta = delegate
      ? {
          tool_calls: [
            {
              index: 0,
              id: 'call_worker_auth',
              type: 'function',
              function: {
                name: 'task',
                arguments: JSON.stringify({
                  description: 'Check worker startup',
                  prompt: 'Reply briefly without using tools.',
                  subagent_type: 'fixture',
                }),
              },
            },
          ],
        }
      : { content: model === 'worker' ? workerText : 'parent-ok' };
    const chunks = [
      { delta: { role: 'assistant', ...delta }, finish_reason: null },
      { delta: {}, finish_reason: delegate ? 'tool_calls' : 'stop' },
    ].map((choice) => ({
      id: 'fixture',
      object: 'chat.completion.chunk',
      model,
      choices: [{ index: 0, ...choice }],
    }));
    response.writeHead(200, { 'Content-Type': 'text/event-stream' });
    response.end(
      [...chunks.map((chunk) => `data: ${JSON.stringify(chunk)}\n\n`), 'data: [DONE]\n\n'].join(''),
    );
  });
  return { server, requests };
}

async function runPiTask(cwd: string, agentDir: string, extension: string) {
  const piEntry = fileURLToPath(import.meta.resolve('@earendil-works/pi-coding-agent'));
  const cli = join(dirname(piEntry), 'cli.js');
  const child = spawn(
    process.execPath,
    [
      cli,
      '--mode',
      'rpc',
      '--offline',
      '--no-session',
      '--no-approve',
      '--no-extensions',
      '--no-skills',
      '--no-prompt-templates',
      '--no-themes',
      '--no-context-files',
      '--no-builtin-tools',
      '--extension',
      extension,
      '--provider',
      parentProvider,
      '--model',
      'parent',
      '--thinking',
      'off',
    ],
    {
      cwd,
      env: {
        HOME: dirname(agentDir),
        PATH: [dirname(process.execPath), process.env.PATH].filter(Boolean).join(delimiter),
        DBUS_SESSION_BUS_ADDRESS: process.env.DBUS_SESSION_BUS_ADDRESS,
        DBUS_SYSTEM_BUS_ADDRESS: process.env.DBUS_SYSTEM_BUS_ADDRESS,
        XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR,
        PI_CODING_AGENT_DIR: agentDir,
        JITI_FS_CACHE: 'false',
      },
    },
  );
  const closed = new Promise<void>((resolve) => child.once('close', () => resolve()));
  let diagnostic = '';
  child.on('error', (error) => {
    diagnostic += `${error.message}\n`;
  });
  child.stdin.on('error', (error) => {
    diagnostic += `${error.message}\n`;
  });
  child.stderr.setEncoding('utf8').on('data', (text: string) => {
    diagnostic += text;
  });
  let forceStop: NodeJS.Timeout | undefined;
  const shutdown = () => {
    child.stdin.end();
    forceStop ??= setTimeout(() => child.kill('SIGKILL'), 5_000);
  };
  const deadline = setTimeout(() => {
    diagnostic += 'Timed out waiting for Pi RPC.\n';
    shutdown();
  }, 45_000);
  const prompt = {
    id: 'worker-auth',
    type: 'prompt',
    message: 'Delegate the fixture task.',
  } satisfies RpcCommand;
  const results: Extract<JsonAgentSessionEvent, { type: 'tool_execution_end' }>[] = [];
  let started = false;
  let settled = false;
  let pending = '';
  try {
    child.stdin.write(`${JSON.stringify(prompt)}\n`);
    for await (const chunk of child.stdout
      .setEncoding('utf8')
      .iterator({ destroyOnReturn: false })) {
      const lines = (pending + chunk).split('\n');
      pending = lines.pop() ?? '';
      for (const line of lines) {
        const message = JSON.parse(line) as RpcResponse | JsonAgentSessionEvent;
        if (message.type === 'response' && message.id === prompt.id) {
          expect(message).toMatchObject({ success: true, data: { disposition: 'started' } });
          started = true;
        }
        if (message.type === 'tool_execution_end') results.push(message);
        if (message.type === 'agent_settled') {
          expect(message.aborted).toBe(false);
          settled = true;
        }
        if (started && settled) return results;
      }
    }
    throw new Error(`Pi exited before the task settled: ${diagnostic}`);
  } finally {
    clearTimeout(deadline);
    child.stdout.resume();
    shutdown();
    await closed;
    clearTimeout(forceStop);
  }
}

// Authenticated workers use inherited Unix file descriptors, not Windows pipes.
test.runIf(process.platform === 'linux' || process.platform === 'darwin')(
  'Pi delegates to an authenticated worker outside the host Pi installation tree',
  async () => {
    const root = realpathSync(temporaryDirectory('pi-landstrip-auth-startup-'));
    const agentDir = join(root, 'agent');
    const cwd = join(root, 'project');
    mkdirSync(agentDir);
    mkdirSync(cwd);
    const extension = stageExtension(root);
    writeJson(join(agentDir, 'settings.json'), { packages: [], retry: { enabled: false } });
    writeJson(join(agentDir, 'landstrip.json'), {
      maxSubagents: 1,
      permission: { task: { '*': 'deny', fixture: 'allow' } },
      agent: {
        fixture: { mode: 'subagent', prompt: 'Reply briefly.', model: `${workerProvider}/worker` },
      },
    });
    writeJson(join(agentDir, 'sandbox.json'), { network: { allowLocalBinding: true } });
    // Only the parent has access to this credential store.
    writeJson(join(agentDir, 'auth.json'), {
      [parentProvider]: { type: 'api_key', key: parentKey },
      [workerProvider]: { type: 'api_key', key: workerKey },
    });

    const { server, requests } = modelFixture();
    try {
      server.listen(0, '127.0.0.1');
      await once(server, 'listening');
      const address = server.address();
      if (address === null || typeof address === 'string') throw new Error('Missing fixture port');
      const baseUrl = `http://127.0.0.1:${address.port}/v1`;
      writeJson(join(agentDir, 'models.json'), {
        providers: {
          [parentProvider]: { baseUrl, api: 'openai-completions', models: [{ id: 'parent' }] },
          [workerProvider]: { baseUrl, api: 'openai-completions', models: [{ id: 'worker' }] },
        },
      });

      const results = await runPiTask(cwd, agentDir, extension);
      expect(results, JSON.stringify(results.map(({ result }) => result.content))).toMatchObject([
        {
          toolName: 'task',
          toolCallId: 'call_worker_auth',
          isError: false,
          result: { details: { state: 'completed', agent: 'fixture', output: workerText } },
        },
      ]);
      expect(requests).toEqual([
        { model: 'parent', url: endpoint, authorization: `Bearer ${parentKey}` },
        { model: 'worker', url: endpoint, authorization: `Bearer ${workerKey}` },
        { model: 'parent', url: endpoint, authorization: `Bearer ${parentKey}` },
      ]);
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  },
  60_000,
);
