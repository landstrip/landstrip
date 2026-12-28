// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

import type { JsonAgentSessionEvent, RpcExtensionUIRequest } from '@earendil-works/pi-coding-agent';

import { withPiRpc } from './pi-rpc.ts';

type PiDirectories = Parameters<typeof withPiRpc>[0];
type PiRpc = Parameters<Parameters<typeof withPiRpc>[1]>[0];
type TaskEnd = Extract<JsonAgentSessionEvent, { type: 'tool_execution_end' }>;

export const workerKey = 'fixture-worker-key';
export const workerReply = 'fixture-worker-completed';

interface ModelRequest {
  path: string | undefined;
  authorization: string | undefined;
  body: { model: string; messages: { role: string; content?: string }[] };
}

async function withModel<T>(
  host: '127.0.0.1' | '::1',
  respond: (request: ModelRequest) => string | { taskPrompt: string },
  run: (baseUrl: string, requests: ModelRequest[]) => Promise<T>,
): Promise<T> {
  const requests: ModelRequest[] = [];
  const server = createServer((request, response) => {
    let body = '';
    request.setEncoding('utf8');
    request.on('data', (chunk: string) => (body += chunk));
    request.on('end', () => {
      const modelRequest: ModelRequest = {
        path: request.url,
        authorization: request.headers.authorization,
        body: JSON.parse(body),
      };
      requests.push(modelRequest);
      const reply = respond(modelRequest);
      const delta =
        typeof reply === 'string'
          ? { content: reply }
          : {
              tool_calls: [
                {
                  index: 0,
                  id: `call_fixture_${requests.length}`,
                  type: 'function',
                  function: {
                    name: 'task',
                    arguments: JSON.stringify({
                      description: 'Run the fixture subagent',
                      subagent_type: 'fixture',
                      prompt: reply.taskPrompt,
                    }),
                  },
                },
              ],
            };
      const chunk = {
        id: 'fixture',
        object: 'chat.completion.chunk',
        model: modelRequest.body.model,
      };
      const events = [
        {
          ...chunk,
          choices: [{ index: 0, delta: { role: 'assistant', ...delta }, finish_reason: null }],
        },
        {
          ...chunk,
          choices: [
            {
              index: 0,
              delta: {},
              finish_reason: typeof reply === 'string' ? 'stop' : 'tool_calls',
            },
          ],
        },
      ];
      response.writeHead(200, { 'Content-Type': 'text/event-stream' });
      response.end(
        `${events.map((event) => `data: ${JSON.stringify(event)}\n\n`).join('')}data: [DONE]\n\n`,
      );
    });
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, host, resolve);
  });
  try {
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('Missing fixture server address');
    return await run(`http://${host === '::1' ? '[::1]' : host}:${address.port}/v1`, requests);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) =>
      server.close((error) => (error ? reject(error) : resolve())),
    );
  }
}

export function withWorkerModel<T>(
  host: '127.0.0.1' | '::1',
  run: (baseUrl: string, requests: ModelRequest[]) => Promise<T>,
): Promise<T> {
  return withModel(host, () => workerReply, run);
}

export function withTaskPi<T>(
  dirs: PiDirectories,
  workerUrl: string,
  run: (pi: PiRpc) => Promise<T>,
  settings: Record<string, unknown> = {},
): Promise<T> {
  return withModel(
    '127.0.0.1',
    ({ body }) =>
      body.messages.at(-1)?.role === 'tool' ? 'Done.' : { taskPrompt: 'Run the fixture.' },
    async (parentUrl) => {
      const { agentDir } = dirs;
      const provider = (baseUrl: string, id: string, apiKey: string) => ({
        baseUrl,
        apiKey,
        api: 'openai-completions',
        models: [{ id, name: id, contextWindow: 16_384, maxTokens: 512 }],
      });
      writeFileSync(
        join(agentDir, 'models.json'),
        JSON.stringify({
          providers: {
            'fixture-parent': provider(parentUrl, 'parent', 'fixture-parent-key'),
            'fixture-worker': provider(workerUrl, 'worker', workerKey),
          },
        }),
      );
      writeFileSync(
        join(agentDir, 'settings.json'),
        JSON.stringify({
          defaultProvider: 'fixture-parent',
          defaultModel: 'parent',
          retry: { enabled: false },
          ...settings,
        }),
      );
      writeFileSync(
        join(agentDir, 'landstrip.json'),
        JSON.stringify({
          maxSubagents: 1,
          permission: { task: { fixture: 'allow' }, read: 'allow', bash: 'deny' },
          agent: {
            fixture: { mode: 'subagent', model: 'fixture-worker/worker', prompt: 'Reply briefly.' },
          },
        }),
      );
      return withPiRpc(dirs, run);
    },
  );
}

export async function runFixtureTask(
  pi: PiRpc,
  reply?: (request: RpcExtensionUIRequest) => void,
): Promise<{ task: TaskEnd; ui: RpcExtensionUIRequest[] }> {
  const ui: RpcExtensionUIRequest[] = [];
  let task: TaskEnd | undefined;
  let settled = false;
  const onEvent = (event: JsonAgentSessionEvent | RpcExtensionUIRequest) => {
    if (event.type === 'tool_execution_end' && event.toolName === 'task') task = event;
    if (event.type === 'agent_settled') settled = true;
    if (event.type === 'extension_ui_request') {
      ui.push(event);
      reply?.(event);
      if (!reply && (event.method === 'select' || event.method === 'confirm')) {
        pi.reply({ type: 'extension_ui_response', id: event.id, cancelled: true });
      }
    }
  };
  const { data } = await pi.request(
    { type: 'prompt', message: 'Start the fixture task.' },
    onEvent,
  );
  if (data.disposition !== 'started')
    throw new Error(`Unexpected prompt disposition: ${data.disposition}`);
  const signal = AbortSignal.timeout(20_000);
  while (!settled) {
    await pi.request({ type: 'get_state' }, onEvent);
    if (!settled) await delay(50, undefined, { signal });
  }
  if (!task) {
    throw new Error(
      `No task result: ${JSON.stringify((await pi.request({ type: 'get_messages' })).data)}`,
    );
  }
  return { task, ui };
}
