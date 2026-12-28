// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { type ChildProcessWithoutNullStreams, execFile, spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, parse } from 'node:path';
import { createInterface, type Interface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import { expect, it } from 'vitest';

const isWindows = process.platform === 'win32';
const requests = [
  { id: 'state', type: 'get_state' },
  { id: 'last-text', type: 'get_last_assistant_text' },
];

function landstripCli(): string {
  // Resolve the CLI from its dependent package without loading either package.
  const require = createRequire(import.meta.resolve('@landstrip/landstrip-api'));
  const manifest = require.resolve('@landstrip/landstrip/package.json');
  const { bin } = JSON.parse(readFileSync(manifest, 'utf8'));
  return join(dirname(manifest), bin.landstrip);
}

async function within<T>(promise: Promise<T>, timeoutMs: number, action: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`Timed out waiting for ${action}`)), timeoutMs);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function readReplies(lines: Interface): Promise<Map<string, unknown>> {
  const replies = new Map<string, unknown>();
  for await (const line of lines) {
    const response = JSON.parse(line);
    if (response?.type !== 'response' || !requests.some(({ id }) => id === response.id)) continue;
    replies.set(response.id, response);
    if (replies.size === requests.length) break;
  }
  return replies;
}

async function killAndReap(
  child: ChildProcessWithoutNullStreams,
  closed: Promise<unknown>,
): Promise<void> {
  const running = () =>
    child.pid !== undefined && child.exitCode === null && child.signalCode === null;
  try {
    if (!running()) return;
    if (isWindows) {
      // Killing only the npm launcher would leave its native child running.
      await promisify(execFile)('taskkill.exe', ['/pid', String(child.pid), '/t', '/f'], {
        timeout: 3_000,
      });
    } else {
      // The launcher forwards SIGTERM to Landstrip, which supervises Pi.
      child.kill('SIGTERM');
      await within(closed, 1_000, 'Landstrip CLI after SIGTERM');
    }
  } finally {
    if (running()) child.kill('SIGKILL');
    child.stdout.destroy();
    child.stderr.destroy();
    await within(closed, 3_000, 'Landstrip CLI after termination');
  }
}

async function checkRpc(child: ChildProcessWithoutNullStreams): Promise<void> {
  const closed = new Promise((resolve) => {
    child.once('close', (code, signal) => resolve({ code, signal }));
  });
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', (chunk: string) => {
    stderr = (stderr + chunk).slice(-8192);
  });
  const lines = createInterface({ input: child.stdout, crlfDelay: Infinity });
  const ioError = new Promise<never>((_, reject) => {
    child.on('error', reject);
    child.stdin.on('error', reject);
    child.stderr.on('error', reject);
    lines.on('error', reject);
  });

  let responses: Map<string, unknown>;
  let status: unknown;
  try {
    const replies = within(Promise.race([readReplies(lines), ioError]), 60_000, 'Pi RPC replies');
    child.stdin.write(requests.map((request) => `${JSON.stringify(request)}\n`).join(''));
    responses = await replies;
  } finally {
    lines.close();
    child.stdout.resume();
    child.stdin.end();
    // Windows AppContainer teardown can propagate ACLs through the package tree.
    status = await within(closed, isWindows ? 60_000 : 1_000, 'Landstrip CLI exit').catch(
      async (error: unknown) => {
        await killAndReap(child, closed);
        throw error;
      },
    );
  }
  expect(status, stderr).toEqual({ code: 0, signal: null });
  expect(responses.get('state'), stderr).toMatchObject({
    type: 'response',
    id: 'state',
    command: 'get_state',
    success: true,
    data: { sessionId: expect.stringMatching(/\S/) },
  });
  expect(responses.get('last-text'), stderr).toEqual({
    type: 'response',
    id: 'last-text',
    command: 'get_last_assistant_text',
    success: true,
    data: {},
  });
}

it.runIf(['linux', 'darwin', 'win32'].includes(process.platform))(
  'starts a real Pi RPC worker inside Landstrip',
  async () => {
    const root = mkdtempSync(join(tmpdir(), 'pi-landstrip-rpc-'));
    try {
      const agentDir = join(root, 'agent');
      mkdirSync(agentDir);
      writeFileSync(join(agentDir, 'settings.json'), JSON.stringify({ packages: [] }));
      const policyPath = join(root, 'policy.json');
      writeFileSync(
        policyPath,
        JSON.stringify({
          network: { allowNetwork: false },
          filesystem: {
            denyRead: isWindows ? [parse(root).root] : [],
            allowRead: isWindows ? [process.cwd(), root, process.execPath] : [process.cwd()],
            allowWrite: [root],
            denyWrite: [],
          },
          windows: { appContainerMode: 'standard', allowLoopback: false },
        }),
      );
      const packageDir = dirname(fileURLToPath(import.meta.url));
      const piEntry = fileURLToPath(import.meta.resolve('@earendil-works/pi-coding-agent'));
      const piCli = join(dirname(piEntry), 'cli.js');
      const workerConfig = Buffer.from(
        JSON.stringify({
          rules: [],
          task: { id: 'native-test', description: 'Native test', depth: 0 },
          taskEnabled: false,
        }),
      ).toString('base64url');
      let shield = 'container';
      if (isWindows) shield = 'appcontainer';
      else if (process.platform === 'darwin') shield = 'seatbelt';
      const child = spawn(
        process.execPath,
        [
          landstripCli(),
          'run',
          '--shield',
          shield,
          '-p',
          policyPath,
          '--',
          process.execPath,
          piCli,
          '--mode',
          'rpc',
          '--no-session',
          '--no-approve',
          '--offline',
          '--extension',
          join(packageDir, 'index.ts'),
          '--tools',
          'read',
        ],
        {
          cwd: root,
          stdio: 'pipe',
          env: {
            PATH: process.env.PATH,
            SystemRoot: process.env.SystemRoot,
            WINDIR: process.env.WINDIR,
            XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR,
            DBUS_SESSION_BUS_ADDRESS: process.env.DBUS_SESSION_BUS_ADDRESS,
            HOME: root,
            USERPROFILE: root,
            TMPDIR: root,
            TEMP: root,
            TMP: root,
            PI_CODING_AGENT_DIR: agentDir,
            PI_LANDSTRIP_WORKER: workerConfig,
            PI_OFFLINE: '1',
            JITI_FS_CACHE: 'false',
          },
        },
      );
      await checkRpc(child);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  },
  process.platform === 'win32' ? 130_000 : 75_000,
);
