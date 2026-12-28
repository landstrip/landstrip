// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import type {
  JsonAgentSessionEvent,
  RpcCommand,
  RpcExtensionUIRequest,
  RpcExtensionUIResponse,
  RpcResponse,
} from '@earendil-works/pi-coding-agent';

type PiEvent = JsonAgentSessionEvent | RpcExtensionUIRequest;
type PiResponse<C extends RpcCommand> = Extract<RpcResponse, { command: C['type']; success: true }>;

interface PiRpc {
  request<C extends RpcCommand>(
    command: C,
    onEvent?: (event: PiEvent) => void,
  ): Promise<PiResponse<C>>;
  reply(response: RpcExtensionUIResponse): void;
}

interface PiDirectories {
  cwd: string;
  home: string;
  agentDir: string;
  tempDir: string;
}

const piCli = fileURLToPath(
  new URL('bundle/cli.js', import.meta.resolve('@earendil-works/pi-coding-agent')),
);
const extension = fileURLToPath(new URL('../dist/index.ts', import.meta.url));

// Run requests serially. UI replies may be sent while a response is pending.
export async function withPiRpc<T>(
  { cwd, home, agentDir, tempDir }: PiDirectories,
  run: (pi: PiRpc) => Promise<T>,
): Promise<T> {
  const child = spawn(
    process.execPath,
    [
      piCli,
      '--mode',
      'rpc',
      '--offline',
      '--no-session',
      '--no-approve',
      '--no-extensions',
      '--no-mcp',
      '--no-skills',
      '--no-prompt-templates',
      '--no-themes',
      '--no-context-files',
      '--extension',
      extension,
    ],
    {
      cwd,
      env: {
        PATH: process.env.PATH,
        ...(process.platform === 'win32' && {
          ProgramData: process.env.ProgramData,
          LOCALAPPDATA: process.env.LOCALAPPDATA,
          ProgramFiles: process.env.ProgramFiles,
          'ProgramFiles(x86)': process.env['ProgramFiles(x86)'],
          SystemRoot: process.env.SystemRoot,
          windir: process.env.windir,
          ComSpec: process.env.ComSpec,
          PATHEXT: process.env.PATHEXT,
        }),
        HOME: home,
        USERPROFILE: home,
        TMPDIR: tempDir,
        TEMP: tempDir,
        TMP: tempDir,
        PI_CODING_AGENT_DIR: agentDir,
        PI_TELEMETRY: '0',
        JITI_FS_CACHE: 'false',
      },
    },
  );
  const stdout = createInterface({ input: child.stdout, crlfDelay: Infinity });
  const records = stdout[Symbol.asyncIterator]();
  let stderr = '';
  let failure: Error | undefined;
  child.stderr.setEncoding('utf8').on('data', (text: string) => {
    stderr += text;
  });
  const closed = new Promise<number | null>((resolve) => child.once('close', resolve));
  const fail = (error: Error) => {
    failure = error;
    stdout.close();
  };
  child.on('error', fail);
  child.stdin.on('error', fail);

  function send(message: RpcCommand | RpcExtensionUIResponse): void {
    child.stdin.write(`${JSON.stringify(message)}\n`);
  }

  let nextId = 0;
  let result: T;
  try {
    result = await run({
      reply: send,
      async request<C extends RpcCommand>(command: C, onEvent?: (event: PiEvent) => void) {
        const id = String(++nextId);
        send({ ...command, id });
        const timer = setTimeout(() => fail(new Error('Pi RPC response timed out')), 15_000);
        try {
          while (true) {
            const { value, done } = await records.next();
            if (done) {
              throw new Error(`No Pi RPC response for ${command.type}. Stderr:\n${stderr}`, {
                cause: failure,
              });
            }
            const message = JSON.parse(value) as RpcResponse | PiEvent;
            if (message.type !== 'response') {
              onEvent?.(message);
              continue;
            }
            if (message.id !== id || message.command !== command.type) {
              throw new Error(`Unexpected Pi RPC response: ${value}`);
            }
            if (!message.success) throw new Error(`Pi RPC ${command.type}: ${message.error}`);
            return message as PiResponse<C>;
          }
        } finally {
          clearTimeout(timer);
        }
      },
    });
  } finally {
    child.stdin.end();
    const timer = setTimeout(() => child.kill('SIGKILL'), 2_000);
    await closed;
    clearTimeout(timer);
    stdout.close();
  }
  const exitCode = await closed;
  if (exitCode !== 0) throw new Error(`Pi RPC exited with code ${exitCode}. Stderr:\n${stderr}`);
  return result;
}
