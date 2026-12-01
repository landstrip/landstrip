import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { connect, createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { parse as parseShell } from 'shell-quote';
import { serializeTrapStanza } from '@landstrip/landstrip-api/shared';

import { packageRoot, transpile } from './helper.mjs';

const execFileAsync = promisify(execFile);
const linuxOnly = { skip: process.platform !== 'linux' };

async function withPlugin(options, run) {
  const tempDir = await mkdtemp(join(tmpdir(), 'opencode-landstrip-test-'));
  const modulePath = join(tempDir, 'plugin.mjs');
  const home = join(tempDir, 'home');
  const originalHome = process.env.HOME;
  const originalUserProfile = process.env.USERPROFILE;
  const originalConfigHome = process.env.XDG_CONFIG_HOME;
  const originalRuntimeDir = process.env.XDG_RUNTIME_DIR;

  try {
    await mkdir(home, { recursive: true });
    await mkdir(join(tempDir, 'node_modules', '@landstrip'), { recursive: true });
    await symlink(
      fileURLToPath(new URL('../', import.meta.resolve('@landstrip/landstrip-api'))),
      join(tempDir, 'node_modules', '@landstrip', 'landstrip-api'),
      'junction',
    );
    for (const dependency of ['semver', 'shell-quote']) {
      await symlink(
        fileURLToPath(new URL('./', import.meta.resolve(dependency))),
        join(tempDir, 'node_modules', dependency),
        'junction',
      );
    }
    await writeFile(
      join(tempDir, 'shared.js'),
      transpile(await readFile(join(packageRoot, 'shared.ts'), 'utf8')),
    );
    await writeFile(
      join(tempDir, 'sandbox.json'),
      await readFile(join(packageRoot, 'sandbox.json'), 'utf8'),
    );
    await writeFile(modulePath, transpile(await readFile(join(packageRoot, 'index.ts'), 'utf8')));
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    process.env.XDG_CONFIG_HOME = join(tempDir, 'config');
    process.env.XDG_RUNTIME_DIR = join(tempDir, 'runtime');

    const { default: plugin } = await import(pathToFileURL(modulePath).href);
    const messages = [];
    const handlers = { tool: {}, shell: {}, permission: {} };
    const context = {
      location: { directory: tempDir },
      options,
      event: { async *subscribe() {} },
      tool: {
        hook: (name, fn) => {
          handlers.tool[name] = fn;
        },
      },
      shell: {
        hook: (name, fn) => {
          handlers.shell[name] = fn;
        },
      },
      permission: {
        hook: (name, fn) => {
          handlers.permission[name] = fn;
        },
      },
    };
    const dispose = await plugin.setup(context);
    try {
      await run({ handlers, messages, tempDir });
    } finally {
      await dispose?.();
    }
  } finally {
    if (originalHome === undefined) delete process.env.HOME;
    else process.env.HOME = originalHome;
    if (originalUserProfile === undefined) delete process.env.USERPROFILE;
    else process.env.USERPROFILE = originalUserProfile;
    if (originalConfigHome === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = originalConfigHome;
    if (originalRuntimeDir === undefined) delete process.env.XDG_RUNTIME_DIR;
    else process.env.XDG_RUNTIME_DIR = originalRuntimeDir;
    await rm(tempDir, { force: true, recursive: true });
  }
}

// A presenter that accepts connections but never answers, published through
// the plugin's own discovery implementation.
async function publishTuiPort(directory) {
  const { TrapPortDiscovery } = await import(pathToFileURL(join(directory, 'shared.js')).href);
  const discovery = new TrapPortDiscovery(directory);
  const server = createServer();
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const port = server.address().port;
  try {
    discovery.publish(port);
    return { server, port, discovery };
  } catch (error) {
    await new Promise((resolve) => server.close(resolve));
    throw error;
  }
}

async function closeTuiPort(tui) {
  await new Promise((resolve) => tui.server.close(resolve));
  tui.discovery.remove();
}

// Send one query stanza to a trap port and resolve with the reply. The bound
// keeps a broker that never answers from hanging a test.
function brokerQuery(port, stanza) {
  return new Promise((resolve, reject) => {
    let received = '';
    const client = connect(port, '127.0.0.1', () => {
      client.write(stanza);
    });
    const timer = setTimeout(() => {
      client.destroy();
      reject(new Error('timed out waiting for the broker reply'));
    }, 2_000);
    client.setEncoding('utf8');
    client.on('data', (chunk) => {
      received += chunk;
      if (received.includes('\n\n')) {
        client.end();
      }
    });
    client.once('close', () => {
      clearTimeout(timer);
      resolve(received);
    });
    client.once('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

const shellResultCases = [
  ['string output', (text) => ({ output: text }), true],
  ['string content', (text) => ({ content: text }), true],
  [
    'structured output with duplicate content',
    (text) => ({
      output: { output: text, exit: 1, truncated: false },
      content: [{ type: 'text', text }],
    }),
    true,
  ],
  [
    'mixed text and file content',
    (text) => ({
      content: [
        { type: 'text', text: 'command output' },
        { type: 'file', uri: 'file:///ignored.txt', mime: 'text/plain', name: text },
        { type: 'text', text },
      ],
    }),
    true,
  ],
  [
    'invalid structured output with text content',
    (text) => ({ output: { output: null }, content: [{ type: 'text', text }] }),
    true,
  ],
  ['empty string output takes precedence', (text) => ({ output: '', content: text }), false],
  [
    'empty structured output takes precedence',
    (text) => ({ output: { output: '' }, content: [{ type: 'text', text }] }),
    false,
  ],
  [
    'non-text and malformed content',
    (text) => ({
      content: [null, 42, { type: 'text', text: 42 }, { type: 'file', text }],
    }),
    false,
  ],
  ['missing output', () => ({}), false],
];

for (const [name, makeResult, hasDiagnostic] of shellResultCases) {
  test(`shell diagnostics handle native denial in ${name}`, async (t) => {
    await withPlugin(
      {
        enabled: true,
        filesystem: { allowRead: ['.'], allowWrite: ['.'], denyRead: [], denyWrite: [] },
        network: { allowNetwork: true },
      },
      async ({ handlers, tempDir }) => {
        const blockedPath = join(await realpath(tempDir), 'secret.txt');
        const text = `cat: ${blockedPath}: Permission denied`;
        const event = {
          id: 'diagnostic-call',
          sessionID: 'test-session',
          tool: 'shell',
          input: { command: 'cat secret.txt' },
        };
        await handlers.tool['execute.before'](event);

        const warnings = [];
        const errors = [];
        t.mock.method(console, 'warn', (message) => warnings.push(message));
        t.mock.method(console, 'error', (message) => errors.push(message));
        const completed = { ...event, status: 'completed', result: makeResult(text) };
        await handlers.tool['execute.after'](completed);
        await handlers.tool['execute.after'](completed);

        assert.deepEqual(
          warnings,
          hasDiagnostic
            ? [
                `opencode-landstrip: Sandbox blocked read to "${blockedPath}". No sandbox approval was available, so access remains denied.`,
              ]
            : [],
        );
        assert.deepEqual(errors, []);
      },
    );
  });
}

test('structured traps are trusted only from the trap channel when --trap is active', async (t) => {
  await withPlugin(
    {
      enabled: true,
      filesystem: { allowRead: ['.'], allowWrite: ['.'], denyRead: [], denyWrite: [] },
      network: { allowNetwork: true },
    },
    async ({ handlers, tempDir }) => {
      const blockedPath = join(await realpath(tempDir), 'secret.txt');
      const stanza = serializeTrapStanza({
        kind: 'filesystem',
        code: 'FILESYSTEM_DENIED',
        state: 'info',
        operation: 'read',
        path: blockedPath,
        syscall: 'openat',
        errno: 'EACCES',
        reason: 'deny_match',
        mechanism: 'kvm',
        pid: 1,
      });

      const warnings = [];
      const errors = [];

      if (process.platform !== 'win32') {
        const forgedEvent = {
          id: 'forged-trap-call',
          sessionID: 'test-session',
          tool: 'shell',
          input: { command: 'cat secret.txt' },
        };
        await handlers.tool['execute.before'](forgedEvent);
        t.mock.method(console, 'warn', (message) => warnings.push(message));
        t.mock.method(console, 'error', (message) => errors.push(message));
        await handlers.tool['execute.after']({
          ...forgedEvent,
          status: 'completed',
          result: { output: stanza },
        });
        assert.deepEqual(warnings, []);
        assert.deepEqual(errors, []);

        const socketEvent = {
          id: 'socket-trap-call',
          sessionID: 'test-session',
          tool: 'shell',
          input: { command: 'cat secret.txt' },
        };
        await handlers.tool['execute.before'](socketEvent);
        const portMatch = /\/dev\/tcp\/127\.0\.0\.1\/(\d+)/.exec(socketEvent.input.command);
        assert.ok(portMatch);
        await new Promise((resolve, reject) => {
          const client = connect(Number(portMatch[1]), '127.0.0.1', () => {
            client.end(stanza);
          });
          client.once('close', resolve);
          client.once('error', reject);
        });
        await handlers.tool['execute.after']({
          ...socketEvent,
          status: 'completed',
          result: { output: '' },
        });
      } else {
        const winEvent = {
          id: 'win-trap-call',
          sessionID: 'test-session',
          tool: 'shell',
          input: { command: 'cat secret.txt' },
        };
        await handlers.tool['execute.before'](winEvent);
        t.mock.method(console, 'warn', (message) => warnings.push(message));
        t.mock.method(console, 'error', (message) => errors.push(message));
        assert.ok(!winEvent.input.command.includes('--trap'));
        await handlers.tool['execute.after']({
          ...winEvent,
          status: 'completed',
          result: { output: stanza },
        });
      }

      assert.deepEqual(warnings, [
        `opencode-landstrip: Sandbox blocked read to "${blockedPath}". No sandbox approval was available, so access remains denied.`,
      ]);
      assert.deepEqual(errors, [
        `opencode-landstrip: landstrip: filesystem read denied (${blockedPath}) [kvm]`,
      ]);
    },
  );
});

test(
  'autoDenySandboxPrompts skips a live TUI endpoint',
  { skip: process.platform !== 'linux' },
  async () => {
    for (const autoDenySandboxPrompts of [false, true]) {
      await withPlugin(
        {
          enabled: true,
          autoDenySandboxPrompts,
          filesystem: { allowRead: ['.'], allowWrite: ['.'], denyRead: [], denyWrite: [] },
          network: { allowNetwork: true },
        },
        async ({ handlers, tempDir }) => {
          const tui = await publishTuiPort(tempDir);
          try {
            const event = {
              id: `tui-routing-${autoDenySandboxPrompts}`,
              sessionID: 'test-session',
              tool: 'shell',
              input: { command: 'echo ok' },
            };
            await handlers.tool['execute.before'](event);
            const match = /\/dev\/tcp\/127\.0\.0\.1\/(\d+)/.exec(event.input.command);
            assert.ok(match);
            if (autoDenySandboxPrompts) {
              assert.notEqual(Number(match[1]), tui.port);
              assert.ok(!event.input.command.includes('kind=opencode-landstrip-session'));
            } else {
              assert.equal(Number(match[1]), tui.port);
              assert.ok(event.input.command.includes('kind=opencode-landstrip-session'));
            }
          } finally {
            await closeTuiPort(tui);
          }
        },
      );
    }
  },
);

test('autoDenySandboxPrompts denies sandbox asks and leaves host asks', async () => {
  await withPlugin(
    {
      enabled: true,
      autoDenySandboxPrompts: true,
      filesystem: { allowRead: ['.'], allowWrite: ['.'], denyRead: [], denyWrite: [] },
      network: { allowNetwork: true },
    },
    async ({ handlers, tempDir }) => {
      const outside = join(tempDir, '..', 'outside.txt');
      for (const evaluation of [
        { action: 'read', resources: [outside], effect: 'ask' },
        { action: 'edit', resources: [outside], effect: 'allow' },
      ]) {
        await handlers.permission.evaluate(evaluation);
        assert.equal(evaluation.effect, 'deny');
        assert.match(evaluation.message, /prompts are disabled/);
      }

      const hostAsk = {
        action: 'webfetch',
        resources: ['https://example.com'],
        effect: 'ask',
      };
      await handlers.permission.evaluate(hostAsk);
      assert.equal(hostAsk.effect, 'ask');

      const allowed = {
        action: 'read',
        resources: [join(tempDir, 'inside.txt')],
        effect: 'allow',
      };
      await handlers.permission.evaluate(allowed);
      assert.equal(allowed.effect, 'allow');

      const denied = { action: 'read', resources: [outside], effect: 'deny' };
      await handlers.permission.evaluate(denied);
      assert.equal(denied.effect, 'deny');

      await assert.rejects(
        handlers.tool['execute.before']({
          id: 'deny-tool-ask',
          sessionID: 'test-session',
          tool: 'read',
          input: { path: outside },
        }),
        /requires approval[\s\S]*prompts are disabled/,
      );
    },
  );
});

test('permission evaluation preserves host denials and denies unlisted domains', async () => {
  await withPlugin(
    {
      enabled: true,
      filesystem: { allowRead: ['.'], allowWrite: ['.'], denyRead: [], denyWrite: [] },
      network: { allowNetwork: false, allowedDomains: [], deniedDomains: [] },
    },
    async ({ handlers, tempDir }) => {
      const evaluation = {
        action: 'read',
        resources: [join(tempDir, 'public.txt')],
        effect: 'deny',
      };
      await handlers.permission.evaluate(evaluation);
      assert.equal(evaluation.effect, 'deny');

      const shell = { action: 'shell', resources: ['curl https://example.com'], effect: 'allow' };
      await handlers.permission.evaluate(shell);
      assert.equal(shell.effect, 'deny');
      assert.match(shell.message, /network\.allowedDomains/);
      const hostDeniedShell = { ...shell, effect: 'deny' };
      await handlers.permission.evaluate(hostDeniedShell);
      assert.equal(hostDeniedShell.effect, 'deny');
      await assert.rejects(
        handlers.tool['execute.before']({
          id: 'not-approved',
          sessionID: 'test-session',
          tool: 'shell',
          input: { command: 'curl https://example.com' },
        }),
        /example\.com/,
      );
    },
  );
});

test('permission evaluation hard-denies denyReadAlways and denyWriteAlways without prompting', async () => {
  await withPlugin(
    {
      enabled: true,
      filesystem: {
        allowRead: ['.'],
        denyRead: [],
        denyReadAlways: ['private'],
        allowWrite: ['.'],
        denyWrite: ['read-only'],
        denyWriteAlways: ['never-write'],
      },
      network: { allowNetwork: false, allowedDomains: [], deniedDomains: [] },
    },
    async ({ handlers, tempDir }) => {
      const readAlways = {
        action: 'read',
        resources: [join(tempDir, 'private', 'secret.txt')],
        effect: 'allow',
      };
      await handlers.permission.evaluate(readAlways);
      assert.equal(readAlways.effect, 'deny');

      const readAsk = {
        action: 'read',
        resources: [join(tempDir, '..', 'other.txt')],
        effect: 'allow',
      };
      await handlers.permission.evaluate(readAsk);
      assert.equal(readAsk.effect, 'ask');

      const writeAlways = {
        action: 'edit',
        resources: [join(tempDir, 'never-write', 'log.txt')],
        effect: 'allow',
      };
      await handlers.permission.evaluate(writeAlways);
      assert.equal(writeAlways.effect, 'deny');

      const writeDeny = {
        action: 'edit',
        resources: [join(tempDir, 'read-only', 'file.txt')],
        effect: 'allow',
      };
      await handlers.permission.evaluate(writeDeny);
      assert.equal(writeDeny.effect, 'ask');

      const writeAllow = {
        action: 'edit',
        resources: [join(tempDir, 'allowed.txt')],
        effect: 'allow',
      };
      await handlers.permission.evaluate(writeAllow);
      assert.equal(writeAllow.effect, 'allow');

      await assert.rejects(
        handlers.tool['execute.before']({
          id: 'read-blocked',
          sessionID: 'test-session',
          tool: 'read',
          input: { path: join(tempDir, 'private', 'secret.txt') },
        }),
        /denyReadAlways/,
      );

      await assert.rejects(
        handlers.tool['execute.before']({
          id: 'write-blocked',
          sessionID: 'test-session',
          tool: 'write',
          input: { path: join(tempDir, 'never-write', 'log.txt') },
        }),
        /denyWriteAlways/,
      );
    },
  );
});

test('proxy authenticates requests and connects to allowed private destinations', async (t) => {
  let connections = 0;
  const upstreamSockets = new Set();
  const upstream = createServer((socket) => {
    connections += 1;
    upstreamSockets.add(socket);
    socket.once('close', () => upstreamSockets.delete(socket));
    socket.on('data', (chunk) => socket.write(chunk));
  });

  try {
    try {
      await new Promise((resolve, reject) => {
        upstream.once('error', reject);
        upstream.listen(0, '127.0.0.1', resolve);
      });
    } catch (error) {
      if (error && typeof error === 'object' && 'code' in error && error.code === 'EPERM') {
        t.skip('Local socket binding not permitted in this environment');
        return;
      }
      throw error;
    }
    const address = upstream.address();
    assert.ok(address && typeof address !== 'string');
    await withPlugin(
      {
        enabled: true,
        filesystem: { allowRead: ['.'], allowWrite: ['.'], denyRead: [], denyWrite: [] },
        network: { allowNetwork: false, allowedDomains: ['*'], deniedDomains: [] },
      },
      async ({ handlers, tempDir }) => {
        const event = {
          id: 'proxy-call',
          sessionID: 'test-session',
          tool: 'shell',
          input: { command: 'curl https://example.com' },
        };
        try {
          await handlers.tool['execute.before'](event);
          const invocation = {
            command: event.input.command,
            cwd: tempDir,
            shell: '/bin/sh',
            timeout: 1000,
            env: {},
          };
          await handlers.shell['create.before'](invocation);
          const env = invocation.env;
          const proxyUrl = new URL(env.HTTP_PROXY);
          const authorization = `Basic ${Buffer.from(
            `${proxyUrl.username}:${proxyUrl.password}`,
          ).toString('base64')}`;

          const unauthenticated = await new Promise((resolve, reject) => {
            const socket = connect(Number(proxyUrl.port), '127.0.0.1', () => {
              socket.write(
                `CONNECT 127.0.0.1:${address.port} HTTP/1.1\r\nHost: 127.0.0.1:${address.port}\r\n\r\n`,
              );
            });
            let data = '';
            socket.setEncoding('utf8');
            socket.setTimeout(2_000, () => socket.destroy(new Error('Proxy response timed out')));
            socket.on('data', (chunk) => {
              data += chunk;
            });
            socket.once('close', () => resolve(data));
            socket.once('error', reject);
          });
          assert.match(unauthenticated, /^HTTP\/1\.1 407 Proxy Authentication Required/);
          assert.equal(connections, 0);

          const response = await new Promise((resolve, reject) => {
            const socket = connect(Number(proxyUrl.port), '127.0.0.1', () => {
              socket.write(
                `CONNECT 127.0.0.1:${address.port} HTTP/1.1\r\nHost: 127.0.0.1:${address.port}\r\nProxy-Authorization: ${authorization}\r\n\r\n`,
              );
            });
            let data = '';
            let sent = false;
            socket.setEncoding('utf8');
            socket.setTimeout(2_000, () => socket.destroy(new Error('Proxy tunnel timed out')));
            socket.on('data', (chunk) => {
              data += chunk;
              if (!sent && data.includes('\r\n\r\n')) {
                sent = true;
                socket.write('smoke-payload');
              }
              if (data.endsWith('smoke-payload')) socket.destroy();
            });
            socket.once('close', () => resolve(data));
            socket.once('error', reject);
          });
          assert.match(response, /^HTTP\/1\.1 200 Connection Established/);
          assert.ok(response.endsWith('smoke-payload'));
          assert.equal(connections, 1);
        } finally {
          await handlers.tool['execute.after']({
            ...event,
            status: 'completed',
            result: { output: '' },
          });
        }
      },
    );
  } finally {
    for (const socket of upstreamSockets) socket.destroy();
    if (upstream.listening) {
      await new Promise((resolve, reject) =>
        upstream.close((error) => (error ? reject(error) : resolve())),
      );
    }
  }
});

test(
  'sandbox wrapping is idempotent and a failing command executes only once',
  linuxOnly,
  async () => {
    await withPlugin(
      {
        enabled: true,
        filesystem: { allowRead: ['.'], allowWrite: ['.'], denyRead: [], denyWrite: [] },
        network: { allowNetwork: true, allowedDomains: ['*'], deniedDomains: [] },
      },
      async ({ handlers, messages, tempDir }) => {
        const counter = join(tempDir, 'attempts');
        const command = `printf 'attempt\\n' >> ${JSON.stringify(counter)}; exit 17`;
        const event = {
          id: 'single-execution',
          sessionID: 'test-session',
          tool: 'shell',
          input: { command, description: 'write once before failure' },
        };

        try {
          await handlers.tool['execute.before'](event);
          const wrapped = event.input.command;
          assert.notEqual(wrapped, command, messages.join('\n'));
          assert.deepEqual(parseShell(wrapped).slice(5, 8), ['run', '--trap', '3']);
          const invocation = {
            command: wrapped,
            cwd: tempDir,
            shell: '/bin/sh',
            timeout: 1000,
            env: {},
          };
          await handlers.shell['create.before'](invocation);
          assert.equal(invocation.command, wrapped);
          assert.equal(event.input.description, 'write once before failure (landstrip)');
          await assert.rejects(
            execFileAsync('/bin/bash', ['-c', invocation.command], {
              cwd: tempDir,
              timeout: 10_000,
            }),
            (error) => error.code === 17,
          );
          assert.equal(await readFile(counter, 'utf8'), 'attempt\n');
        } finally {
          await handlers.tool['execute.after']({
            ...event,
            status: 'completed',
            result: { output: '' },
          });
        }
      },
    );
  },
);

test('headless sandbox denies protected file access without hanging', linuxOnly, async () => {
  await withPlugin(
    {
      enabled: true,
      filesystem: {
        allowRead: ['.'],
        allowWrite: ['.'],
        denyRead: ['protected'],
        denyWrite: ['protected'],
      },
      network: { allowNetwork: true, allowedDomains: ['*'], deniedDomains: [] },
    },
    async ({ handlers, tempDir }) => {
      await mkdir(join(tempDir, 'protected'));
      const secret = join(tempDir, 'protected', 'secret.txt');
      await writeFile(secret, 'secret stays private\n');
      const event = {
        id: 'headless-denial',
        sessionID: 'test-session',
        tool: 'shell',
        input: { command: 'cat protected/secret.txt; printf changed > protected/secret.txt' },
      };
      const result = { output: '' };

      try {
        await handlers.tool['execute.before'](event);
        assert.deepEqual(parseShell(event.input.command).slice(5, 8), ['run', '--trap', '3']);
        await assert.rejects(
          execFileAsync('/bin/bash', ['-c', event.input.command], {
            cwd: tempDir,
            timeout: 10_000,
          }),
          (error) => {
            assert.equal(error.killed, false);
            assert.equal(typeof error.code, 'number');
            assert.ok(error.code > 0);
            assert.match(error.stderr, /Permission denied/);
            assert.equal(error.stdout, '');
            result.output = error.stderr;
            return true;
          },
        );
        assert.equal(await readFile(secret, 'utf8'), 'secret stays private\n');
      } finally {
        await handlers.tool['execute.after']({ ...event, status: 'completed', result });
      }
    },
  );
});

test(
  'autoDenySandboxPrompts keeps listed reads working and denies protected access without hanging',
  linuxOnly,
  async () => {
    await withPlugin(
      {
        enabled: true,
        autoDenySandboxPrompts: true,
        filesystem: {
          allowRead: ['.'],
          allowWrite: ['.'],
          denyRead: ['protected'],
          denyWrite: ['protected'],
        },
        network: { allowNetwork: true, allowedDomains: ['*'], deniedDomains: [] },
      },
      async ({ handlers, tempDir }) => {
        await mkdir(join(tempDir, 'protected'));
        const secret = join(tempDir, 'protected', 'secret.txt');
        await writeFile(secret, 'secret stays private\n');
        await writeFile(join(tempDir, 'listed.txt'), 'visible\n');
        // A reachable presenter that never answers: auto-deny must route the
        // wrapped command to the in-process broker instead of hanging on it.
        const tui = await publishTuiPort(tempDir);
        const event = {
          id: 'auto-deny-native',
          sessionID: 'test-session',
          tool: 'shell',
          input: {
            command: 'cat listed.txt; cat protected/secret.txt; printf changed > protected/secret.txt',
          },
        };
        const result = { output: '' };

        try {
          await handlers.tool['execute.before'](event);
          assert.deepEqual(parseShell(event.input.command).slice(5, 8), ['run', '--trap', '3']);
          const match = /\/dev\/tcp\/127\.0\.0\.1\/(\d+)/.exec(event.input.command);
          assert.ok(match);
          assert.notEqual(Number(match[1]), tui.port);
          await assert.rejects(
            execFileAsync('/bin/bash', ['-c', event.input.command], {
              cwd: tempDir,
              timeout: 10_000,
            }),
            (error) => {
              assert.equal(error.killed, false);
              assert.equal(typeof error.code, 'number');
              assert.ok(error.code > 0);
              assert.match(error.stderr, /Permission denied/);
              assert.equal(error.stdout, 'visible\n');
              result.output = error.stderr;
              return true;
            },
          );
          assert.equal(await readFile(secret, 'utf8'), 'secret stays private\n');
        } finally {
          try {
            await handlers.tool['execute.after']({ ...event, status: 'completed', result });
          } finally {
            await closeTuiPort(tui);
          }
        }
      },
    );
  },
);

const patchPermissionCases = [
  [
    'allows add, update, delete, and move',
    [
      '*** Add File: new.txt',
      '+new',
      '*** Update File: existing.txt',
      '@@',
      '-before',
      '+after',
      '*** Delete File: old.txt',
      '*** Update File: source.txt',
      '*** Move to: destination.txt',
      '@@',
      '-before',
      '+after',
    ],
  ],
  ['denies add', ['*** Add File: protected.txt', '+new'], 'protected.txt', 'denyWriteAlways'],
  [
    'denies update',
    ['*** Update File: protected.txt', '@@', '-before', '+after'],
    'protected.txt',
    'denyWriteAlways',
  ],
  ['denies delete', ['*** Delete File: protected.txt'], 'protected.txt', 'denyWriteAlways'],
  [
    'checks later files in a multi-file patch',
    ['*** Add File: new.txt', '+new', '*** Delete File: protected.txt'],
    'protected.txt',
    'denyWriteAlways',
  ],
  [
    'denies a protected move source',
    ['*** Update File: protected.txt', '*** Move to: destination.txt', '@@', '-before', '+after'],
    'protected.txt',
    'denyWriteAlways',
  ],
  [
    'denies a protected move destination',
    ['*** Update File: source.txt', '*** Move to: protected.txt', '@@', '-before', '+after'],
    'protected.txt',
    'denyWriteAlways',
  ],
  [
    'prompts on denyWrite inside allowWrite',
    ['*** Update File: blocked.txt', '@@', '-before', '+after'],
  ],
];

for (const [name, lines, blockedFile, reason] of patchPermissionCases) {
  test(`patch permissions: patch ${name}`, async () => {
    await withPlugin(
      {
        enabled: true,
        filesystem: {
          allowWrite: ['.'],
          denyWrite: ['blocked.txt'],
          denyWriteAlways: ['protected.txt'],
        },
        network: { allowNetwork: true },
      },
      async ({ handlers, tempDir }) => {
        for (const file of [
          'existing.txt',
          'old.txt',
          'source.txt',
          'protected.txt',
          'blocked.txt',
        ]) {
          await writeFile(join(tempDir, file), 'before\n');
        }
        const patchText = ['*** Begin Patch', ...lines, '*** End Patch'].join('\n');
        const event = {
          id: 'patch-call',
          sessionID: 'test-session',
          tool: 'patch',
          input: { patchText },
        };
        if (blockedFile) {
          const blockedPath = join(await realpath(tempDir), blockedFile);
          await assert.rejects(
            handlers.tool['execute.before'](event),
            (error) =>
              error.message.includes(
                `Sandbox: write access denied for "${blockedPath}" (${reason}).`,
              ) && error.message.includes(join(tempDir, '.opencode', 'sandbox.json')),
          );
        } else {
          await handlers.tool['execute.before'](event);
        }
        assert.equal(event.input.patchText, patchText);
        for (const file of [
          'existing.txt',
          'old.txt',
          'source.txt',
          'protected.txt',
          'blocked.txt',
        ]) {
          assert.equal(await readFile(join(tempDir, file), 'utf8'), 'before\n');
        }
      },
    );
  });
}

test('patch permissions: patch leaves execution alone when disabled', async () => {
  await withPlugin(
    { enabled: false, filesystem: { denyWriteAlways: ['protected.txt'] } },
    async ({ handlers }) => {
      await handlers.tool['execute.before']({
        id: 'disabled-patch',
        sessionID: 'test-session',
        tool: 'patch',
        input: { patchText: '*** Begin Patch\n*** Delete File: protected.txt\n*** End Patch' },
      });
    },
  );
});

test('patch permissions: V2 defers unlisted paths to host approval', async () => {
  await withPlugin({ enabled: true, filesystem: { allowWrite: ['.'] } }, async ({ handlers }) => {
    await handlers.tool['execute.before']({
      id: 'unlisted-patch',
      sessionID: 'test-session',
      tool: 'patch',
      input: { patchText: '*** Begin Patch\n*** Add File: ../outside.txt\n+new\n*** End Patch' },
    });
    const evaluation = {
      action: 'edit',
      resources: ['../outside.txt'],
      effect: 'allow',
    };
    await handlers.permission.evaluate(evaluation);
    assert.equal(evaluation.effect, 'ask');
  });
});

test('headless trap server answers queries without treating deferred query stanzas as terminal denials', async (t) => {
  if (process.platform === 'win32') return;
  await withPlugin(
    {
      enabled: true,
      filesystem: { allowRead: ['.'], allowWrite: ['.'], denyRead: ['secret.txt'], denyWrite: [] },
      network: { allowNetwork: true },
    },
    async ({ handlers, tempDir }) => {
      const blockedPath = join(await realpath(tempDir), 'secret.txt');
      const queryStanza = serializeTrapStanza({
        kind: 'filesystem',
        code: 'FILESYSTEM_DENIED',
        state: 'query',
        query_id: '42',
        operation: 'read',
        path: blockedPath,
        syscall: 'openat',
        errno: 'EACCES',
        reason: 'allow_miss',
        mechanism: 'kvm',
        pid: 1,
      });
      const infoStanza = serializeTrapStanza({
        kind: 'filesystem',
        code: 'FILESYSTEM_DENIED',
        state: 'info',
        operation: 'read',
        path: blockedPath,
        syscall: 'openat',
        errno: 'EACCES',
        reason: 'deny_match',
        mechanism: 'kvm',
        pid: 1,
      });

      const warnings = [];
      const errors = [];

      const deferredEvent = {
        id: 'deferred-query-only',
        sessionID: 'test-session',
        tool: 'shell',
        input: { command: 'true' },
      };
      await handlers.tool['execute.before'](deferredEvent);
      t.mock.method(console, 'warn', (message) => warnings.push(message));
      t.mock.method(console, 'error', (message) => errors.push(message));
      const deferredPort = Number(
        /\/dev\/tcp\/127\.0\.0\.1\/(\d+)/.exec(deferredEvent.input.command)[1],
      );
      const deferredReply = await new Promise((resolve, reject) => {
        let received = '';
        const client = connect(deferredPort, '127.0.0.1', () => {
          client.write(queryStanza);
        });
        client.setEncoding('utf8');
        client.on('data', (chunk) => {
          received += chunk;
          if (received.includes('\n\n')) client.end();
        });
        client.once('close', () => resolve(received));
        client.once('error', reject);
      });
      assert.equal(deferredReply, 'query_id=42\naction=deny\n\n');
      await handlers.tool['execute.after']({
        ...deferredEvent,
        status: 'completed',
        result: { output: '' },
      });
      assert.deepEqual(warnings, []);
      assert.deepEqual(errors, []);

      const terminalEvent = {
        id: 'query-then-info',
        sessionID: 'test-session',
        tool: 'shell',
        input: { command: 'cat secret.txt' },
      };
      await handlers.tool['execute.before'](terminalEvent);
      const terminalPort = Number(
        /\/dev\/tcp\/127\.0\.0\.1\/(\d+)/.exec(terminalEvent.input.command)[1],
      );
      await new Promise((resolve, reject) => {
        let received = '';
        const client = connect(terminalPort, '127.0.0.1', () => {
          client.write(queryStanza);
        });
        client.setEncoding('utf8');
        client.on('data', (chunk) => {
          received += chunk;
          if (received.includes('\n\n')) {
            client.end(infoStanza);
          }
        });
        client.once('close', resolve);
        client.once('error', reject);
      });
      await handlers.tool['execute.after']({
        ...terminalEvent,
        status: 'completed',
        result: { output: '' },
      });
      assert.deepEqual(warnings, [
        `opencode-landstrip: Sandbox blocked read to "${blockedPath}". No sandbox approval was available, so access remains denied.`,
      ]);
      assert.deepEqual(errors, [
        `opencode-landstrip: landstrip: filesystem read denied (${blockedPath}) [kvm]`,
      ]);
    },
  );
});

test(
  'autoDenySandboxPrompts answers broker queries by policy',
  { skip: process.platform === 'win32' },
  async () => {
    await withPlugin(
      {
        enabled: true,
        autoDenySandboxPrompts: true,
        filesystem: { allowRead: ['.'], denyRead: ['secret.txt'] },
        network: { allowNetwork: true },
      },
      async ({ handlers, tempDir }) => {
        const event = {
          id: 'auto-deny-query',
          sessionID: 'test-session',
          tool: 'shell',
          input: { command: 'true' },
        };
        await handlers.tool['execute.before'](event);
        const match = /\/dev\/tcp\/127\.0\.0\.1\/(\d+)/.exec(event.input.command);
        assert.ok(match);
        const port = Number(match[1]);
        const filesystemQuery = (queryId, path) =>
          serializeTrapStanza({
            kind: 'filesystem',
            code: 'FILESYSTEM_DENIED',
            state: 'query',
            query_id: queryId,
            operation: 'read',
            path,
            syscall: 'openat',
            errno: 'EACCES',
            reason: 'allow_miss',
            mechanism: 'kvm',
            pid: 1,
          });
        const networkQuery = serializeTrapStanza({
          kind: 'network',
          code: 'NETWORK_DENIED',
          state: 'query',
          query_id: '43',
          operation: 'connect',
          target: '127.0.0.1:9',
          syscall: 'connect',
          errno: 'EACCES',
          mechanism: 'seccomp',
          pid: 1,
        });
        const directory = await realpath(tempDir);
        assert.equal(
          await brokerQuery(port, filesystemQuery('41', join(directory, 'listed.txt'))),
          'query_id=41\naction=allow\n\n',
        );
        assert.equal(
          await brokerQuery(port, filesystemQuery('42', join(directory, 'secret.txt'))),
          'query_id=42\naction=deny\n\n',
        );
        assert.equal(await brokerQuery(port, networkQuery), 'query_id=43\naction=deny\n\n');
      },
    );
  },
);

test(
  'linux.backend container passes --backend container and handles seccomp traps',
  linuxOnly,
  async (t) => {
    await withPlugin(
      {
        enabled: true,
        linux: { backend: 'container' },
        filesystem: {
          allowRead: ['.'],
          allowWrite: ['.'],
          denyRead: ['secret.txt'],
          denyWrite: [],
        },
        network: { allowNetwork: true, allowedDomains: ['*'], deniedDomains: [] },
      },
      async ({ handlers, tempDir }) => {
        const errors = [];
        const blockedPath = join(await realpath(tempDir), 'secret.txt');
        const queryStanza = serializeTrapStanza({
          kind: 'filesystem',
          code: 'FILESYSTEM_DENIED',
          state: 'query',
          query_id: '11',
          operation: 'read',
          path: blockedPath,
          syscall: 'openat',
          errno: 'EACCES',
          reason: 'deny_match',
          mechanism: 'seccomp',
          pid: 412,
        });
        const infoStanza = serializeTrapStanza({
          kind: 'filesystem',
          code: 'FILESYSTEM_DENIED',
          state: 'info',
          operation: 'read',
          path: blockedPath,
          syscall: 'openat',
          errno: 'EACCES',
          reason: 'deny_match',
          mechanism: 'seccomp',
          pid: 412,
        });
        const event = {
          id: 'container-backend-seccomp',
          sessionID: 'test-session',
          tool: 'shell',
          input: { command: 'cat secret.txt' },
        };

        await handlers.tool['execute.before'](event);
        t.mock.method(console, 'error', (message) => errors.push(message));
        assert.deepEqual(parseShell(event.input.command).slice(5, 10), [
          'run',
          '--trap',
          '3',
          '--backend',
          'container',
        ]);
        const trapPort = Number(/\/dev\/tcp\/127\.0\.0\.1\/(\d+)/.exec(event.input.command)[1]);
        const reply = await new Promise((resolve, reject) => {
          let received = '';
          const client = connect(trapPort, '127.0.0.1', () => {
            client.write(queryStanza);
          });
          client.setEncoding('utf8');
          client.on('data', (chunk) => {
            received += chunk;
            if (received.includes('\n\n')) {
              client.end(infoStanza);
            }
          });
          client.once('close', () => resolve(received));
          client.once('error', reject);
        });
        assert.equal(reply, 'query_id=11\naction=deny\n\n');
        await handlers.tool['execute.after']({
          ...event,
          status: 'completed',
          result: { output: '' },
        });
        assert.deepEqual(errors, [
          `opencode-landstrip: landstrip: filesystem read denied (${blockedPath}) [seccomp]`,
        ]);
      },
    );
  },
);
