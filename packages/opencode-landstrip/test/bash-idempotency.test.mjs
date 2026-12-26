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
import { serializeMonitorEvent } from '@landstrip/landstrip-api/shared';
import { binaryPath } from '@landstrip/landstrip-api';
import * as fc from 'fast-check';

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

    const { default: plugin } = await import(pathToFileURL(modulePath).href);
    const messages = [];
    const handlers = { tool: {}, shell: {}, permission: {} };
    const domain = (callbacks) => ({
      async hook(name, fn) {
        callbacks[name] = fn;
        return {
          async dispose() {
            delete callbacks[name];
          },
        };
      },
    });
    const context = {
      location: { directory: tempDir },
      options,
      event: { async *subscribe() {} },
      tool: domain(handlers.tool),
      shell: domain(handlers.shell),
      permission: domain(handlers.permission),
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
    await rm(tempDir, { force: true, recursive: true });
  }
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

function shellModel(handlers, cwd, t) {
  const warnings = [];
  const errors = [];
  t.mock.method(console, 'warn', (message) => warnings.push(message));
  t.mock.method(console, 'error', (message) => errors.push(message));
  let id = 0;
  return async ([name, makeResult, hasDiagnostic], before, afterCount) => {
    warnings.length = 0;
    const filename = `secret-${id++}.txt`;
    const path = join(cwd, filename);
    const command = `cat ${filename}`;
    const event = {
      id: filename,
      sessionID: 'test-session',
      tool: 'shell',
      input: { command, description: name },
    };
    await handlers.tool['execute.before'](event);
    const wrapped = event.input.command;
    assert.notEqual(wrapped, command);
    for (const hook of before) {
      const input = {
        command: hook === 'tool-original' ? command : wrapped,
        description: event.input.description,
        env: {},
      };
      if (hook === 'shell') await handlers.shell['create.before'](input);
      else await handlers.tool['execute.before']({ ...event, input });
      assert.equal(input.command, wrapped);
      assert.equal(input.description, `${name} (landstrip)`);
    }
    const result = makeResult(`cat: ${path}: Permission denied`);
    for (let delivery = 0; delivery < afterCount; delivery++) {
      await handlers.tool['execute.after']({ ...event, status: 'completed', result });
      const warning = `opencode-landstrip: Sandbox blocked access to "${path}". No live TUI presenter was available, so access remains denied.`;
      assert.deepEqual(warnings, hasDiagnostic ? [warning] : [], name);
      assert.deepEqual(errors, [], name);
    }
  };
}

test('structured traps are trusted only from the trap channel when --monitor is active', async (t) => {
  await withPlugin(
    {
      filesystem: { allowRead: ['.'], allowWrite: ['.'], denyRead: [], denyWrite: [] },
      network: { allowNetwork: true },
    },
    async ({ handlers, tempDir }) => {
      const blockedPath = join(await realpath(tempDir), 'secret.txt');
      const stanza = serializeMonitorEvent({
        kind: 'filesystem',

        operation: 'read',
        path: blockedPath,
        syscall: 'openat',
        flags: [],
        reason: 'deny_match',
        process: { pid: 1 },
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
        assert.ok(!winEvent.input.command.includes('--monitor'));
        await handlers.tool['execute.after']({
          ...winEvent,
          status: 'completed',
          result: { output: stanza },
        });
      }

      assert.deepEqual(warnings, [
        `opencode-landstrip: Sandbox blocked read access to "${blockedPath}". No live TUI presenter was available, so access remains denied.`,
      ]);
      assert.deepEqual(errors, [
        `opencode-landstrip: landstrip: filesystem read denied (${blockedPath})`,
      ]);
    },
  );
});

test('client model: shell invocations and permission decisions', async (t) => {
  await withPlugin(
    {
      filesystem: {
        allowRead: ['.'],
        denyRead: [],
        denyReadAlways: ['private'],
        allowWrite: ['.'],
        denyWrite: ['read-only', 'blocked.txt'],
        denyWriteAlways: ['never-write', 'protected.txt'],
      },
      network: { allowNetwork: false, allowedDomains: [], deniedDomains: [] },
    },
    async ({ handlers, tempDir }) => {
      const cwd = await realpath(tempDir);
      const shell = shellModel(handlers, cwd, t);
      const cases = [
        ['read', 'public.txt', 'allow'],
        ['read', 'private/secret.txt', 'deny', /denyReadAlways/],
        ['read', '../other.txt', 'ask'],
        ['edit', 'read-only/file.txt', 'ask'],
        ['edit', 'allowed.txt', 'allow'],
        ['edit', 'never-write/log.txt', 'deny', /denyWriteAlways/],
        ['shell', 'curl https://example.com', 'deny', /network\.allowedDomains/],
      ];
      const evaluate = async ([action, resource, decision, reason], effect) => {
        const isShell = action === 'shell';
        const path = isShell ? resource : join(tempDir, resource);
        const evaluation = { action, resources: [path], effect };
        await handlers.permission.evaluate(evaluation);
        assert.equal(
          evaluation.effect,
          decision === 'allow' || effect === 'deny' ? effect : decision,
        );
        if (effect === 'deny') assert.equal(evaluation.message, undefined);
        else if (decision === 'ask') {
          const message = evaluation.message;
          assert.match(message, /^Sandbox: (read|write) access requires approval for "[^\n]+"\.$/);
          await handlers.permission.evaluate(evaluation);
          assert.equal(evaluation.effect, 'ask');
          assert.equal(evaluation.message, message);
        } else if (reason) {
          assert.match(evaluation.message, reason);
          await assert.rejects(
            handlers.tool['execute.before']({
              id: 'denied',
              sessionID: 'test-session',
              tool: action === 'edit' ? 'write' : action,
              input: isShell ? { command: resource } : { path },
            }),
            isShell ? /example\.com/ : reason,
          );
        }
      };
      const files = ['existing.txt', 'old.txt', 'source.txt', 'protected.txt', 'blocked.txt'];
      for (const file of files) await writeFile(join(tempDir, file), 'before\n');
      const patch = async ([lines, blocked, approvalPath]) => {
        const patchText = ['*** Begin Patch', ...lines, '*** End Patch'].join('\n');
        const event = {
          id: 'patch',
          sessionID: 'test-session',
          tool: 'patch',
          input: { patchText },
        };
        const before = handlers.tool['execute.before'](event);
        if (blocked) {
          await assert.rejects(
            before,
            (error) =>
              error.message.includes(
                `Sandbox: write access denied for "${join(cwd, 'protected.txt')}" (denyWriteAlways).`,
              ) && error.message.includes(join(tempDir, '.opencode', 'sandbox.json')),
          );
        } else await before;
        if (approvalPath) {
          const evaluation = { action: 'edit', resources: [approvalPath], effect: 'allow' };
          await handlers.permission.evaluate(evaluation);
          assert.equal(evaluation.effect, 'ask');
        }
        assert.equal(event.input.patchText, patchText);
        for (const file of files)
          assert.equal(await readFile(join(tempDir, file), 'utf8'), 'before\n');
      };
      for (const example of shellResultCases) await shell(example, ['tool-original', 'shell'], 2);
      for (const example of cases)
        for (const effect of ['allow', 'ask', 'deny']) await evaluate(example, effect);
      for (const example of patchPermissionCases) await patch(example);
      const step = fc.oneof(
        fc.tuple(
          fc.constant(shell),
          fc.constantFrom(...shellResultCases),
          fc.array(fc.constantFrom('tool-original', 'tool-wrapped', 'shell'), { maxLength: 4 }),
          fc.integer({ min: 1, max: 4 }),
        ),
        fc.tuple(
          fc.constant(evaluate),
          fc.constantFrom(...cases),
          fc.constantFrom('allow', 'ask', 'deny'),
        ),
        fc.tuple(fc.constant(patch), fc.constantFrom(...patchPermissionCases)),
      );
      await fc.assert(
        fc.asyncProperty(fc.array(step, { minLength: 1, maxLength: 10 }), async (trace) => {
          for (const [run, ...args] of trace) await run(...args);
        }),
        { numRuns: 100 },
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
            shell: '/bin/fish',
            timeout: 1000,
            env: {},
          };
          await handlers.shell['create.before'](invocation);
          assert.deepEqual(parseShell(invocation.command).slice(-3), [
            invocation.shell,
            '-c',
            'curl https://example.com',
          ]);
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
          const wrappedArgs = parseShell(wrapped);
          assert.deepEqual(wrappedArgs.slice(5, 11), [
            'run',
            '--shield',
            'container',
            '--policy-root',
            tempDir,
            '-p',
          ]);
          assert.deepEqual(wrappedArgs.slice(12, 14), ['--monitor', 'fd:3']);
          const invocation = {
            command: wrapped,
            cwd: tempDir,
            shell: '/bin/sh',
            timeout: 1000,
            env: {},
          };
          await handlers.shell['create.before'](invocation);
          const argv = parseShell(invocation.command);
          assert.deepEqual(argv.slice(0, -3), parseShell(wrapped).slice(0, -3));
          assert.deepEqual(argv.slice(-3), [invocation.shell, '-lc', command]);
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
        const wrappedArgs = parseShell(event.input.command);
        assert.deepEqual(wrappedArgs.slice(5, 11), [
          'run',
          '--shield',
          'container',
          '--policy-root',
          tempDir,
          '-p',
        ]);
        assert.deepEqual(wrappedArgs.slice(12, 14), ['--monitor', 'fd:3']);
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

const update = (path, moveTo) => [
  `*** Update File: ${path}`,
  ...(moveTo ? [`*** Move to: ${moveTo}`] : []),
  '@@',
  '-before',
  '+after',
];
const add = (path) => [`*** Add File: ${path}`, '+new'];
const remove = (path) => [`*** Delete File: ${path}`];
const patchPermissionCases = [
  [
    [
      ...add('new.txt'),
      ...update('existing.txt'),
      ...remove('old.txt'),
      ...update('source.txt', 'destination.txt'),
    ],
    false,
  ],
  [add('protected.txt'), true],
  [update('protected.txt'), true],
  [remove('protected.txt'), true],
  [[...add('new.txt'), ...remove('protected.txt')], true],
  [update('protected.txt', 'destination.txt'), true],
  [update('source.txt', 'protected.txt'), true],
  [update('blocked.txt'), false, 'blocked.txt'],
  [add('../outside.txt'), false, '../outside.txt'],
];
test('patch permissions: patch leaves execution alone with no shields', async () => {
  await withPlugin(
    {
      linux: { shields: [] },
      macos: { shields: [] },
      windows: { shields: [] },
      filesystem: { denyWriteAlways: ['protected.txt'] },
    },
    async ({ handlers, tempDir }) => {
      await handlers.tool['execute.before']({
        id: 'disabled-patch',
        sessionID: 'test-session',
        tool: 'patch',
        input: { patchText: '*** Begin Patch\n*** Delete File: protected.txt\n*** End Patch' },
      });
      if (process.platform !== 'win32') {
        const command = 'printf native > protected.txt; printf managed';
        const invocation = { command, shell: '/bin/sh', env: { HTTPS_PROXY: 'keep' } };
        const concurrent = { ...invocation, env: {} };
        await handlers.shell['create.before'](invocation);
        await handlers.shell['create.before'](concurrent);
        assert.notEqual(invocation.command, concurrent.command);
        assert.deepEqual(invocation.env, { HTTPS_PROXY: 'keep' });
        const [binary, ...args] = parseShell(invocation.command);
        assert.equal(binary, binaryPath());
        assert.deepEqual(args, ['run', '--job-id', args[2], '--', '/bin/sh', '-lc', command]);
        assert.match(args[2], /^[0-9a-f]{32}$/);
        const { stdout } = await execFileAsync(binary, args, {
          cwd: tempDir,
          timeout: 10_000,
        });
        assert.ok(stdout.endsWith('managed'), stdout);
        assert.equal(await readFile(join(tempDir, 'protected.txt'), 'utf8'), 'native');
      }
    },
  );
});

test('headless trap server answers queries without treating deferred query stanzas as terminal denials', async (t) => {
  if (process.platform === 'win32') return;
  await withPlugin(
    {
      filesystem: { allowRead: ['.'], allowWrite: ['.'], denyRead: ['secret.txt'], denyWrite: [] },
      network: { allowNetwork: true },
    },
    async ({ handlers, tempDir }) => {
      const blockedPath = join(await realpath(tempDir), 'secret.txt');
      const queryStanza = serializeMonitorEvent({
        kind: 'filesystem',

        question: '42',
        operation: 'read',
        path: blockedPath,
        syscall: 'openat',
        flags: [],
        reason: 'allow_miss',
        process: { pid: 1 },
      });
      const infoStanza = serializeMonitorEvent({
        kind: 'filesystem',

        operation: 'read',
        path: blockedPath,
        syscall: 'openat',
        flags: [],
        reason: 'deny_match',
        process: { pid: 1 },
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
          if (received.includes('\0')) client.end();
        });
        client.once('close', () => resolve(received));
        client.once('error', reject);
      });
      assert.equal(deferredReply, '{"parameters":{"id":"42","verdict":"deny"}}\0');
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
          if (received.includes('\0')) {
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
        `opencode-landstrip: Sandbox blocked read access to "${blockedPath}". No live TUI presenter was available, so access remains denied.`,
      ]);
      assert.deepEqual(errors, [
        `opencode-landstrip: landstrip: filesystem read denied (${blockedPath})`,
      ]);
    },
  );
});

test(
  'linux.shields configures the container through --shield and handles seccomp traps',
  linuxOnly,
  async (t) => {
    await withPlugin(
      {
        linux: { shields: ['container'] },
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
        await mkdir(join(tempDir, '.opencode'), { recursive: true });
        await writeFile(
          join(tempDir, '.opencode', 'launch.json'),
          JSON.stringify({ supervision: { timeoutMs: 30000 }, resources: { memory: '2G' } }),
        );
        const blockedPath = join(await realpath(tempDir), 'secret.txt');
        const queryStanza = serializeMonitorEvent({
          kind: 'filesystem',

          question: '11',
          operation: 'read',
          path: blockedPath,
          syscall: 'openat',
          flags: [],
          reason: 'deny_match',
          process: { pid: 412 },
        });
        const infoStanza = serializeMonitorEvent({
          kind: 'filesystem',

          operation: 'read',
          path: blockedPath,
          syscall: 'openat',
          flags: [],
          reason: 'deny_match',
          process: { pid: 412 },
        });
        const event = {
          id: 'container-seccomp',
          sessionID: 'test-session',
          tool: 'shell',
          input: { command: 'cat secret.txt' },
        };

        await handlers.tool['execute.before'](event);
        t.mock.method(console, 'error', (message) => errors.push(message));
        const wrappedArgs = parseShell(event.input.command);
        assert.deepEqual(wrappedArgs.slice(5, 11), [
          'run',
          '--shield',
          'container',
          '--policy-root',
          tempDir,
          '-p',
        ]);
        assert.equal(JSON.parse(await readFile(wrappedArgs[11], 'utf8')).resources, undefined);
        assert.equal(wrappedArgs[12], '--launch');
        assert.match(wrappedArgs[13], /^json:/);
        assert.deepEqual(JSON.parse(wrappedArgs[13].slice(5)), {
          supervision: { timeoutMs: 30000 },
          resources: { memory: 2147483648 },
        });
        assert.deepEqual(wrappedArgs.slice(14, 16), ['--monitor', 'fd:3']);
        const trapPort = Number(/\/dev\/tcp\/127\.0\.0\.1\/(\d+)/.exec(event.input.command)[1]);
        const reply = await new Promise((resolve, reject) => {
          let received = '';
          const client = connect(trapPort, '127.0.0.1', () => {
            client.write(queryStanza);
          });
          client.setEncoding('utf8');
          client.on('data', (chunk) => {
            received += chunk;
            if (received.includes('\0')) {
              client.end(infoStanza);
            }
          });
          client.once('close', () => resolve(received));
          client.once('error', reject);
        });
        assert.equal(reply, '{"parameters":{"id":"11","verdict":"deny"}}\0');
        await handlers.tool['execute.after']({
          ...event,
          status: 'completed',
          result: { output: '' },
        });
        assert.deepEqual(errors, [
          `opencode-landstrip: landstrip: filesystem read denied (${blockedPath})`,
        ]);
      },
    );
  },
);
