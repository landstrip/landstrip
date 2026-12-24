import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createConnection, createServer } from 'node:net';
import {
  extractDomainsFromCommand,
  extractCandidatePaths,
  extractNativeDeniedPath,
  extractNativeWriteDeniedPath,
  extractDeniedPath,
  canonicalizePath,
  attachMonitor,
  createDarwinLogTag,
  decodeMonitorCall,
  parseMonitorEvents,
  parseSeatbeltDenials,
  parseMonitorFrame,
  querySeatbeltDenials,
  serializeMonitorEvent,
} from '@landstrip/landstrip-api/shared';

test('extractDomainsFromCommand extracts unique domains from URLs in commands', () => {
  assert.deepEqual(extractDomainsFromCommand(''), []);
  assert.deepEqual(extractDomainsFromCommand(null), []);
  assert.deepEqual(
    extractDomainsFromCommand(
      'curl -s https://api.github.com/repos/org/repo and http://example.com:8080/path',
    ),
    ['api.github.com', 'example.com'],
  );
  assert.deepEqual(
    extractDomainsFromCommand(
      'git clone https://github.com/landstrip/landstrip.git && curl https://github.com/releases',
    ),
    ['github.com'],
  );
});

test('extractCandidatePaths extracts candidate file paths from commands', () => {
  assert.deepEqual(extractCandidatePaths(''), []);
  assert.deepEqual(extractCandidatePaths(null), []);
  const candidates = extractCandidatePaths(
    'cat /workspace/data ./local.txt ~/secret.txt -rf "C:\\path\\file.txt"',
  );
  assert.ok(candidates.includes('/workspace/data'));
  assert.ok(candidates.includes('./local.txt'));
  assert.ok(candidates.includes('~/secret.txt'));
  assert.ok(candidates.includes('C:\\path\\file.txt'));
  assert.ok(!candidates.includes('-rf'));
});

test('extractNativeDeniedPath parses various native shell and tool permission denials', () => {
  const cwd = '/workspace/test';
  assert.equal(
    extractNativeDeniedPath('bash: line 1: /workspace/test/shadow: Permission denied', cwd),
    canonicalizePath('/workspace/test/shadow', cwd),
  );
  assert.equal(
    extractNativeDeniedPath('/bin/sh: /workspace/test/secret: Operation not permitted', cwd),
    canonicalizePath('/workspace/test/secret', cwd),
  );
  assert.equal(
    extractNativeDeniedPath("cat: './secret.txt': Permission denied", cwd),
    canonicalizePath('/workspace/test/secret.txt', cwd),
  );
  assert.equal(
    extractNativeDeniedPath("ls: cannot open directory '/workspace/root': Permission denied", cwd),
    canonicalizePath('/workspace/root', cwd),
  );
  assert.equal(extractNativeDeniedPath('echo Hello World', cwd), null);
});

test('extractNativeWriteDeniedPath parses write and creation denials', () => {
  const cwd = '/workspace/test';
  assert.equal(
    extractNativeWriteDeniedPath(
      "touch: cannot touch '/workspace/test/passwd': Permission denied",
      cwd,
    ),
    canonicalizePath('/workspace/test/passwd', cwd),
  );
  assert.equal(
    extractNativeWriteDeniedPath(
      "mkdir: cannot create directory '/workspace/test/dir': Permission denied",
      cwd,
    ),
    canonicalizePath('/workspace/test/dir', cwd),
  );
  assert.equal(
    extractNativeWriteDeniedPath(
      "sed: couldn't open temporary file /workspace/test/sed1234: Permission denied",
      cwd,
    ),
    canonicalizePath('/workspace/test/sed1234', cwd),
  );
  assert.equal(
    extractNativeWriteDeniedPath('cat: /workspace/test/hosts: Permission denied', cwd),
    null,
  );
});

test('extractDeniedPath resolves structured traps, native errors, and candidate command paths', () => {
  const cwd = '/workspace/test';

  // Structured trap
  const trapOutput = serializeMonitorEvent({
    kind: 'filesystem',
    operation: 'read',
    path: '/opt/data',
    syscall: 'openat',
    flags: [],
    reason: 'deny_match',
    process: { pid: 1 },
  });
  assert.equal(extractDeniedPath(trapOutput, { cwd }), canonicalizePath('/opt/data', cwd));
  // Native denial
  const nativeOutput = 'cat: /workspace/test/hosts: Permission denied';
  assert.equal(
    extractDeniedPath(nativeOutput, { cwd }),
    canonicalizePath('/workspace/test/hosts', cwd),
  );

  // Command fallback when internal trap occurred
  const internalTrap = serializeMonitorEvent({
    kind: 'failure',
    error: 'io.github.landstrip.Sandbox.InternalError',
    parameters: { diagnostic: { message: 'Access denied' } },
  });
  assert.equal(
    extractDeniedPath(internalTrap, { cwd, command: 'cat /workspace/test/secret.key' }),
    canonicalizePath('/workspace/test/secret.key', cwd),
  );

  // Unrelated output
  assert.equal(extractDeniedPath('command completed successfully', { cwd }), null);
});

test('decodeMonitorCall preserves named failures and typed parameters', () => {
  for (const [error, parameters] of [
    ['SandboxSetupFailed', { diagnostic: { message: 'unshare failed' } }],
    ['InvalidPolicy', { violation: 'invalidMachLookup' }],
    ['InvalidPolicy', { violation: 'globTooLong' }],
    ['InvalidPolicy', { violation: 'selectorLimit' }],
  ]) {
    const name = `io.github.landstrip.Sandbox.${error}`;
    assert.deepEqual(
      decodeMonitorCall({
        method: 'io.github.landstrip.Monitor.Fail',
        oneway: true,
        parameters: { error: name, parameters },
      }),
      { kind: 'failure', error: name, parameters },
    );
  }
  assert.throws(() => decodeMonitorCall({ kind: 'internal', code: 'INTERNAL_ERROR' }), TypeError);
  assert.throws(
    () =>
      decodeMonitorCall({
        method: 'io.github.landstrip.Monitor.Fail',
        parameters: { error: 'invalid', parameters: {} },
      }),
    TypeError,
  );
});

test(
  'Varlink round-trips escaped values, omitted fields, and replies',
  { timeout: 5000 },
  async (t) => {
    const question = {
      kind: 'filesystem',
      question: '42',
      operation: 'write',
      path: '/tmp/dir\\name\nline2.txt',
      requestedPath: './rel.txt',
      syscall: 'openat',
      flags: ['O_WRONLY', 'O_CREAT'],
      reason: 'allow_miss',
      process: { pid: 412, exe: '/usr/bin/touch' },
    };
    const frame = serializeMonitorEvent(question);
    assert.ok(frame.endsWith('\0'));
    assert.ok(!frame.includes('"cwd"'));
    assert.deepEqual(parseMonitorFrame(Buffer.from(frame)), question);
    const failure = {
      kind: 'failure',
      error: 'io.github.landstrip.Sandbox.SandboxSetupFailed',
      parameters: { diagnostic: { message: 'landlock ABI unsupported' } },
    };
    assert.deepEqual(parseMonitorEvents(frame + serializeMonitorEvent(failure)), [
      question,
      failure,
    ]);
    assert.deepEqual(parseMonitorEvents('plain text\0' + frame), [question]);
    assert.throws(() => parseMonitorFrame(Buffer.from(frame.slice(0, -1))), TypeError);
    assert.deepEqual(parseMonitorFrame(Buffer.from(serializeMonitorEvent(failure))), failure);

    const server = createServer();
    t.after(() => server.close());
    await once(server.listen(0, '127.0.0.1'), 'listening');
    const accepted = once(server, 'connection');
    const peer = createConnection(server.address().port, '127.0.0.1');
    t.after(() => peer.destroy());
    const [[socket]] = await Promise.all([accepted, once(peer, 'connect')]);
    t.after(() => socket.destroy());
    const protocolError = new Promise((resolve) => {
      attachMonitor(socket, {
        onQuestion(received) {
          assert.deepEqual(received, question);
          return 'allow';
        },
        onError: resolve,
      });
    });
    peer.setEncoding('utf8');
    peer.write(frame);
    let reply = '';
    for await (const chunk of peer.iterator({ destroyOnReturn: false })) {
      reply += chunk;
      if (reply.includes('\0')) break;
    }
    assert.equal(reply, '{"parameters":{"id":"42","verdict":"allow"}}\0');

    const invalidCall = JSON.parse(frame.slice(0, -1));
    invalidCall.parameters.id = '0';
    peer.write(`${JSON.stringify(invalidCall)}\0`);
    assert.ok((await protocolError) instanceof TypeError);
  },
);

test('createDarwinLogTag and querySeatbeltDenials correlate macOS Seatbelt log output', async () => {
  const cwd = '/workspace/test';
  const tag = createDarwinLogTag('opencode-landstrip');
  assert.match(tag, /^opencode-landstrip-[0-9a-f]{12}$/);

  const rawLines = [
    `Sandbox: cat(402) deny(1) file-read-data /workspace/test/secret.pem [${tag}]`,
    'Sandbox: cat(403) deny(1) file-read-data /workspace/test/ignored.pem [other-tag]',
  ].join('\n');
  assert.deepEqual(parseSeatbeltDenials(rawLines, { logTag: tag, cwd }), [
    {
      kind: 'filesystem',
      operation: 'read',
      path: canonicalizePath('/workspace/test/secret.pem', cwd),
      action: 'file-read-data',
    },
  ]);

  const queried = await querySeatbeltDenials(tag, {
    cwd,
    runLogShow: async () => rawLines,
  });
  assert.equal(queried.length, 1);
  assert.equal(queried[0].kind, 'filesystem');
  assert.equal(queried[0].operation, 'read');
});
