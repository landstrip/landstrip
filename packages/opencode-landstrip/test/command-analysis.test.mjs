import assert from 'node:assert/strict';
import { access, mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import test from 'node:test';

import { withOpenCode } from './open-code-client.mjs';

const unixOnly = { skip: process.platform !== 'darwin' && process.platform !== 'linux' };

test(
  'OpenCode rejects commands that name denied or unlisted loopback hosts',
  unixOnly,
  async (t) => {
    await withOpenCode(
      t,
      {
        sandbox: {
          network: {
            allowNetwork: false,
            allowedDomains: ['127.0.0.1', 'localhost'],
            deniedDomains: ['localhost'],
          },
        },
      },
      async ({ cwd, shell }) => {
        const allowed = 'http://127.0.0.1:8080/path';
        const sameHost = 'https://127.0.0.1:8080/other';
        const job = await shell(`printf '%s\\n' '${allowed}' '${sameHost}'`);
        assert.equal(job.exit, 0, job.output);
        assert.equal(job.output, `${allowed}\n${sameHost}\n`);

        const empty = await shell('');
        assert.equal(empty.exit, 0, empty.output);
        assert.equal(empty.output, '');

        // OpenCode 2.6.7 returns a generic error for a rejected shell launch.
        // A marker confirms the command was never started.
        for (const url of ['HTTPS://LOCALHOST:8080/blocked', 'http://127.0.0.2:8080/unlisted']) {
          await assert.rejects(() => shell(`printf '%s\\n' '${allowed}' '${url}' > started.txt`), {
            cause: { status: 500 },
          });
          await assert.rejects(() => access(join(cwd, 'started.txt')), { code: 'ENOENT' });
        }
      },
    );
  },
);

test(
  'OpenCode reports a Linux filesystem denial with the escaped path decoded',
  { skip: process.platform !== 'linux' },
  async (t) => {
    await withOpenCode(
      t,
      { sandbox: { filesystem: { denyRead: ['blocked'] } } },
      async ({ cwd, shell, waitForLog }) => {
        const path = 'blocked/back\\slash\nline.txt';
        const fixture = 'denied fixture contents';
        await mkdir(join(cwd, 'blocked'));
        await writeFile(join(cwd, path), fixture);

        const job = await shell(`cat './${path}'`);
        assert.ok(job.exit > 0, job.output);
        assert.ok(!job.output.includes(fixture));
        await waitForLog(`landstrip: filesystem read denied (${join(cwd, path)})`);
      },
    );
  },
);

for (const [violation, sandbox, options] of [
  [
    'invalidMachLookup',
    { macos: { allowMachLookup: [''] } },
    { skip: process.platform !== 'darwin' },
  ],
  ['globTooLong', { filesystem: { denyWrite: [`${'a'.repeat(4096)}*`] } }, unixOnly],
]) {
  test(`OpenCode reports the ${violation} policy failure`, options, async (t) => {
    await withOpenCode(t, { sandbox }, async ({ cwd, shell, waitForLog }) => {
      const path = join(cwd, 'started.txt');
      const job = await shell('printf started > ./started.txt');
      assert.ok(job.exit > 0, job.output);
      await assert.rejects(() => access(path), { code: 'ENOENT' });
      await waitForLog(`landstrip: io.github.landstrip.Sandbox.InvalidPolicy: ${violation}`);
      await waitForLog(`Sandbox blocked access to "${path}"`);
    });
  });
}

// The shell API exposes launch decisions, not the extracted domain or path
// lists (including deduplication and null inputs). Standalone jobs do not pass
// native stderr to the diagnostic parsers or Seatbelt log correlator.
// Monitor logs show decoded reports, not the exact fields, omitted values,
// frame boundaries or replies. Malformed monitor traffic, SandboxSetupFailed
// and selectorLimit are not induced by these shell fixtures.
