import assert from 'node:assert/strict';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import test from 'node:test';

import { parse as parseShell } from 'shell-quote';

import { withOpenCode } from './open-code-client.mjs';

const unixOnly = {
  skip: !['darwin', 'linux'].includes(process.platform) && 'Requires the Unix OpenCode harness',
};
const shieldsOff = { linux: { shields: [] }, macos: { shields: [] } };

const invalidConfigs = [
  ['null config', null],
  ['string config', 'string'],
  ['number config', 42],
  ['resources belong in launch.json', { resources: { pids: 10 } }],
  ['non-boolean network.allowNetwork', { network: { allowNetwork: 'yes' } }],
  ['non-array filesystem.denyRead', { filesystem: { denyRead: 'notes' } }],
  ['non-string filesystem.denyRead entry', { filesystem: { denyRead: [123] } }],
  ['unrecognized shell.readAccess', { shell: { readAccess: 'invalid' } }],
  ['non-array linux.shields', { linux: { shields: 'container,machine' } }],
  ['duplicate linux.shields entry', { linux: { shields: ['container', 'container'] } }],
  ['unrecognized linux.shields entry', { linux: { shields: ['container', 'seatbelt'] } }],
  ['null linux.shields', { linux: { shields: null } }],
  ['incompatible windows.shields', { windows: { shields: ['appcontainer', 'restricted-user'] } }],
  ['unrecognized windows.appContainerMode', { windows: { appContainerMode: 'invalid' } }],
];

test('OpenCode rejects malformed sandbox config before starting the shell', unixOnly, async (t) => {
  await withOpenCode(t, { sandbox: {} }, async ({ cwd, shell }) => {
    const configDir = join(dirname(cwd), 'config', 'opencode');
    await mkdir(configDir, { recursive: true });
    await writeFile(join(configDir, 'sandbox.json'), JSON.stringify(shieldsOff));

    const path = join(cwd, '.opencode', 'sandbox.json');
    const marker = join(cwd, 'invalid-config-started');
    const baseline = await shell('printf ready');
    assert.equal(baseline.exit, 0, baseline.output);
    assert.equal(baseline.output, 'ready');

    for (const [description, invalid] of invalidConfigs) {
      await t.test(description, async () => {
        await writeFile(path, JSON.stringify(invalid));
        await assert.rejects(() => shell('printf started > invalid-config-started'), {
          cause: { status: 500 },
        });
        await assert.rejects(() => readFile(marker), { code: 'ENOENT' });
      });
    }

    await writeFile(path, JSON.stringify({ network: { allowNetwork: true } }));
    const recovered = await shell('printf repaired');
    assert.equal(recovered.exit, 0, recovered.output);
    assert.equal(recovered.output, 'repaired');
  });
});

test(
  'OpenCode accepts extra sandbox fields and replaces the default shields',
  unixOnly,
  async (t) => {
    const sandbox = {
      unknownField: true,
      shell: { readAccess: 'policy', unknown: true },
      network: { allowNetwork: false, allowedDomains: [], unknown: true },
      filesystem: { denyRead: ['drafts'], allowWrite: [], unknown: true },
      linux: { ...shieldsOff.linux, unknown: true },
      macos: { ...shieldsOff.macos, unknown: true },
      windows: { shields: ['restricted-user'], unknown: true },
    };
    await withOpenCode(t, { sandbox }, async ({ shell }) => {
      const job = await shell('printf managed');
      assert.equal(job.exit, 0, job.output);
      assert.equal(job.output, 'managed');
      const args = parseShell(job.command);
      assert.ok(args.includes('--job-id'), job.command);
      assert.ok(!args.includes('--shield'), job.command);
    });
  },
);
