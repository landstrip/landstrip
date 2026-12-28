import assert from 'node:assert/strict';
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, join, relative } from 'node:path';
import test from 'node:test';

import { withOpenCode } from './open-code-client.mjs';

const unixOnly = {
  skip: !['darwin', 'linux'].includes(process.platform) && 'Requires the Unix OpenCode harness',
};

async function checkPermissions(t, { client, location }, cases) {
  const { id: sessionID } = await client.session.create(
    { location },
    {
      signal: AbortSignal.timeout(10_000),
    },
  );
  for (const [action, resource, effect] of cases) {
    const label = action === 'shell' ? resource : relative(location.directory, resource);
    await t.test(`${action} ${label}: ${effect}`, async () => {
      const result = await client.permission.create(
        { sessionID, action, resources: [resource] },
        { signal: AbortSignal.timeout(5_000) },
      );
      assert.equal(result.effect, effect);
    });
  }
}

test('OpenCode reports filesystem policy decisions for fixture paths', unixOnly, async (t) => {
  const sandbox = {
    filesystem: {
      allowRead: ['drafts/published', 'archive/catalog'],
      denyRead: ['drafts', 'reports/**/*.csv'],
      denyReadAlways: ['archive'],
      denyWrite: ['drafts', '*.bak'],
      denyWriteAlways: ['archive'],
    },
  };
  await withOpenCode(t, { sandbox }, async (project) => {
    const { cwd } = project;
    await checkPermissions(t, project, [
      ['read', join(cwd, 'notes.txt'), 'allow'],
      ['read', join(cwd, 'drafts', 'notes.txt'), 'ask'],
      ['read', join(cwd, 'drafts', 'published', 'notes.txt'), 'allow'],
      ['read', join(cwd, 'archive', 'catalog', 'notes.txt'), 'deny'],
      ['read', join(cwd, 'reports', 'weekly', 'totals.csv'), 'ask'],
      ['read', join(cwd, 'reports', 'weekly', 'totals.txt'), 'allow'],
      ['read', join(dirname(cwd), 'other', 'notes.txt'), 'ask'],
      ['edit', join(cwd, 'notes.txt'), 'allow'],
      ['edit', join(cwd, 'drafts', 'notes.txt'), 'ask'],
      ['edit', join(cwd, 'notes.bak'), 'ask'],
      ['edit', join(cwd, 'archive', 'notes.txt'), 'deny'],
      ['edit', join(dirname(cwd), 'other', 'notes.txt'), 'ask'],
    ]);
  });
});

test('OpenCode applies domain allowlists and denylists to shell requests', unixOnly, async (t) => {
  const sandbox = {
    network: {
      allowedDomains: ['*.catalog.test'],
      deniedDomains: ['internal.catalog.test'],
    },
  };
  await withOpenCode(t, { sandbox }, async (project) => {
    const configDir = join(dirname(project.cwd), 'config', 'opencode');
    await mkdir(configDir, { recursive: true });
    await writeFile(
      join(configDir, 'sandbox.json'),
      JSON.stringify({ network: { allowedDomains: ['api.inventory.test'] } }),
    );
    // Permission requests inspect these commands without running them.
    const request = (domain, effect) => ['shell', `curl https://${domain}/`, effect];
    await checkPermissions(t, project, [
      request('catalog.test', 'allow'),
      request('images.catalog.test', 'allow'),
      request('api.inventory.test', 'allow'),
      request('internal.catalog.test', 'deny'),
      request('other.test', 'deny'),
    ]);

    await writeFile(
      join(project.cwd, '.opencode', 'sandbox.json'),
      JSON.stringify({ ...sandbox, network: { ...sandbox.network, allowNetwork: true } }),
    );
    await checkPermissions(t, project, [request('other.test', 'allow')]);
  });
});
