import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

test(
  'Landstrip resolves literal and glob selectors and anchors denies under write roots',
  { skip: process.platform === 'win32' && 'Requires the Unix Landstrip npm executable' },
  async (t) => {
    const root = await mkdtemp(join(await realpath(tmpdir()), 'landstrip-policy-test-'));
    t.after(() => rm(root, { force: true, recursive: true }));
    const cwd = join(root, 'project');
    await mkdir(join(cwd, 'dist'), { recursive: true });
    const absolute = join(root, 'absolute.txt');
    const input = {
      filesystem: {
        denyRead: [
          'relative/file.txt',
          'glob/*.js',
          absolute,
          { literal: 'dir/[bracket]/file.txt' },
          { glob: 'nested/**/*.ts' },
        ],
        denyReadAlways: ['archive'],
        allowWrite: ['dist'],
        denyWrite: ['drafts'],
        denyWriteAlways: ['archive'],
      },
      network: { allowNetwork: false, httpProxyPort: 8080, socksProxyPort: 1080 },
    };
    const output = execFileSync(
      'landstrip',
      ['resolve', '--policy-root', cwd, '--policy-format', 'json', '-p', '-'],
      { cwd, encoding: 'utf8', input: JSON.stringify(input), timeout: 10_000 },
    );
    const { policy } = JSON.parse(output.replace(/\0$/, '')).parameters;
    const { readDenials, writeDenials } = policy;

    for (const path of [
      absolute,
      join(cwd, 'relative/file.txt'),
      join(cwd, 'dir/[bracket]/file.txt'),
    ]) {
      assert.ok(readDenials.roots.includes(path), path);
    }
    for (const pattern of ['glob/*.js', 'nested/**/*.ts']) {
      assert.ok(readDenials.patterns.includes(join(cwd, pattern)), pattern);
    }
    assert.ok(readDenials.alwaysRoots.includes(join(cwd, 'archive')));
    assert.ok(policy.writeRoots.includes(join(cwd, 'dist')));
    for (const base of [cwd, join(cwd, 'dist')]) {
      assert.ok(writeDenials.roots.includes(join(base, 'drafts')), base);
      assert.ok(writeDenials.alwaysRoots.includes(join(base, 'archive')), base);
    }
    assert.deepEqual(policy.networkAccess.connect_tcp_ports, [1080, 8080]);
  },
);
