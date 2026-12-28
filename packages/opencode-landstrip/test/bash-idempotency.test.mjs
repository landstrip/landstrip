import assert from 'node:assert/strict';
import { once } from 'node:events';
import {
  copyFile,
  cp,
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  symlink,
  writeFile,
} from 'node:fs/promises';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import test from 'node:test';

import { parse as parseShell } from 'shell-quote';

import { withOpenCode } from './open-code-client.mjs';

const shield = { darwin: 'seatbelt', linux: 'container' }[process.platform];
const unixOnly = {
  skip: shield
    ? false
    : 'Requires a Unix shell; Windows needs the OpenCode post-authorization launch hook',
};
const sandbox = {
  linux: { shields: ['container'] },
  macos: { shields: ['seatbelt'] },
  filesystem: { allowRead: ['.'], allowWrite: ['.'] },
  network: { allowNetwork: false },
};
const unshielded = { linux: { shields: [] }, macos: { shields: [] } };

async function externalPlugin(t) {
  const plugin = await mkdtemp(join(await realpath(tmpdir()), 'opencode-landstrip-package-'));
  t.after(() => rm(plugin, { recursive: true, force: true }));
  for (const file of ['package.json', 'index.ts', 'shared.ts', 'tui.ts', 'sandbox.json']) {
    await copyFile(new URL(`../${file}`, import.meta.url), join(plugin, file));
  }

  const require = createRequire(import.meta.url);
  const apiEntry = require.resolve('@landstrip/landstrip-api');
  const apiRequire = createRequire(apiEntry);
  const cliEntry = apiRequire.resolve('@landstrip/landstrip');
  const modules = join(plugin, 'node_modules');
  for (const [name, entry] of [
    ['@landstrip/landstrip-api', apiEntry],
    ['@landstrip/landstrip', cliEntry],
  ]) {
    const dest = join(modules, name);
    await mkdir(dest, { recursive: true });
    await copyFile(join(dirname(entry), '../package.json'), join(dest, 'package.json'));
    await cp(dirname(entry), join(dest, 'lib'), { recursive: true });
  }
  for (const [resolver, names] of [
    [require, ['semver', 'shell-quote']],
    [apiRequire, ['ipaddr.js', 'picomatch']],
  ]) {
    for (const name of names) {
      await symlink(dirname(resolver.resolve(`${name}/package.json`)), join(modules, name));
    }
  }

  const name = `@landstrip/landstrip-${process.platform}-${process.arch}`;
  const manifest = createRequire(cliEntry).resolve(`${name}/package.json`);
  const bin = join(modules, name, 'bin');
  await mkdir(bin, { recursive: true });
  await copyFile(manifest, join(bin, '../package.json'));

  // Both targets are copies of the genuine binary inside its own package.
  const entry = join(bin, 'landstrip');
  async function install(revision) {
    const target = join(bin, revision, 'landstrip');
    await mkdir(dirname(target));
    await copyFile(join(dirname(manifest), 'bin', 'landstrip'), target);
    await rm(entry, { force: true });
    await symlink(target, entry);
    return target;
  }
  return { plugin, entry, install };
}

function landstripArgs(job, command) {
  const args = parseShell(job.command);
  const binaries = args.filter((arg) => typeof arg === 'string' && basename(arg) === 'landstrip');
  assert.equal(binaries.length, 1, job.command);
  const run = args.slice(args.indexOf(binaries[0]) + 1);
  assert.equal(run[0], 'run');
  assert.deepEqual(run.slice(-4), ['--', job.shell, '-lc', command]);
  return run;
}

test(
  'OpenCode runs a failing command through Landstrip once and returns its output and exit',
  unixOnly,
  async (t) => {
    await withOpenCode(t, { sandbox }, async ({ cwd, shell }) => {
      const command = "printf 'attempt\\n' >> attempts; printf 'command stdout\\n'; exit 17";
      const job = await shell(command);
      assert.equal(job.exit, 17, job.output);
      assert.equal(job.output, 'command stdout\n');
      assert.equal(await readFile(join(cwd, 'attempts'), 'utf8'), 'attempt\n');
      const args = landstripArgs(job, command);
      assert.deepEqual(args.slice(1, 6), ['--shield', shield, '--policy-root', cwd, '-p']);
      assert.deepEqual(args.slice(7, 9), ['--monitor', 'fd:3']);
    });
  },
);

test(
  'OpenCode headless shells exit on protected file access without modifying the file',
  unixOnly,
  async (t) => {
    await withOpenCode(
      t,
      {
        sandbox: {
          ...sandbox,
          filesystem: { ...sandbox.filesystem, denyRead: ['protected'], denyWrite: ['protected'] },
        },
        launch: { supervision: { timeoutMs: 30_000 }, resources: { memory: '2G' } },
      },
      async ({ cwd, shell }) => {
        const path = 'protected/fixture.txt';
        const fixture = 'protected fixture contents\n';
        await mkdir(join(cwd, 'protected'));
        await writeFile(join(cwd, path), fixture);

        for (const command of [`cat ${path}`, `printf changed > ${path}`]) {
          const job = await shell(command);
          assert.ok(Number.isInteger(job.exit) && job.exit > 0, job.output);
          assert.match(
            job.output,
            /protected\/fixture\.txt: (Permission denied|Operation not permitted)/,
          );
          assert.ok(!job.output.includes(fixture));
          const args = landstripArgs(job, command);
          const launch = args[args.indexOf('--launch') + 1];
          assert.match(launch, /^json:/);
          assert.deepEqual(JSON.parse(launch.slice(5)), {
            supervision: { timeoutMs: 30_000 },
            resources: { memory: 2_147_483_648 },
          });
        }
        assert.equal(await readFile(join(cwd, path), 'utf8'), fixture);
      },
    );
  },
);

test(
  'OpenCode keeps the resolved binary and creates distinct jobs with shields disabled',
  unixOnly,
  async (t) => {
    const fixture = await externalPlugin(t);
    const original = await fixture.install('original');
    await withOpenCode(
      t,
      {
        plugin: fixture.plugin,
        sandbox: { ...unshielded, filesystem: { denyWriteAlways: ['protected.txt'] } },
      },
      async ({ cwd, shell }) => {
        const command = 'printf native > protected.txt; printf managed';
        const first = await shell(command);
        assert.equal(first.exit, 0, first.output);
        assert.equal(parseShell(first.command)[0], original);
        const replacement = await fixture.install('replacement');
        assert.equal(await realpath(fixture.entry), replacement);
        const jobs = await Promise.all([shell(command), shell(command)]);
        const ids = jobs.map((job) => {
          assert.equal(job.exit, 0, job.output);
          assert.equal(job.output, 'managed');
          assert.equal(parseShell(job.command)[0], original);
          const args = landstripArgs(job, command);
          assert.deepEqual(args.slice(1, -4), ['--job-id', args[2]]);
          assert.match(args[2], /^[0-9a-f]{32}$/);
          return args[2];
        });
        assert.notEqual(ids[0], ids[1]);
        assert.equal(await readFile(join(cwd, 'protected.txt'), 'utf8'), 'native');
      },
    );
  },
);

test(
  'OpenCode keeps a failed binary check in the same project after a package repair',
  unixOnly,
  async (t) => {
    const fixture = await externalPlugin(t);
    await withOpenCode(
      t,
      { plugin: fixture.plugin, sandbox: unshielded },
      async ({ cwd, shell, project, waitForLog }) => {
        const command = 'printf started > attempts';
        const diagnostic = `opencode-landstrip: landstrip binary not found at ${fixture.entry}`;
        const broken = { cause: { status: 500 } };
        await assert.rejects(() => shell(command), broken);
        await waitForLog(diagnostic);

        const installed = await fixture.install('repaired');
        assert.equal(await realpath(fixture.entry), installed);
        await assert.rejects(() => shell(command), broken);
        await assert.rejects(() => readFile(join(cwd, 'attempts')), { code: 'ENOENT' });

        const other = await project('after-repair');
        const job = await other.shell(command);
        assert.equal(job.exit, 0, job.output);
        assert.equal(parseShell(job.command)[0], installed);
        assert.equal(await readFile(join(other.cwd, 'attempts'), 'utf8'), 'started');
      },
    );
  },
);

test(
  'OpenCode shells reach an allowed loopback fixture through the Landstrip proxy',
  unixOnly,
  async (t) => {
    const requests = [];
    const upstream = createServer((req, res) => {
      requests.push(req.url);
      res.end('loopback fixture');
    });
    upstream.listen(0, '127.0.0.1');
    await once(upstream, 'listening');
    try {
      await withOpenCode(
        t,
        {
          sandbox: { ...sandbox, network: { allowNetwork: false, allowedDomains: ['127.0.0.1'] } },
        },
        async ({ shell }) => {
          const url = `http://127.0.0.1:${upstream.address().port}/fixture`;
          const command =
            `test -n "$http_proxy" && curl --fail --silent --show-error --max-time 4 --proxytunnel ` +
            `--proxy "$http_proxy" ${url}`;
          const job = await shell(command);
          assert.equal(job.exit, 0, job.output);
          assert.equal(job.output, 'loopback fixture');
          assert.deepEqual(requests, ['/fixture']);
        },
      );
    } finally {
      upstream.close();
      upstream.closeAllConnections();
      await once(upstream, 'close');
    }
  },
);
