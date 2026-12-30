// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) Jarkko Sakkinen 2026

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const extensionDirs = process.argv.slice(2);
assert.ok(extensionDirs.length, 'expected at least one extension directory');

const apiPath = 'packages/landstrip-api/package.json';
const cliPath = 'packages/landstrip-cli/package.json';
const api = JSON.parse(readFileSync(apiPath, 'utf8'));
const cli = JSON.parse(readFileSync(cliPath, 'utf8'));
const { version } = api;

assert.equal(api.name, '@landstrip/landstrip-api', `${apiPath}: name`);
assert.equal(cli.name, '@landstrip/landstrip', `${cliPath}: name`);
assert.equal(cli.version, version, `${cliPath}: version must match ${apiPath}`);
assert.equal(cli.main, 'lib/index.js', `${cliPath}: main`);
assert.deepEqual(cli.bin, { landstrip: 'bin/landstrip.js' }, `${cliPath}: bin`);
assert.equal(api.dependencies?.[cli.name], version, `${apiPath}: ${cli.name}`);
assert.equal(api.bin, undefined, `${apiPath}: bin`);
assert.equal(api.optionalDependencies, undefined, `${apiPath}: optionalDependencies`);

const platforms = {};
for (const os of ['darwin', 'linux', 'win32']) {
  for (const arch of ['arm64', 'x64']) {
    platforms[`${cli.name}-${os}-${arch}`] = version;
  }
}
assert.deepEqual(cli.optionalDependencies, platforms, `${cliPath}: optionalDependencies`);

for (const dir of extensionDirs) {
  const manifestPath = `${dir}/package.json`;
  const lockPath = `${dir}/package-lock.json`;
  const extension = JSON.parse(readFileSync(manifestPath, 'utf8'));
  const { packages } = JSON.parse(readFileSync(lockPath, 'utf8'));
  assert.equal(extension.version, version, `${manifestPath}: version must match ${apiPath}`);
  assert.equal(extension.dependencies?.[api.name], `^${version}`, `${manifestPath}: ${api.name}`);

  for (const name of [api.name, cli.name, ...Object.keys(platforms)]) {
    const entry = packages[`node_modules/${name}`];
    assert.equal(entry?.version, version, `${lockPath}: ${name} version`);
    assert.ok(entry.resolved?.endsWith(`-${version}.tgz`), `${lockPath}: ${name} tarball`);
  }
  const lockedApi = packages[`node_modules/${api.name}`];
  const lockedCli = packages[`node_modules/${cli.name}`];
  assert.deepEqual(
    lockedApi.dependencies,
    api.dependencies,
    `${lockPath}: ${api.name} dependencies`,
  );
  assert.equal(lockedApi.bin, undefined, `${lockPath}: ${api.name} bin`);
  assert.equal(
    lockedApi.optionalDependencies,
    undefined,
    `${lockPath}: ${api.name} optionalDependencies`,
  );
  assert.deepEqual(
    lockedCli.optionalDependencies,
    platforms,
    `${lockPath}: ${cli.name} optionalDependencies`,
  );
}
