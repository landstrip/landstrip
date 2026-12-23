#!/usr/bin/env node
// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) Jarkko Sakkinen 2026

import fs from 'node:fs';

const [version, ...extensionDirs] = process.argv.slice(2);
if (!/^\d+\.\d+\.\d+$/.test(version ?? '') || extensionDirs.length === 0) {
  throw new Error(
    'usage: scripts/update-npm-integrity.mjs <version> <extension-dir>... < dist.jsonl',
  );
}

const cliPackageData = JSON.parse(fs.readFileSync('packages/landstrip-cli/package.json', 'utf8'));
const apiPackageData = JSON.parse(fs.readFileSync('packages/landstrip-api/package.json', 'utf8'));
const platformPackages = Object.keys(cliPackageData.optionalDependencies ?? {});
if (platformPackages.length !== 6) {
  throw new Error(`expected six platform packages, found ${platformPackages.length}`);
}
const packageNames = [...platformPackages, cliPackageData.name, apiPackageData.name];
const distributions = new Map();

for (const line of fs.readFileSync(0, 'utf8').trim().split('\n')) {
  const distribution = JSON.parse(line);
  if (distributions.has(distribution.spec)) {
    throw new Error(`duplicate distribution metadata for ${distribution.spec}`);
  }
  distributions.set(distribution.spec, distribution);
}

for (const packageName of packageNames) {
  const spec = `${packageName}@${version}`;
  const { tarball, integrity } = distributions.get(spec) ?? {};
  if (typeof tarball !== 'string' || !tarball || !integrity?.startsWith('sha512-')) {
    throw new Error(`missing or incomplete distribution metadata for ${spec}`);
  }
}

function updateLockedPackage(lock, packageName) {
  const lockedPackage = lock.packages[`node_modules/${packageName}`];
  if (!lockedPackage) {
    throw new Error(`package-lock.json does not contain ${packageName}`);
  }
  if (lockedPackage.link) {
    return;
  }
  if (lockedPackage.version !== version) {
    throw new Error(
      `${packageName} lock version ${lockedPackage.version} does not match ${version}`,
    );
  }

  const distribution = distributions.get(`${packageName}@${version}`);
  lockedPackage.resolved = distribution.tarball;
  lockedPackage.integrity = distribution.integrity;
}

function updateLock(lockPath, packageNamesToUpdate) {
  const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
  for (const packageName of packageNamesToUpdate) {
    updateLockedPackage(lock, packageName);
  }
  fs.writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`);
}

updateLock('package-lock.json', packageNames);
for (const extensionDir of extensionDirs) {
  updateLock(`${extensionDir}/package-lock.json`, packageNames);
}
