// SPDX-License-Identifier: Apache-2.0
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const targets = [
  'darwin-arm64',
  'darwin-x64',
  'linux-x64',
  'linux-arm64',
  'win32-x64',
  'win32-arm64',
];
const packagePrefix = '@landstrip/landstrip';
const targetPackageName = (target) => `${packagePrefix}-${target}`;
const officialPackageNames = new Set([packagePrefix, ...targets.map(targetPackageName)]);

function target(platform, arch) {
  const key = `${platform}-${arch}`;
  if (!targets.includes(key)) {
    throw new Error(`Unsupported landstrip platform: ${platform} ${arch}`);
  }
  return key;
}

function packageName(platform = process.platform, arch = process.arch) {
  return targetPackageName(target(platform, arch));
}

function binaryPath(platform = process.platform, arch = process.arch) {
  const key = target(platform, arch);
  const name = targetPackageName(key);
  let manifest;

  try {
    manifest = require.resolve(`${name}/package.json`);
  } catch (error) {
    if (error.code !== 'MODULE_NOT_FOUND') throw error;
    throw new Error(
      `The landstrip binary package ${name} is not installed. ` +
        'Reinstall @landstrip/landstrip with its platform package.',
      { cause: error },
    );
  }

  const binary = key.startsWith('win32-') ? 'bin/landstrip.exe' : 'bin/landstrip';
  const resolved = path.join(path.dirname(manifest), binary);

  let filePath;
  let missing;
  try {
    if (fs.statSync(resolved).isFile()) filePath = fs.realpathSync.native(resolved);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    missing = error;
  }
  if (filePath === undefined) {
    const error = new Error(`landstrip binary not found at ${resolved}`, { cause: missing });
    if (missing !== undefined) error.code = missing.code;
    throw error;
  }
  let probe = path.dirname(filePath);
  while (true) {
    let owner;
    try {
      owner = JSON.parse(fs.readFileSync(path.join(probe, 'package.json'), 'utf8'));
    } catch (error) {
      if (error.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error;
    }
    if (
      owner !== null &&
      typeof owner === 'object' &&
      !Array.isArray(owner) &&
      officialPackageNames.has(owner.name)
    ) {
      return filePath;
    }
    const parent = path.dirname(probe);
    if (parent === probe) break;
    probe = parent;
  }
  throw new Error(
    `Refusing to use landstrip binary outside official @landstrip/landstrip packages: ${filePath}`,
  );
}

exports.binaryPath = binaryPath;
exports.packageName = packageName;
