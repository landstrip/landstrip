// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) Landstrip Contributors

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFileSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync,
} from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';

const [mode, scratch] = process.argv.slice(2);
const {
  VERSION: version, ASSETS: assets = resolve('.git/releases', version ?? ''),
  CARGO = 'cargo', CURL = 'curl', GH = 'gh', GIT = 'git', TAR = 'tar',
} = process.env;
const repo = 'landstrip/landstrip';
const crates = [
  'landstrip-sandbox', 'landstrip-protocol', 'landstrip-linux',
  'landstrip-container', 'landstrip-machine', 'landstrip-macos',
  'landstrip-windows', 'landstrip',
];

function check(condition, message) {
  if (!condition) throw new Error(message);
}

// Do not echo command output: registry providers and remotes can include secrets.
function run(tool, ...args) {
  const result = spawnSync(tool, args, { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
  if (result.error) throw result.error;
  if (tool === GH && args[0] === 'release' && args[1] === 'view' &&
      result.status === 1 && result.stderr.trim() === 'release not found') return null;
  const action = args[0] === 'release' ? `release ${args[1]}` : args[0];
  const hint = action === 'owner' ? '; check crates.io access and Cargo credentials' : '';
  check(result.status === 0, `${tool} ${action} failed (${result.signal ?? result.status})${hint}`);
  return result.stdout.trimEnd();
}

function sha256(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

function checkout() {
  const head = run(GIT, 'rev-parse', 'HEAD');
  check(/^[0-9a-f]{40}$/.test(head), 'expected a full source commit ID');
  check(!run(GIT, '--no-optional-locks', 'status', '--porcelain', '--untracked-files=all'),
    'the release checkout must be clean');
  return head;
}

function stageAssets(dir, head) {
  check(isAbsolute(assets) && lstatSync(assets).isDirectory(), 'expected an absolute ASSETS directory');
  mkdirSync(dir);
  const sums = new Map();
  for (const os of ['darwin', 'linux', 'win32']) {
    for (const arch of ['arm64', 'x64']) {
      const suffix = os === 'linux' ? 'AppImage' : 'tar.gz';
      const file = `landstrip-${version}-${os}-${arch}.${suffix}`;
      for (const name of [file, `${file}.commit`, `${file}.sha256`]) {
        const source = join(assets, name);
        const stat = lstatSync(source);
        check(stat.isFile() && stat.size > 0, `invalid asset: ${name}`);
        copyFileSync(source, join(dir, name));
        sums.set(name, sha256(join(dir, name)));
      }
      check(readFileSync(join(dir, `${file}.commit`), 'utf8') === `${head}\n`,
        `wrong source commit for ${file}`);
      check(readFileSync(join(dir, `${file}.sha256`), 'utf8') === `${sums.get(file)}  ${file}\n`,
        `wrong SHA-256 receipt for ${file}`);
    }
  }
  const names = readdirSync(assets);
  check(names.length === sums.size && names.every(name => sums.has(name)),
    'expected exactly six native packages and both receipts for each in ASSETS');
  return sums;
}

function verifyTag(head, sums) {
  const ref = `refs/tags/${version}`;
  const object = run(GIT, 'rev-parse', '--verify', ref);
  run(GIT, 'verify-tag', object);
  const tag = run(GIT, 'cat-file', 'tag', object);
  check(tag.startsWith(`object ${head}\ntype commit\ntag ${version}\n`),
    `${ref} must tag HEAD directly under its own name`);
  const message = tag.slice(tag.indexOf('\n\n') + 2).split(/^-----BEGIN /m)[0];
  const lines = message.split('\n');
  const revisions = lines.filter(line => /^\s*landstrip:/.test(line));
  check(revisions.length === 1 && revisions[0] === `landstrip: ${head}`,
    `missing or ambiguous landstrip revision in ${ref}`);
  const signed = lines.filter(line => /^\s*[0-9a-f]{64}\s/i.test(line));
  const expected = [...sums.keys()].sort().map(name => `${sums.get(name)}  ${name}`);
  check(signed.join('\n') === expected.join('\n'), `asset manifest differs from ${ref}`);

  check(run(GIT, 'ls-remote', '--refs', 'origin', ref) === `${object}\t${ref}`,
    `origin does not have the same ${ref}`);
  // A verified object can still exist after the GitHub ref has moved.
  const github = JSON.parse(run(GH, 'api', `repos/${repo}/git/ref/tags/${version}`));
  check(github.ref === ref && github.object?.type === 'tag' && github.object.sha === object,
    `GitHub does not have the same ${ref}`);
  const remote = JSON.parse(run(GH, 'api', `repos/${repo}/git/tags/${object}`));
  check(remote.sha === object && remote.tag === version && remote.verification?.verified === true &&
    remote.object?.type === 'commit' && remote.object.sha === head, `GitHub has not verified ${ref}`);
}

function prepareCrates(work, head) {
  // Package together so dependencies resolve even before the first upload.
  run(CARGO, 'package', '--locked', '--workspace', '--registry', 'crates-io',
    '--no-verify', '--target-dir', work);
  const dir = join(work, 'package');
  const archives = readdirSync(dir).filter(name => name.endsWith('.crate'));
  check(archives.length === crates.length, 'unexpected workspace package count');
  const sums = new Map();
  for (const name of crates) {
    const id = `${name}-${version}`;
    check(archives.includes(`${id}.crate`), `expected workspace package ${id}`);
    const archive = join(dir, `${id}.crate`);
    const vcs = JSON.parse(run(TAR, '-xOzf', archive, `${id}/.cargo_vcs_info.json`));
    check(vcs.git?.sha1 === head && !vcs.git.dirty, `wrong packaged revision for ${name}`);
    sums.set(name, sha256(archive));
  }
  return sums;
}

function published(name, sum) {
  // All eight crates already have index entries. Neither a 404 nor malformed
  // index data is evidence that the requested version is available to publish.
  const index = run(CURL, '-q', '--fail', '--silent', '--show-error',
    `https://index.crates.io/la/nd/${name}`);
  const entries = index.split('\n').map(line => JSON.parse(line));
  check(entries.every(entry => entry.name === name && typeof entry.vers === 'string' &&
    /^[0-9a-f]{64}$/.test(entry.cksum) && typeof entry.yanked === 'boolean'),
    `invalid crates.io index for ${name}`);
  const matches = entries.filter(entry => entry.vers === version);
  if (!matches.length) return false;
  check(matches.length === 1 && matches[0].yanked === false && matches[0].cksum === sum,
    `crates.io has different or yanked content for ${name}@${version}`);
  return true;
}

function inspectRelease(work, sums) {
  const view = run(GH, 'release', 'view', version, '--json', 'tagName,isDraft,assets');
  if (view === null) return null;
  const release = JSON.parse(view);
  check(release.tagName === version && typeof release.isDraft === 'boolean' &&
    Array.isArray(release.assets), 'invalid GitHub release metadata');
  const missing = new Set(sums.keys());
  for (const { name } of release.assets) {
    check(missing.delete(name), 'unexpected or duplicate GitHub release asset');
  }
  if (release.assets.length) {
    const dir = mkdtempSync(join(work, 'download-'));
    run(GH, 'release', 'download', version, '--dir', dir);
    const names = readdirSync(dir);
    check(names.length === release.assets.length, 'release assets changed during download');
    for (const name of names) {
      check(sums.has(name) && !missing.has(name), 'unexpected downloaded asset');
      const file = join(dir, name);
      check(lstatSync(file).isFile() && sha256(file) === sums.get(name),
        `GitHub asset differs: ${name}`);
    }
  }
  check(release.isDraft || !missing.size, 'missing assets on a public release');
  return { draft: release.isDraft, missing: [...missing] };
}

function publish(work, dir, head, sums, pending) {
  let release = inspectRelease(work, sums);
  if (!release) {
    run(GH, 'release', 'create', version, '--draft', '--verify-tag', '--notes-from-tag',
      '--title', `landstrip ${version}`);
    release = inspectRelease(work, sums);
    check(release?.draft, 'expected a new GitHub draft');
  }
  if (!release.draft) {
    check(!pending.size, 'missing crates on a public release');
    return;
  }
  if (release.missing.length) {
    run(GH, 'release', 'upload', version, ...release.missing.map(name => join(dir, name)));
    release = inspectRelease(work, sums);
    check(release?.draft && !release.missing.length, 'incomplete GitHub draft after upload');
  }
  for (const [name, sum] of pending) {
    check(checkout() === head, 'HEAD changed during publication');
    console.log(`Publishing ${name}@${version}`);
    run(CARGO, 'publish', '--locked', '--registry', 'crates-io', '-p', name);
    check(published(name, sum), `${name}@${version} not yet visible on crates.io; retry later`);
  }
  if (pending.size) {
    release = inspectRelease(work, sums);
    check(release?.draft && !release.missing.length, 'GitHub draft changed during publication');
  }
  check(checkout() === head, 'HEAD changed during publication');
  verifyTag(head, sums);
  run(GH, 'release', 'edit', version, '--tag', version, '--draft=false', '--verify-tag');
  check(inspectRelease(work, sums)?.draft === false, 'expected a public native release');
}

function main() {
  check(mode === 'publish' || mode === 'publish-check', 'expected publish or publish-check');
  check(/^\d+\.\d+\.\d+$/.test(version), 'expected VERSION=X.Y.Z');
  process.env.GH_HOST = 'github.com';
  process.env.GH_REPO = repo;
  process.env.GH_NO_UPDATE_NOTIFIER = '1';
  process.env.GIT_NO_REPLACE_OBJECTS = '1';
  check(run(GIT, 'rev-parse', '--show-toplevel') === process.cwd(), 'run at the repository root');
  const work = resolve(scratch);
  const dir = join(work, 'assets');
  const head = checkout();
  const sums = stageAssets(dir, head);
  run(GH, '--version');
  if (mode === 'publish') verifyTag(head, sums);
  // Let Cargo resolve credentials, including configured credential providers.
  run(CARGO, 'owner', '--registry', 'crates-io', '--list', 'landstrip');
  const packages = prepareCrates(work, head);
  const pending = new Map([...packages].filter(([name, sum]) => !published(name, sum)));
  if (mode === 'publish') {
    publish(work, dir, head, sums, pending);
  } else {
    const release = inspectRelease(work, sums);
    check(!release || release.draft || !pending.size, 'missing crates on a public release');
  }
  console.log(`${mode}: landstrip ${version} (${head}) complete`);
}

try {
  main();
} catch (error) {
  const message = error instanceof SyntaxError ? 'invalid JSON from release tool' : error.message;
  console.error(`publish: ${message}`);
  process.exitCode = 1;
}
