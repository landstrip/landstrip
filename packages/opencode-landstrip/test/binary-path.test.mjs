import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  constants,
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test, { describe } from 'node:test';

const cliSource = new URL('../../landstrip-cli/', import.meta.url);
const cliManifestPath = new URL('package.json', cliSource);
const cliManifest = JSON.parse(readFileSync(cliManifestPath, 'utf8'));
const platformTarget = `${process.platform}-${process.arch}`;
const platformName = `${cliManifest.name}-${platformTarget}`;
const platformManifestPath = new URL(
  `../../../npm/${platformTarget}/package.json`,
  import.meta.url,
);
const platformSkip = existsSync(platformManifestPath)
  ? false
  : `No platform package for ${platformTarget}`;
const binaryName = process.platform === 'win32' ? 'landstrip.exe' : 'landstrip';

function cliFixture(t) {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), 'landstrip-cli-test-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const cliDir = join(root, 'node_modules', cliManifest.name);
  mkdirSync(cliDir, { recursive: true });
  copyFileSync(cliManifestPath, join(cliDir, 'package.json'));
  cpSync(new URL('bin/', cliSource), join(cliDir, 'bin'), { recursive: true });
  cpSync(new URL('lib/', cliSource), join(cliDir, 'lib'), { recursive: true });
  return {
    root,
    entry: join(cliDir, cliManifest.bin.landstrip),
    platformDir: join(cliDir, 'node_modules', platformName),
  };
}

function installPackage(directory, manifest = platformManifestPath) {
  mkdirSync(join(directory, 'bin'), { recursive: true });
  copyFileSync(manifest, join(directory, 'package.json'));
  return join(directory, 'bin', binaryName);
}

function copyNode(binary) {
  copyFileSync(process.execPath, binary, constants.COPYFILE_FICLONE);
  // Shared macOS Node builds can load libnode relative to the executable.
  if (process.platform === 'darwin') {
    const nodeLib = join(dirname(process.execPath), '..', 'lib');
    if (existsSync(nodeLib)) symlinkSync(nodeLib, join(dirname(binary), '..', 'lib'), 'dir');
  }
  return binary;
}

function linkBinary(t, target, binary) {
  try {
    symlinkSync(target, binary, 'file');
    return true;
  } catch (error) {
    if (process.platform !== 'win32' || !['EACCES', 'EPERM'].includes(error.code)) throw error;
    t.skip(`Cannot create a file symlink: ${error.code}`);
    return false;
  }
}

function runCli({ root, entry }) {
  const result = spawnSync(
    process.execPath,
    ['--no-global-search-paths', entry, '-p', 'process.execPath'],
    {
      cwd: root,
      encoding: 'utf8',
      env: { ...process.env, NODE_OPTIONS: '', NODE_PATH: '' },
      timeout: 10_000,
    },
  );
  assert.ifError(result.error);
  assert.equal(result.signal, null, result.stderr);
  return result;
}

function assertLaunch(fixture, binary) {
  const { status, stdout, stderr } = runCli(fixture);
  assert.equal(status, 0, stderr);
  assert.equal(stderr, '');
  assert.equal(stdout.trimEnd(), realpathSync.native(binary));
}

function failureDiagnostic(fixture) {
  const { status, stdout, stderr } = runCli(fixture);
  assert.equal(status, 1, stderr);
  assert.equal(stdout, '');
  return stderr.trimEnd();
}

describe('npm CLI binary resolution', { skip: platformSkip }, () => {
  test(`launches the official ${platformTarget} package`, (t) => {
    const fixture = cliFixture(t);
    const binary = copyNode(installPackage(fixture.platformDir));
    assertLaunch(fixture, binary);
  });

  test('launches from a symlinked official package', (t) => {
    const fixture = cliFixture(t);
    const directory = join(fixture.root, 'store', 'platform');
    const binary = copyNode(installPackage(directory));
    mkdirSync(dirname(fixture.platformDir), { recursive: true });
    symlinkSync(directory, fixture.platformDir, 'junction');
    assertLaunch(fixture, binary);
  });

  test('launches a binary symlink to another official package', (t) => {
    const fixture = cliFixture(t);
    const binary = installPackage(fixture.platformDir);
    const target = copyNode(installPackage(join(fixture.root, 'store', 'cli'), cliManifestPath));
    if (!linkBinary(t, target, binary)) return;
    assertLaunch(fixture, target);
  });

  for (const manifest of ['{"name":"@landstrip/landstrip-api"}', 'null', '{invalid JSON']) {
    test(`rejects foreign ownership with manifest ${manifest}`, (t) => {
      const fixture = cliFixture(t);
      const binary = installPackage(fixture.platformDir);
      const directory = join(fixture.root, 'foreign');
      const target = join(directory, 'bin', binaryName);
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, 'fixture binary');
      writeFileSync(join(directory, 'package.json'), manifest);
      if (!linkBinary(t, target, binary)) return;
      assert.equal(
        failureDiagnostic(fixture),
        `Refusing to use landstrip binary outside official @landstrip/landstrip packages: ${realpathSync.native(target)}`,
      );
    });
  }

  test('skips a malformed nested manifest before the official owner', (t) => {
    const fixture = cliFixture(t);
    const binary = copyNode(installPackage(fixture.platformDir));
    writeFileSync(join(dirname(binary), 'package.json'), '{invalid JSON');
    assertLaunch(fixture, binary);
  });

  test(
    'reports an ownership read error',
    { skip: process.platform === 'win32' && 'Requires POSIX file permissions' },
    (t) => {
      const fixture = cliFixture(t);
      const binary = installPackage(fixture.platformDir);
      writeFileSync(binary, 'fixture binary');
      const manifest = join(dirname(binary), 'package.json');
      writeFileSync(manifest, '{}', { mode: 0o000 });
      try {
        readFileSync(manifest);
        t.skip('Cannot make a fixture manifest unreadable for the current process');
        return;
      } catch (error) {
        assert.equal(error.code, 'EACCES');
      }
      const stderr = failureDiagnostic(fixture);
      assert.match(stderr, /^EACCES:.*\bopen\b/);
      assert.ok(stderr.includes(manifest), stderr);
    },
  );

  test('reports a missing platform package', (t) => {
    const fixture = cliFixture(t);
    assert.equal(
      failureDiagnostic(fixture),
      `The landstrip binary package ${platformName} is not installed. Reinstall @landstrip/landstrip with its platform package.`,
    );
  });

  test('reports a missing binary', (t) => {
    const fixture = cliFixture(t);
    const binary = installPackage(fixture.platformDir);
    assert.equal(failureDiagnostic(fixture), `landstrip binary not found at ${binary}`);
  });

  test('reports a directory in place of the binary', (t) => {
    const fixture = cliFixture(t);
    const binary = installPackage(fixture.platformDir);
    mkdirSync(binary);
    assert.equal(failureDiagnostic(fixture), `landstrip binary not found at ${binary}`);
  });
});
