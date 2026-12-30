import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import { satisfies } from 'semver';

function readJson(url) {
  return JSON.parse(readFileSync(url, 'utf8'));
}

test('package metadata matches the lockfile and OpenCode requirements', () => {
  const extensionPackage = readJson(new URL('../package.json', import.meta.url));
  const extensionLock = readJson(new URL('../package-lock.json', import.meta.url));
  const lockedRoot = extensionLock.packages[''];
  const apiRange = extensionPackage.dependencies?.['@landstrip/landstrip-api'];
  const lockedApi = extensionLock.packages['node_modules/@landstrip/landstrip-api'];

  assert.equal(extensionLock.version, extensionPackage.version);
  assert.equal(lockedRoot.version, extensionPackage.version);
  assert.match(apiRange, /\S/);
  assert.equal(lockedRoot.dependencies?.['@landstrip/landstrip-api'], apiRange);
  assert.ok(satisfies(lockedApi.version, apiRange));
  assert.ok(lockedApi.resolved?.endsWith(`-${lockedApi.version}.tgz`));

  assert.equal(extensionPackage.dependencies?.['@opentui/core'], '>=0.5.12');
  assert.equal(extensionPackage.devDependencies?.['@opentui/core'], undefined);
  assert.equal(extensionPackage.devDependencies?.['@opentui/keymap'], undefined);
  assert.equal(extensionPackage.engines?.opencode, '>=2.0.18');
  assert.equal(extensionPackage.peerDependencies?.['@opencode/plugin'], '^2.0.18');
  assert.equal(extensionPackage.devDependencies?.['@opencode/plugin'], '^2.0.18');
  assert.equal(lockedRoot.dependencies?.['@opentui/core'], '>=0.5.12');
  assert.equal(lockedRoot.devDependencies?.['@opentui/core'], undefined);
  assert.equal(lockedRoot.devDependencies?.['@opentui/keymap'], undefined);
  assert.equal(lockedRoot.peerDependencies?.['@opencode/plugin'], '^2.0.18');
  assert.equal(extensionLock.packages['node_modules/@opentui/core']?.dev, undefined);
  assert.equal(extensionLock.packages['node_modules/@opentui/keymap'], undefined);
});

test('registers the Sandbox pane without intercepting commands', () => {
  const tuiSource = readFileSync(new URL('../tui.ts', import.meta.url), 'utf8');
  const serverSource = readFileSync(new URL('../index.ts', import.meta.url), 'utf8');

  assert.match(tuiSource, /slash: \{ name: 'sandbox' \}/);
  assert.doesNotMatch(tuiSource, /slash: \{ name: 'landstrip' \}/);
  assert.doesNotMatch(tuiSource, /DialogConfirm|ui\.dialog/);
  assert.match(tuiSource, /render: \(\) => jsx\(LandstripPane/);
  assert.match(tuiSource, /position: 'absolute',[\s\S]*bottom: 0,[\s\S]*left: 0,[\s\S]*right: 0/);
  assert.match(tuiSource, /width: 22, children: label/);
  assert.match(tuiSource, /Run without shields\? Landstrip still manages commands\./);
  assert.doesNotMatch(serverSource, /'command\.execute\.before'/);
});
