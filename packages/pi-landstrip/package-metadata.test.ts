import { existsSync, readFileSync } from 'node:fs';

import { satisfies } from 'semver';
import { describe, expect, it } from 'vitest';

interface PackageJson {
  version: string;
  dependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  exports?: Record<string, string>;
  files?: string[];
  pi?: { extensions?: string[] };
}

interface PackageLock {
  version: string;
  packages: Record<string, PackageJson & { resolved?: string }>;
}

function readJson<T>(url: URL): T {
  return JSON.parse(readFileSync(url, 'utf8')) as T;
}

describe('package metadata', () => {
  it('matches the package lock and accepts the locked API version', () => {
    const extensionPackage = readJson<PackageJson>(new URL('./package.json', import.meta.url));
    const extensionLock = readJson<PackageLock>(new URL('./package-lock.json', import.meta.url));
    const lockedRoot = extensionLock.packages[''];
    const apiRange = extensionPackage.dependencies?.['@landstrip/landstrip-api'];
    const lockedApi = extensionLock.packages['node_modules/@landstrip/landstrip-api']!;

    expect(extensionLock.version).toBe(extensionPackage.version);
    expect(lockedRoot?.version).toBe(extensionPackage.version);
    expect(apiRange).toMatch(/\S/);
    expect(lockedRoot?.dependencies?.['@landstrip/landstrip-api']).toBe(apiRange);
    expect(satisfies(lockedApi.version, apiRange!)).toBe(true);
    expect(lockedApi.resolved?.endsWith(`-${lockedApi.version}.tgz`)).toBe(true);
  });

  it('uses host-provided Pi extension dependencies', () => {
    const extensionPackage = readJson<PackageJson>(new URL('./package.json', import.meta.url));

    expect(extensionPackage.dependencies?.['@earendil-works/pi-coding-agent']).toBeUndefined();
    expect(extensionPackage.dependencies?.['@earendil-works/pi-ai']).toBeUndefined();
    expect(extensionPackage.dependencies?.['@earendil-works/pi-tui']).toBeUndefined();
    expect(extensionPackage.peerDependencies).toMatchObject({
      '@earendil-works/pi-coding-agent': '>=0.82.0',
      '@earendil-works/pi-ai': '>=0.82.0',
      '@earendil-works/pi-tui': '*',
      typebox: '*',
    });
  });

  it('ships bundled extension entries', () => {
    const extensionPackage = readJson<PackageJson>(new URL('./package.json', import.meta.url));

    expect(extensionPackage.exports).toEqual({
      '.': './dist/index.ts',
      './api': './api.ts',
    });
    expect(extensionPackage.files).toContain('dist/');
    expect(extensionPackage.files).toContain('api.ts');
    expect(extensionPackage.pi?.extensions).toEqual(['./dist/index.ts']);
    expect(existsSync(new URL('./dist/index.ts', import.meta.url))).toBe(true);
    expect(existsSync(new URL('./dist/worker-auth-entry.js', import.meta.url))).toBe(true);
    expect(existsSync(new URL('./dist/worker-auth-entry.ts', import.meta.url))).toBe(false);
    expect(existsSync(new URL('./dist/sandbox.json', import.meta.url))).toBe(true);
  });
});
