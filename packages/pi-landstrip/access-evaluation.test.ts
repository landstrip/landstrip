import { describe, expect, it } from 'vitest';
import {
  matchPathSpecificity,
  matchesPathPattern,
  evaluateReadAccess,
  evaluateWriteAccess,
  evaluateDomainAccess,
  isDomainAllowed,
  isPathReadAllowed,
  shouldPromptForWrite,
  sessionScopeFor,
  writeGrantScopesFor,
  readGrantScopesFor,
} from '@landstrip/landstrip-api/shared';
import { homedir } from 'node:os';
import { join } from 'node:path';

describe('access evaluation helpers in pi-landstrip', () => {
  const cwd = '/workspace/project';

  it('evaluates read access tiers and specificity', () => {
    expect(
      evaluateReadAccess(
        '/workspace/project/secrets/key.pem',
        {
          allowRead: ['/workspace/project'],
          denyRead: [],
          denyReadAlways: ['/workspace/project/secrets'],
        },
        { baseDirectory: cwd },
      ),
    ).toBe('deny');

    expect(
      evaluateReadAccess(
        '/workspace/user/.cache/app/data',
        {
          allowRead: ['/workspace/user/.cache'],
          denyRead: ['/workspace/user'],
          denyReadAlways: [],
        },
        { baseDirectory: cwd },
      ),
    ).toBe('allow');

    expect(
      evaluateReadAccess(
        '/workspace/user/.cache/secret',
        {
          allowRead: ['/workspace/user'],
          denyRead: ['/workspace/user/.cache/secret'],
          denyReadAlways: [],
        },
        { baseDirectory: cwd },
      ),
    ).toBe('ask');
  });

  it('evaluates write access tiers', () => {
    const fs = {
      allowWrite: ['/workspace/project'],
      denyWrite: ['/workspace/project/node_modules', '**/*.pem'],
      denyWriteAlways: ['/workspace/project/.git'],
    };

    expect(evaluateWriteAccess('/workspace/project/.git/config', fs, { baseDirectory: cwd })).toBe(
      'deny',
    );
    expect(
      evaluateWriteAccess('/workspace/project/node_modules/pkg', fs, { baseDirectory: cwd }),
    ).toBe('ask');
    expect(
      evaluateWriteAccess('/workspace/project/node_modules/pkg', fs, {
        baseDirectory: cwd,
        allowWriteOverrides: ['/workspace/project/node_modules/pkg'],
      }),
    ).toBe('allow');
    expect(evaluateWriteAccess('/workspace/project/a.pem', fs, { baseDirectory: cwd })).toBe('ask');
    expect(
      evaluateWriteAccess('/workspace/project/a.pem', fs, {
        baseDirectory: cwd,
        allowWriteOverrides: ['/workspace/project/a.pem'],
      }),
    ).toBe('allow');
    expect(evaluateWriteAccess('/workspace/project/src/index.ts', fs, { baseDirectory: cwd })).toBe(
      'allow',
    );
    expect(evaluateWriteAccess('/etc/passwd', fs, { baseDirectory: cwd })).toBe('ask');
  });

  it('evaluates network access', () => {
    const net = {
      allowNetwork: false,
      allowedDomains: ['*.github.com', 'api.npmjs.org'],
      deniedDomains: ['secret.github.com'],
    };

    expect(evaluateDomainAccess('github.com', net)).toBe('allow');
    expect(evaluateDomainAccess('gist.github.com', net)).toBe('allow');
    expect(evaluateDomainAccess('secret.github.com', net)).toBe('deny');
    expect(evaluateDomainAccess('malicious.com', net)).toBe('ask');

    expect(isDomainAllowed('gist.github.com', net)).toBe(true);
    expect(isDomainAllowed('secret.github.com', net)).toBe(false);
  });

  it('evaluates path pattern matching and write prompt requirements', () => {
    expect(matchesPathPattern('/workspace/project/foo.ts', ['*.ts'], cwd)).toBe(true);
    expect(matchesPathPattern('/workspace/project/foo.py', ['*.ts'], cwd)).toBe(false);

    expect(
      matchPathSpecificity('/workspace/project/sub/file', ['/workspace/project/sub'], cwd),
    ).toBeGreaterThan(0);
    expect(matchPathSpecificity('/other/file', ['/workspace/project'], cwd)).toBe(-1);

    expect(isPathReadAllowed('/workspace/project/file', ['/workspace'], [], cwd)).toBe(true);
    expect(isPathReadAllowed('/workspace/project/file', [], ['/workspace'], cwd)).toBe(false);

    expect(shouldPromptForWrite('/workspace/project/file', [], [], cwd)).toBe(true);
    expect(shouldPromptForWrite('/workspace/project/file', ['/workspace'], [], cwd)).toBe(false);
    expect(
      shouldPromptForWrite('/workspace/project/a.pem', ['/workspace/project'], ['**/*.pem'], cwd),
    ).toBe(true);
    expect(
      shouldPromptForWrite(
        '/workspace/project/a.pem',
        ['/workspace/project', '/workspace/project/a.pem'],
        ['**/*.pem'],
        cwd,
      ),
    ).toBe(false);
  });

  it('calculates session scopes for project and XDG application trees', () => {
    const home = homedir();
    expect(sessionScopeFor('/workspace/project/src/index.ts', cwd)).toBe(cwd);
    expect(sessionScopeFor(join(home, '.cache', 'goosedump', 'certs', 'key.pem'), cwd)).toBe(
      join(home, '.cache', 'goosedump'),
    );
    expect(sessionScopeFor(join(home, '.config', 'goosedump', 'config.json'), cwd)).toBe(
      join(home, '.config', 'goosedump'),
    );
    expect(sessionScopeFor(join(home, '.local', 'share', 'myapp', 'state.db'), cwd)).toBe(
      join(home, '.local', 'share', 'myapp'),
    );
    expect(sessionScopeFor(join(home, '.cargo', 'bin', 'cargo'), cwd)).toBe(join(home, '.cargo'));
  });

  it('determines grant scopes with scoped glob carveouts', () => {
    const home = homedir();
    const certPath = join(home, '.cache', 'goosedump', 'certs', 'key.pem');
    const appScope = join(home, '.cache', 'goosedump');
    const denyPatterns = ['**/*.pem', '**/*.key'];

    const scopes = writeGrantScopesFor(certPath, [], denyPatterns, cwd, appScope);
    expect(scopes).toEqual([`${appScope}/**/*.pem`]);

    const readHomeScopes = readGrantScopesFor(certPath, [], ['/home'], cwd, appScope);
    expect(readHomeScopes).toEqual([appScope]);

    const readGlobScopes = readGrantScopesFor(certPath, ['/'], [`${home}/**/*.pem`], cwd, appScope);
    expect(readGlobScopes).toEqual([`${appScope}/**/*.pem`]);
  });
});
