import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';
import {
  deepMergeSandboxConfig,
  parseSandboxConfig,
  sandboxShields,
  type SandboxConfig as BaseSandboxConfig,
  type SandboxConfigFile,
} from '@landstrip/landstrip-api/shared';
import {
  buildLandstripRunArgs,
  formatSandboxPromptGuidelines,
  type SandboxConfig,
} from './index.ts';

describe('sandbox config in pi-landstrip', () => {
  it('parses bundled sandbox.json correctly', () => {
    const raw = JSON.parse(
      readFileSync(new URL('./sandbox.json', import.meta.url), 'utf8'),
    ) as unknown;
    const parsed = parseSandboxConfig(raw);

    expect(sandboxShields(parsed, 'macos')).toEqual(['seatbelt']);
    expect(parsed.shell?.readAccess).toBe('host');
    expect(parsed.network?.allowNetwork).toBe(false);
    expect(parsed.filesystem?.allowRead).toContain('.');
    expect(parsed.filesystem?.denyWrite).toContain('**/.env');
    expect(parsed.linux?.shields).toEqual(['container']);
    expect(parsed.windows?.appContainerMode).toBe('standard');
  });

  it('deep merges configuration overrides', () => {
    const base: BaseSandboxConfig = {
      shell: { readAccess: 'host' },
      network: {
        allowNetwork: false,
        allowLocalBinding: false,
        allowAllUnixSockets: false,
        allowUnixSockets: ['/tmp/sock1'],
        allowedDomains: ['example.com'],
        deniedDomains: [],
      },
      filesystem: {
        denyRead: ['/Users'],
        denyReadAlways: [],
        allowRead: ['.'],
        allowWrite: ['.'],
        denyWrite: ['**/.env'],
        denyWriteAlways: [],
      },
      linux: {
        shields: ['container'],
      },
      windows: {
        shields: ['appcontainer'],
        appContainerMode: 'standard',
        allowLoopback: false,
      },
    };

    const overrides: SandboxConfigFile = {
      network: {
        allowedDomains: ['api.example.com'],
      },
      filesystem: {
        denyWriteAlways: ['/etc/passwd'],
      },
      shell: {
        readAccess: 'policy',
      },
      linux: {
        shields: ['machine'],
      },
    };

    const merged = deepMergeSandboxConfig(base, overrides);
    expect(deepMergeSandboxConfig(merged, { linux: { shields: [] } }).linux?.shields).toEqual([]);
    expect(merged.shell?.readAccess).toBe('policy');
    expect(merged.network.allowedDomains).toEqual(['example.com', 'api.example.com']);
    expect(merged.filesystem.denyWriteAlways).toEqual(['/etc/passwd']);
    expect(merged.linux?.shields).toEqual(['machine']);
  });

  it('formats 3-line sandbox boundary prompt guidelines', () => {
    const baseConfig: SandboxConfig = {
      shell: { readAccess: 'host' },
      network: {
        allowNetwork: false,
        allowLocalBinding: false,
        allowAllUnixSockets: false,
        allowUnixSockets: [],
        allowedDomains: ['api.github.com'],
        deniedDomains: [],
      },
      filesystem: {
        denyRead: ['/home'],
        denyReadAlways: ['~/.ssh/id_ed25519'],
        allowRead: ['.'],
        allowWrite: ['.', '/dev/null'],
        denyWrite: ['**/.env'],
        denyWriteAlways: ['**/*.pem'],
      },
      linux: {
        shields: ['container'],
      },
      windows: {
        shields: ['appcontainer'],
        appContainerMode: 'standard',
        allowLoopback: false,
      },
    };

    const lines = formatSandboxPromptGuidelines(baseConfig, {
      allowWrite: ['/tmp/stage'],
      domains: ['registry.npmjs.org'],
    });
    expect(lines).toHaveLength(3);
    expect(lines[0]).toContain('pre-approved in ., /dev/null, /tmp/stage');
    expect(lines[0]).toContain('**/.env');
    expect(lines[0]).toContain('always denied for **/*.pem');
    expect(lines[1]).toContain('except ~/.ssh/id_ed25519');
    expect(lines[2]).toContain('api.github.com, registry.npmjs.org');

    const noShields: SandboxConfig = {
      ...baseConfig,
      linux: { shields: [] },
      windows: { ...baseConfig.windows, shields: [] },
      macos: {
        allowTrustd: false,
        allowMachLookup: [],
        allowAppleEvents: false,
        allowPty: false,
        shields: [],
      },
    };
    expect(formatSandboxPromptGuidelines(noShields)).toEqual([]);
  });

  it('builds landstrip run arguments with the selected platform shield', () => {
    expect(
      buildLandstripRunArgs('/tmp/policy.json', '/bin/sh', ['-c', 'true'], {
        monitorFd: 3,
        shields: sandboxShields({ linux: { shields: ['machine'] } }, 'linux'),
      }),
    ).toEqual([
      'run',
      '--shield',
      'machine',
      '-p',
      '/tmp/policy.json',
      '--monitor',
      'fd:3',
      '--',
      '/bin/sh',
      '-c',
      'true',
    ]);

    expect(
      buildLandstripRunArgs('/tmp/policy.json', '/bin/sh', ['-c', 'true'], {
        shields: ['machine', 'container'],
        inheritFd: 4,
        monitorFd: 3,
      }),
    ).toEqual([
      'run',
      '--shield',
      'machine',
      '--shield',
      'container',
      '-p',
      '/tmp/policy.json',
      '--inherit',
      '4',
      '--monitor',
      'fd:3',
      '--',
      '/bin/sh',
      '-c',
      'true',
    ]);

    expect(
      buildLandstripRunArgs('/tmp/policy.json', '/bin/sh', ['-c', 'true'], {
        shields: sandboxShields({ linux: { shields: ['machine'] } }, 'darwin'),
        monitorFd: 3,
      }),
    ).toEqual([
      'run',
      '--shield',
      'seatbelt',
      '-p',
      '/tmp/policy.json',
      '--monitor',
      'fd:3',
      '--',
      '/bin/sh',
      '-c',
      'true',
    ]);

    expect(buildLandstripRunArgs(undefined, '/bin/sh', ['-c', 'true'], { shields: [] })).toEqual([
      'run',
      '--',
      '/bin/sh',
      '-c',
      'true',
    ]);
    expect(
      buildLandstripRunArgs(undefined, '/bin/sh', [], { shields: ['container', 'machine'] }),
    ).toEqual(['run', '--shield', 'container', '--shield', 'machine', '--', '/bin/sh']);
  });
});
