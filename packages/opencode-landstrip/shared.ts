// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { binaryPath } from '@landstrip/landstrip-api';
import {
  deepMergeSandboxConfig,
  inspectPluginLaunch,
  isRecord,
  loadPluginLaunch,
  mergeArray,
  parseSandboxConfig,
  sandboxPlatform,
  writeSandboxConfigFile,
} from '@landstrip/landstrip-api/shared';
import type {
  SandboxConfig,
  SandboxConfigOverrides,
  ShieldSelection,
} from '@landstrip/landstrip-api/shared';
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from 'node:fs';
import { opendir } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { connect } from 'node:net';
import { fileURLToPath } from 'node:url';
import { dirname, isAbsolute, join } from 'node:path';
import { gte, parse } from 'semver';

const packageDir = dirname(fileURLToPath(import.meta.url));

export function normalizeOptions(
  options: unknown,
  onUnknownField?: (field: string) => void,
): SandboxConfigOverrides {
  if (!isRecord(options)) return {};
  if (options.config === undefined) return parseSandboxConfig(options, onUnknownField);
  if (!isRecord(options.config)) throw new Error('config must be an object');
  return parseSandboxConfig(options.config, onUnknownField);
}

export class SandboxConfigStore {
  private static template?: string;
  constructor(
    readonly baseDirectory: string,
    private readonly optionOverrides: SandboxConfigOverrides = {},
  ) {}

  static networkMode(
    config: SandboxConfig,
    shields: ShieldSelection,
  ): 'open' | 'blocked' | 'proxied' {
    if (!shields.length || config.network.allowNetwork) return 'open';
    return shields[0] === 'appcontainer' && !config.windows?.allowLoopback ? 'blocked' : 'proxied';
  }
  get globalPath(): string {
    const configHome = process.env.XDG_CONFIG_HOME;
    const configDirectory =
      configHome && isAbsolute(configHome) ? configHome : join(homedir(), '.config');
    return join(configDirectory, 'opencode', 'sandbox.json');
  }

  get projectPath(): string {
    return join(this.baseDirectory, '.opencode', 'sandbox.json');
  }

  private get launchPaths() {
    return [
      join(dirname(this.globalPath), 'launch.json'),
      join(dirname(this.projectPath), 'launch.json'),
    ] as const;
  }

  loadLaunch() {
    return loadPluginLaunch(...this.launchPaths);
  }

  inspectLaunch() {
    return inspectPluginLaunch(...this.launchPaths);
  }
  forDirectory(directory: string): SandboxConfigStore {
    return directory === this.baseDirectory
      ? this
      : new SandboxConfigStore(directory, this.optionOverrides);
  }

  private static read(configPath: string, ignored?: string[]) {
    try {
      const raw: SandboxConfigOverrides = existsSync(configPath)
        ? JSON.parse(readFileSync(configPath, 'utf-8'))
        : {};
      const config = parseSandboxConfig(
        raw,
        ignored ? (field) => ignored.push(`${configPath}: ${JSON.stringify(field)}`) : undefined,
      );
      return { raw, config };
    } catch (error) {
      throw new Error(
        `Could not load ${configPath}: ${error instanceof Error ? error.message : String(error)}`,
        { cause: error },
      );
    }
  }

  load(ignored?: string[]): SandboxConfig {
    const { globalPath, projectPath } = this;
    // Cache only the bundled source. Each load owns its mutable policy arrays.
    const template = (SandboxConfigStore.template ??= readFileSync(
      join(packageDir, 'sandbox.json'),
      'utf-8',
    ));

    if (!existsSync(globalPath)) {
      mkdirSync(dirname(globalPath), { recursive: true });
      try {
        writeFileSync(globalPath, template, { flag: 'wx' });
      } catch (error) {
        // Another instance may have created the file after the existence check.
        if (!isRecord(error) || error.code !== 'EEXIST') throw error;
      }
    }

    const templateConfig: SandboxConfig = JSON.parse(template);
    templateConfig.filesystem.denyWrite.push(globalPath, join(dirname(globalPath), 'launch.json'));
    const globalOverrides = SandboxConfigStore.read(globalPath, ignored).config;
    const baseConfig = deepMergeSandboxConfig(templateConfig, globalOverrides);

    return deepMergeSandboxConfig(
      deepMergeSandboxConfig(baseConfig, SandboxConfigStore.read(projectPath, ignored).config),
      this.optionOverrides,
    );
  }

  private static write(configPath: string, update: SandboxConfigOverrides): void {
    const next: Record<string, unknown> = { ...SandboxConfigStore.read(configPath).raw };
    for (const [key, value] of Object.entries(parseSandboxConfig(update))) {
      if (!isRecord(value)) {
        next[key] = value;
        continue;
      }

      const previous = next[key];
      const section: Record<string, unknown> = isRecord(previous) ? { ...previous } : {};
      for (const [field, fieldValue] of Object.entries(value)) {
        if (fieldValue === undefined) continue;
        const existing = section[field];
        section[field] =
          field !== 'shields' && Array.isArray(fieldValue)
            ? mergeArray(Array.isArray(existing) ? existing : [], fieldValue)
            : fieldValue;
      }
      next[key] = section;
    }

    writeSandboxConfigFile(configPath, next);
  }

  get shieldsManagedByOptions(): boolean {
    return this.optionOverrides[sandboxPlatform()]?.shields !== undefined;
  }

  target(): { scope: 'project' | 'global'; path: string } {
    const { globalPath, projectPath } = this;
    return SandboxConfigStore.read(projectPath).config[sandboxPlatform()]?.shields !== undefined
      ? { scope: 'project', path: projectPath }
      : { scope: 'global', path: globalPath };
  }

  setShields(shields: ShieldSelection): 'project' | 'global' {
    if (this.shieldsManagedByOptions) {
      throw new Error('Shields are managed by plugin options');
    }

    const target = this.target();
    SandboxConfigStore.write(target.path, parseSandboxConfig({ [sandboxPlatform()]: { shields } }));
    return target.scope;
  }

  persistGrant(scope: 'project' | 'global', update: SandboxConfigOverrides): void {
    SandboxConfigStore.write(scope === 'project' ? this.projectPath : this.globalPath, update);
  }

  errorWithPaths(message: string): Error {
    const { globalPath, projectPath } = this;
    return new Error(`${message}\n\nUpdate sandbox config in:\n  ${projectPath}\n  ${globalPath}`);
  }
}

const REQUIRED_LANDSTRIP_VERSION = '0.17.0';
const SUPPORTED_PLATFORMS = new Set<NodeJS.Platform>(['linux', 'darwin', 'win32']);

type LandstripCheck = { ok: true; version: string } | { ok: false; reason: string };

export function createLandstripCheck(): () => LandstripCheck {
  let cached: LandstripCheck | undefined;
  return () => (cached ??= checkLandstripInstallation());
}

function checkLandstripInstallation(): LandstripCheck {
  if (!SUPPORTED_PLATFORMS.has(process.platform)) {
    return {
      ok: false,
      reason: `landstrip sandboxing is not supported on ${process.platform}`,
    };
  }

  let version: string | null;
  try {
    const result = spawnSync(landstripBinaryPath(), ['--version'], { encoding: 'utf-8' });
    version = result.status === 0 ? result.stdout.trim() : null;
  } catch (error) {
    return { ok: false, reason: error instanceof Error ? error.message : String(error) };
  }

  if (!version) {
    return {
      ok: false,
      reason: 'landstrip was not found. Reinstall with: npm install @landstrip/landstrip-api',
    };
  }

  const parsedVersion = parse(
    version.startsWith('landstrip ') ? version.slice('landstrip '.length) : version,
  );
  // Include prereleases at the minimum release, matching the historical release-number gate.
  if (!parsedVersion || !gte(parsedVersion, `${REQUIRED_LANDSTRIP_VERSION}-0`)) {
    return {
      ok: false,
      reason: `landstrip ${REQUIRED_LANDSTRIP_VERSION} or newer is required; found: ${version}`,
    };
  }

  return { ok: true, version };
}

let _landstripBinaryPath: string | undefined;
let _landstripBinaryPathError: unknown;

export function landstripBinaryPath(): string {
  if (_landstripBinaryPath !== undefined) return _landstripBinaryPath;
  if (_landstripBinaryPathError !== undefined) throw _landstripBinaryPathError;

  try {
    _landstripBinaryPath = binaryPath();
    return _landstripBinaryPath;
  } catch (error) {
    _landstripBinaryPathError = error;
    throw error;
  }
}

export interface SessionAllowances {
  readPaths: Set<string>;
  writePaths: Set<string>;
  targets: Record<'bind' | 'connect', Set<string>>;
}

export function sessionAllowancesFor(
  sessions: Map<string, SessionAllowances>,
  sessionID: string,
): SessionAllowances {
  const existing = sessions.get(sessionID);
  if (existing) return existing;
  const created: SessionAllowances = {
    readPaths: new Set(),
    writePaths: new Set(),
    targets: { bind: new Set(), connect: new Set() },
  };
  sessions.set(sessionID, created);
  return created;
}

// Each Linux TUI listens on its own socket for each session it presents.
// A private parent directory protects the socket independently of the umask.
export class SessionMonitor {
  private readonly directory: string;
  private readonly prefix: string;

  constructor(project: string, sessionID: string) {
    const uid = process.getuid?.();
    if (uid === undefined) throw new Error('Session monitors require a Unix user ID');
    this.directory = join(process.env.XDG_RUNTIME_DIR || tmpdir(), `opencode-landstrip-${uid}`);
    mkdirSync(this.directory, { recursive: true, mode: 0o700 });
    const stat = lstatSync(this.directory);
    if (!stat.isDirectory() || stat.uid !== uid || (stat.mode & 0o077) !== 0) {
      throw new Error(`Not a private monitor directory: ${this.directory}`);
    }
    this.prefix =
      createHash('sha256')
        .update(realpathSync.native(project))
        .update('\0')
        .update(sessionID)
        .digest('hex')
        .slice(0, 24) + '-';
  }

  socketPath(): string {
    const path = join(this.directory, this.prefix + randomBytes(6).toString('hex'));
    if (!isAbsolute(path) || Buffer.byteLength(path) >= 108) {
      throw new Error(`Invalid Linux monitor socket path: ${path}`);
    }
    return path;
  }

  async find(): Promise<string | undefined> {
    for await (const entry of await opendir(this.directory)) {
      if (!entry.isSocket() || !entry.name.startsWith(this.prefix)) continue;
      const path = join(this.directory, entry.name);
      // A TUI that terminated unexpectedly may have left its socket behind.
      const live = await new Promise<boolean>((resolve) => {
        const socket = connect(path);
        const finish = (ok: boolean) => {
          socket.destroy();
          resolve(ok);
        };
        socket.setTimeout(250, () => finish(false));
        socket.once('connect', () => finish(true));
        socket.once('error', () => finish(false));
      });
      if (live) return path;
    }
  }
}
