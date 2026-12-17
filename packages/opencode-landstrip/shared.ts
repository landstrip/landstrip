// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { binaryPath } from '@landstrip/landstrip-api';
import {
  deepMergeSandboxConfig,
  isRecord,
  mergeArray,
  parseSandboxConfig,
} from '@landstrip/landstrip-api/shared';
import type { SandboxConfig, SandboxConfigOverrides } from '@landstrip/landstrip-api/shared';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { connect } from 'node:net';
import { fileURLToPath } from 'node:url';
import { dirname, isAbsolute, join } from 'node:path';
import { gte, parse } from 'semver';

const packageDir = dirname(fileURLToPath(import.meta.url));

export function normalizeOptions(options: unknown): SandboxConfigOverrides {
  if (!isRecord(options)) return {};
  if (options.config === undefined) return parseSandboxConfig(options);
  if (!isRecord(options.config)) throw new Error('config must be an object');
  return parseSandboxConfig(options.config);
}

export class SandboxConfigStore {
  constructor(
    readonly baseDirectory: string,
    private readonly optionOverrides: SandboxConfigOverrides = {},
  ) {}

  get globalPath(): string {
    const configHome = process.env.XDG_CONFIG_HOME;
    const configDirectory =
      configHome && isAbsolute(configHome) ? configHome : join(homedir(), '.config');
    return join(configDirectory, 'opencode', 'sandbox.json');
  }

  get projectPath(): string {
    return join(this.baseDirectory, '.opencode', 'sandbox.json');
  }

  forDirectory(directory: string): SandboxConfigStore {
    return directory === this.baseDirectory
      ? this
      : new SandboxConfigStore(directory, this.optionOverrides);
  }

  private static read(configPath: string): SandboxConfigOverrides {
    if (!existsSync(configPath)) return {};

    try {
      return parseSandboxConfig(JSON.parse(readFileSync(configPath, 'utf-8')));
    } catch (error) {
      throw new Error(
        `Could not load ${configPath}: ${error instanceof Error ? error.message : String(error)}`,
        { cause: error },
      );
    }
  }

  load(): SandboxConfig {
    const { globalPath, projectPath } = this;
    const templatePath = join(packageDir, 'sandbox.json');

    if (!existsSync(globalPath)) {
      mkdirSync(dirname(globalPath), { recursive: true });
      writeFileSync(globalPath, readFileSync(templatePath, 'utf-8'), 'utf-8');
    }

    const templateConfig: SandboxConfig = JSON.parse(readFileSync(templatePath, 'utf-8'));
    templateConfig.filesystem.denyWrite.push(globalPath);
    const globalOverrides = SandboxConfigStore.read(globalPath);
    const baseConfig = deepMergeSandboxConfig(templateConfig, globalOverrides);

    return deepMergeSandboxConfig(
      deepMergeSandboxConfig(baseConfig, SandboxConfigStore.read(projectPath)),
      this.optionOverrides,
    );
  }

  private static write(configPath: string, update: SandboxConfigOverrides): void {
    const next: Record<string, unknown> = { ...SandboxConfigStore.read(configPath) };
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
        section[field] = Array.isArray(fieldValue)
          ? mergeArray(Array.isArray(existing) ? existing : [], fieldValue)
          : fieldValue;
      }
      next[key] = section;
    }

    mkdirSync(dirname(configPath), { recursive: true });
    writeFileSync(configPath, JSON.stringify(next, null, 2) + '\n');
  }

  // Toggle where enabled already lives, falling back to the global config.
  target(): { scope: 'project' | 'global'; path: string } {
    const { globalPath, projectPath } = this;
    return SandboxConfigStore.read(projectPath).enabled !== undefined
      ? { scope: 'project', path: projectPath }
      : { scope: 'global', path: globalPath };
  }

  setEnabled(enabled: boolean): 'project' | 'global' {
    if (this.optionOverrides.enabled !== undefined) {
      throw new Error('Sandbox state is managed by plugin options');
    }

    const target = this.target();
    SandboxConfigStore.write(target.path, { enabled });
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

export interface MonitorSessionHello {
  sessionID: string;
}

export interface SessionAllowances {
  readPaths: Set<string>;
  writePaths: Set<string>;
  targets: Record<'bind' | 'connect', Set<string>>;
}

export function monitorSessionHello(sessionID: string): string {
  if (!sessionID.trim()) throw new TypeError('OpenCode session ID must not be empty');
  return JSON.stringify({
    method: 'io.github.landstrip.OpenCode.Attach',
    oneway: true,
    parameters: { sessionID },
  });
}

export function decodeMonitorSessionHello(call: unknown): MonitorSessionHello | null {
  if (
    !isRecord(call) ||
    call.method !== 'io.github.landstrip.OpenCode.Attach' ||
    call.oneway !== true ||
    !isRecord(call.parameters) ||
    typeof call.parameters.sessionID !== 'string' ||
    !call.parameters.sessionID.trim()
  )
    return null;
  return { sessionID: call.parameters.sessionID };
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

export function rootSessionIDFor(
  sourceSessionID: string,
  session: (sessionID: string) => { parentID?: string } | undefined,
): string | undefined {
  let current = sourceSessionID;
  const seen = new Set<string>();
  while (!seen.has(current)) {
    seen.add(current);
    const value = session(current);
    if (!value) return undefined;
    if (!value.parentID) return current;
    current = value.parentID;
  }
  return undefined;
}

export function nextSandboxPermissionIndex<T extends { sessionID: string }>(
  queue: readonly T[],
  routeSessionID: string,
  blocked: (entry: T) => boolean,
): number {
  return queue.findIndex((entry) => entry.sessionID === routeSessionID && !blocked(entry));
}

export function shouldRenderSandboxPermission(
  requestSessionID: string,
  routeSessionID: string,
  hostPromptActive: boolean,
): boolean {
  return requestSessionID === routeSessionID && !hostPromptActive;
}

// The TUI publishes its query-response port for the server plugin to discover.
// Hashing the directory realpath keeps different projects from colliding.
export class MonitorPortDiscovery {
  private published?: { path: string; contents: string };

  constructor(private readonly baseDirectory: string) {}

  get filePath(): string {
    const base = process.env.XDG_RUNTIME_DIR || tmpdir();
    let key = this.baseDirectory;
    try {
      key = realpathSync.native(this.baseDirectory);
    } catch {
      // Directory not resolvable — hash the raw path instead.
    }
    const hash = createHash('sha256').update(key).digest('hex').slice(0, 16);
    return join(base, 'opencode-landstrip', `port-${hash}.json`);
  }

  publish(port: number): void {
    const path = this.filePath;
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    const contents = JSON.stringify({ port, pid: process.pid, ts: Date.now() }) + '\n';
    writeFileSync(path, contents);
    this.published = { path, contents };
  }

  remove(): void {
    if (!this.published) return;
    const { path, contents } = this.published;
    // Another TUI for this directory may have published a newer endpoint.
    if (existsSync(path) && readFileSync(path, 'utf-8') === contents) rmSync(path, { force: true });
    delete this.published;
  }

  // A recorded writer pid that no longer exists marks the file stale.
  readPort(): number | null {
    const path = this.filePath;
    if (!existsSync(path)) return null;

    try {
      const data: unknown = JSON.parse(readFileSync(path, 'utf-8'));
      if (!isRecord(data)) return null;

      const port = typeof data.port === 'number' ? data.port : NaN;
      if (!Number.isInteger(port) || port <= 0 || port > 65535) return null;

      if (typeof data.pid === 'number') {
        try {
          process.kill(data.pid, 0);
        } catch (error) {
          // ESRCH: the writer is gone. EPERM: alive but owned by another user.
          if ((error as NodeJS.ErrnoException).code === 'ESRCH') return null;
        }
      }

      return port;
    } catch {
      return null;
    }
  }

  async connectablePort(): Promise<number | null> {
    const port = this.readPort();
    if (port === null) return null;

    return new Promise((resolve) => {
      const socket = connect({ host: '127.0.0.1', port });
      let settled = false;
      let timer: NodeJS.Timeout;
      const finish = (ok: boolean): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        socket.destroy();
        resolve(ok ? port : null);
      };
      timer = setTimeout(() => finish(false), 250);

      socket.once('connect', () => finish(true));
      socket.once('error', () => finish(false));
    });
  }
}
