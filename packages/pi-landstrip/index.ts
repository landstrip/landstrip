// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { execFileSync, type StdioOptions } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  opendirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { type Socket as NetSocket } from 'node:net';
import { createMonitorPair, MonitorPipe } from '@landstrip/landstrip-api/monitor';
import { type ManagedJob, runJob } from '@landstrip/landstrip-api/jobs';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, parse, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { quote as quoteShell } from 'shell-quote';

import type {
  BashToolDetails,
  ExtensionAPI,
  ExtensionContext,
} from '@earendil-works/pi-coding-agent';

import {
  type BashOperations,
  createBashToolDefinition,
  getShellConfig,
  SettingsManager,
  type ToolDefinition,
  withFileMutationQueue,
} from '@earendil-works/pi-coding-agent';
import {
  binaryPath,
  type Verdict,
  type MonitorEvent,
  type LandstripPolicy,
  type Launch,
  type SandboxConfig as BaseSandboxConfig,
  type SandboxConfigFile,
  type SandboxFilesystemConfig,
  type SandboxLinuxConfig,
  type SandboxNetworkConfig,
  type SandboxShellConfig,
  type SandboxWindowsConfig,
  type ShellReadAccess,
  type ShieldSelection,
} from '@landstrip/landstrip-api';
import {
  buildLandstripPolicy as assembleLandstripPolicy,
  allowsAllDomains,
  attachMonitor,
  type Question,
  deepMergeSandboxConfig as deepMerge,
  domainMatchesAny,
  evaluateDomainAccess,
  evaluateWriteAccess,
  formatMonitorEvent,
  isFilesystemDenial,
  isPathReadAllowed,
  isRecord,
  loadPluginLaunch,
  matchesPathPattern,
  matchesWriteDenyPattern,
  mergeArray,
  parseSandboxConfig,
  readSandboxConfigFile,
  restrictedUserProxyPortRange,
  sandboxPlatform,
  sandboxShields,
  canonicalizeGlobPattern,
  canonicalizePath,
  createDarwinLogTag,
  expandPath,
  findReportedSeatbeltDenial,
  globMagicIndex,
  globToRegExp,
  hasGlobMagic,
  networkMode as sandboxNetworkMode,
  normalizePathSeparators,
  parseSeatbeltDenials,
  pathUnderDirectory,
  querySeatbeltDenials,
  type SeatbeltDenial,
  serializeMonitorEvent,
  writeLandstripPolicyFile,
  writeSandboxConfigFile,
  shouldPromptForWrite,
  writeGrantScopesFor,
  readGrantScopesFor,
  normalizeBlockedPath,
  extractNativeDeniedPath,
  extractNativeWriteDeniedPath,
} from '@landstrip/landstrip-api/shared';
import {
  createProxyCredentials,
  createProxyEnvironment,
  startFilterProxy,
} from '@landstrip/landstrip-api/proxy';

export interface SandboxConfig extends BaseSandboxConfig {
  shell: SandboxShellConfig;
  linux: SandboxLinuxConfig;
  windows: SandboxWindowsConfig;
}
import {
  type LandstripContextV3,
  type LandstripEvent,
  type LandstripPermissionAskDecision,
  type LandstripPermissionAskProvider,
  type LandstripPermissionAskRequest,
  type LandstripPreparedProcess,
  type LandstripProcessOptions,
  type LandstripSandboxState,
  type LandstripShellInvocation,
  type LandstripShellPrepareOptions,
  type LandstripShellProvider,
  type LandstripWorkerExtension,
  LANDSTRIP_RUNTIME_VERSION,
  type PiLandstripRuntimeV3,
  publishLandstripRuntime,
} from './api.ts';
import type { RpcSpawn } from './rpc-process.ts';
import { WORKER_AUTH_FD } from './worker-auth-channel.ts';
import { rustWorkerReadPaths } from './worker-resources.ts';
import {
  type BackgroundBashDetails,
  BackgroundBashSchema,
  registerSubagents,
  registerSubagentWorker,
  type SubagentRuntime,
  workerConfigFromEnvironment,
} from './subagents.ts';
import { Type, type Static } from 'typebox';
import { getPiConfigPaths, isProjectTrusted } from './config.ts';
import { type GrantChoice, PermissionPanel } from './permission-panel.ts';
import {
  DiagnosticTail,
  DIAGNOSTIC_LIMIT_BYTES,
  formatError,
  PermissionPromptCoordinator,
} from './util.ts';
import { Text } from '@earendil-works/pi-tui';

export const LandstripBashSchema = Type.Object({
  command: Type.String({ description: 'Shell command to execute' }),
  timeout: Type.Optional(Type.Number({ description: 'Timeout in seconds, capped by launch.json' })),
  background: Type.Optional(
    Type.Boolean({
      description:
        'Run command asynchronously in the background and return a task ID immediately; completion automatically triggers a follow-up turn',
    }),
  ),
  name: Type.Optional(
    Type.String({
      description: 'Concise label for the background command execution',
    }),
  ),
});
export type LandstripBashInput = Static<typeof LandstripBashSchema>;

export type LandstripBashTool = ToolDefinition<
  typeof LandstripBashSchema,
  BashToolDetails | BackgroundBashDetails | undefined
>;

export type SandboxConfigScope = 'global' | 'project';

export type PolicyAudience = 'shell' | 'worker';

export function enforcesShellReadPolicy(
  shellReadAccess: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  return shellReadAccess !== 'host' || platform === 'win32';
}

export function resolveProcessReadPolicy(
  audience: PolicyAudience,
  shellReadAccess: ShellReadAccess,
  denyRead: string[],
  allowRead: string[],
  platform: NodeJS.Platform = process.platform,
): Pick<SandboxFilesystemConfig, 'denyRead' | 'allowRead'> {
  if (audience === 'shell' && !enforcesShellReadPolicy(shellReadAccess, platform)) {
    return { denyRead: [], allowRead: [] };
  }
  return { denyRead, allowRead };
}

const RESOLVER_SOCKET = '/private/var/run/mDNSResponder';
const RESOLVER_NOTICE =
  'Seatbelt blocks native hostname lookups, including .local. Even hosts approved for the proxy can appear unknown.';

function blocksNativeLookups(
  network: SandboxNetworkConfig,
  sockets: readonly string[],
  cwd: string,
): boolean {
  return (
    process.platform === 'darwin' &&
    !network.allowNetwork &&
    !network.allowAllUnixSockets &&
    !matchesPathPattern(RESOLVER_SOCKET, sockets, cwd)
  );
}

export function formatSandboxPromptGuidelines(
  config: SandboxConfig,
  session?: {
    allowWrite?: readonly string[];
    allowRead?: readonly string[];
    domains?: readonly string[];
    effectiveUnixSockets?: readonly string[];
    cwd?: string;
    interactive?: boolean;
  },
): string[] {
  if (sandboxShields(config).length === 0) return [];
  const interactive = session?.interactive ?? true;
  const writeRoots = mergeArray(
    config.filesystem.allowWrite,
    session?.allowWrite ? [...session.allowWrite] : undefined,
  );
  const softDenyWrites = config.filesystem.denyWrite;
  const hardDenyWrites = config.filesystem.denyWriteAlways;
  const denyWrites = mergeArray(softDenyWrites, hardDenyWrites);
  const writePromptTargets =
    softDenyWrites.length > 0 ? `other paths and ${softDenyWrites.join(', ')}` : 'other paths';
  const writeLine = interactive
    ? `Sandbox filesystem writes: pre-approved in ${writeRoots.length > 0 ? writeRoots.join(', ') : '(none)'}; ${writePromptTargets} may require approval. A failed shell command may need to be rerun from the start${hardDenyWrites.length > 0 ? `; always denied for ${hardDenyWrites.join(', ')}` : ''}.`
    : `Sandbox filesystem writes: allowed only in ${writeRoots.length > 0 ? writeRoots.join(', ') : '(none)'}${denyWrites.length > 0 ? `; denied for ${denyWrites.join(', ')}` : ''}.`;

  const enforceReads = enforcesShellReadPolicy(config.shell.readAccess);
  const allowReads = mergeArray(
    config.filesystem.allowRead,
    session?.allowRead ? [...session.allowRead] : undefined,
  );
  const softDenyReads = config.filesystem.denyRead;
  const hardDenyReads = config.filesystem.denyReadAlways;
  const denyReads = enforceReads ? mergeArray(softDenyReads, hardDenyReads) : hardDenyReads;
  let readLine: string;
  if (!enforceReads) {
    readLine = `Sandbox filesystem reads: host-readable${hardDenyReads.length > 0 ? ` except ${hardDenyReads.join(', ')}` : ''}.`;
  } else if (interactive) {
    const readPromptTargets =
      softDenyReads.length > 0 ? `other paths and ${softDenyReads.join(', ')}` : 'other paths';
    readLine = `Sandbox filesystem reads: pre-approved in ${allowReads.length > 0 ? allowReads.join(', ') : '(none)'}; ${readPromptTargets} prompt the user for approval when accessed${hardDenyReads.length > 0 ? `; always denied for ${hardDenyReads.join(', ')}` : ''}.`;
  } else {
    readLine = `Sandbox filesystem reads: allowed only in ${allowReads.length > 0 ? allowReads.join(', ') : '(none)'}${denyReads.length > 0 ? `; denied for ${denyReads.join(', ')}` : ''}.`;
  }

  const deniedDomains = config.network.deniedDomains;
  const domains = mergeArray(
    config.network.allowedDomains,
    session?.domains ? [...session.domains] : undefined,
  ).filter((domain) => !domainMatchesAny(domain, deniedDomains));
  let networkLine: string;
  if (config.network.allowNetwork) {
    networkLine = 'Sandbox network: unrestricted.';
  } else if (allowsAllDomains(domains)) {
    networkLine = `Sandbox network: proxied (all non-denied domains allowed${deniedDomains.length > 0 ? `; denied: ${deniedDomains.join(', ')}` : ''}).`;
  } else if (interactive) {
    networkLine =
      domains.length > 0
        ? `Sandbox network: proxied; pre-approved domains: ${domains.join(', ')}; other domains prompt the user for approval${deniedDomains.length > 0 ? `; denied: ${deniedDomains.join(', ')}` : ''}.`
        : `Sandbox network: proxied; outbound domains prompt the user for approval${deniedDomains.length > 0 ? `; denied: ${deniedDomains.join(', ')}` : ''}.`;
  } else if (domains.length > 0) {
    networkLine = `Sandbox network: default-deny via proxy; allowed domains: ${domains.join(', ')}${deniedDomains.length > 0 ? `; denied: ${deniedDomains.join(', ')}` : ''}.`;
  } else {
    networkLine = 'Sandbox network: blocked by default (no allowed domains configured).';
  }

  if (
    process.platform !== 'win32' &&
    !config.network.allowNetwork &&
    config.network.allowLocalBinding
  ) {
    networkLine += ' Local TCP and UDP binds and connections are allowed.';
  }
  if (
    blocksNativeLookups(
      config.network,
      session?.effectiveUnixSockets ?? config.network.allowUnixSockets,
      session?.cwd ?? process.cwd(),
    )
  ) {
    networkLine += ` ${RESOLVER_NOTICE}`;
  }
  return [writeLine, readLine, networkLine];
}

export function buildLandstripRunArgs(
  policyPath: string | undefined,
  command: string,
  args: readonly string[],
  options: {
    shields: ShieldSelection;
    inheritFd?: number;
    monitorFd?: number;
    monitorPipe?: MonitorPipe;
  },
): string[] {
  const runArgs = ['run', ...options.shields.flatMap((name) => ['--shield', name])];
  if (policyPath !== undefined) runArgs.push('-p', policyPath);
  if (options.inheritFd !== undefined) runArgs.push('--inherit', String(options.inheritFd));
  if (options.monitorFd !== undefined) runArgs.push('--monitor', `fd:${options.monitorFd}`);
  if (options.monitorPipe !== undefined) runArgs.push('--monitor', options.monitorPipe.endpoint);
  runArgs.push('--', command, ...args);
  return runArgs;
}

export { parseSeatbeltDenials };

interface ShellOutcome {
  readonly exitCode: number | null;
  readonly stderr: string;
  readonly blocked: Partial<Record<'read' | 'write', string>>;
  readonly seatbeltDenials: readonly SeatbeltDenial[];
  readonly rejected: boolean;
}

interface ShellOptions {
  promptOnBlock?: boolean;
  permissionPromptLabel?: string;
  onErrorFd?: (chunk: Buffer) => void;
  onMonitorMessages?: (messages: string) => void;
}

interface ExecutionAllowances {
  readonly permissionPromptLabel?: string;
  readonly darwinLogTag?: string;
  // Bootstrap grants must not silently override configured read denials.
  explicitDenyRead?: {
    patterns: string[];
    globRoots: Map<string, string[]>;
    approvedPaths: string[];
  };
  readonly protectedPaths?: string[];
  readonly domains: string[];
  readonly readPaths: string[];
  readonly writePaths: string[];
  readonly targetVerdicts: Map<string, Verdict>;
}

// Grace period after the child exits for its stdio to drain before we stop
// waiting, as Pi does, so a background process cannot keep the tool open.
const EXIT_STDIO_GRACE_MS = 100;

type NotificationLevel = Parameters<ExtensionContext['ui']['notify']>[1];

type LoadedSandboxConfig = SandboxConfig & {
  explicitDenyRead: string[];
  explicitAllowRead: string[];
};

type SandboxGrantField =
  | Extract<keyof SandboxNetworkConfig, 'allowedDomains' | 'allowUnixSockets'>
  | Extract<keyof SandboxFilesystemConfig, 'allowRead' | 'allowWrite'>;

class SandboxConfigStore {
  readonly globalPath: string;
  readonly projectPath: string;

  constructor(cwd: string) {
    const { globalPath, projectPath } = getPiConfigPaths(cwd, 'sandbox.json');
    this.globalPath = globalPath;
    this.projectPath = projectPath;
  }

  private static readOrEmpty(configPath: string, ignored?: string[]) {
    try {
      return readSandboxConfigFile(
        configPath,
        ignored ? (field) => ignored.push(`${configPath}: ${JSON.stringify(field)}`) : undefined,
      );
    } catch (error) {
      throw new Error(`${configPath}: ${formatError(error)}`);
    }
  }

  private static grantList(config: SandboxConfigFile, field: SandboxGrantField): string[] {
    if (field === 'allowedDomains' || field === 'allowUnixSockets') {
      config.network ??= {};
      if (field === 'allowedDomains') config.network.deniedDomains ??= [];
      return (config.network[field] ??= []);
    }
    config.filesystem ??= {};
    return (config.filesystem[field] ??= []);
  }

  changeScope(includeProject: boolean): SandboxConfigScope {
    return includeProject ? 'project' : 'global';
  }

  load(includeProject: boolean): LoadedSandboxConfig {
    if (!existsSync(this.globalPath)) {
      mkdirSync(dirname(this.globalPath), { recursive: true });
      try {
        writeFileSync(this.globalPath, '{}\n', { flag: 'wx' });
      } catch (error) {
        if (!isRecord(error) || error.code !== 'EEXIST') throw error;
      }
    }
    return this.snapshot(includeProject).config;
  }

  snapshot(includeProject: boolean, ignored?: string[]) {
    const bundled = JSON.parse(
      readFileSync(join(import.meta.dirname, 'sandbox.json'), 'utf-8'),
    ) as SandboxConfig;
    bundled.filesystem.denyWrite = mergeArray(bundled.filesystem.denyWrite, [
      join(dirname(this.globalPath), 'launch.json'),
      join(dirname(this.projectPath), 'launch.json'),
    ]);
    const globalOverrides = SandboxConfigStore.readOrEmpty(this.globalPath, ignored).config;
    const projectOverrides = includeProject
      ? SandboxConfigStore.readOrEmpty(this.projectPath, ignored).config
      : {};
    const config: LoadedSandboxConfig = {
      ...deepMerge(deepMerge(bundled, globalOverrides), projectOverrides),
      explicitDenyRead: mergeArray(
        globalOverrides.filesystem?.denyRead ?? [],
        projectOverrides.filesystem?.denyRead,
      ),
      explicitAllowRead: mergeArray(
        globalOverrides.filesystem?.allowRead ?? [],
        projectOverrides.filesystem?.allowRead,
      ),
    };
    return {
      config,
      sources: { Bundled: bundled, Global: globalOverrides, Project: projectOverrides },
    };
  }

  async setShields(scope: SandboxConfigScope, shields: ShieldSelection | undefined): Promise<void> {
    const path = scope === 'project' ? this.projectPath : this.globalPath;
    await withFileMutationQueue(path, async () => {
      const config = SandboxConfigStore.readOrEmpty(path).raw;
      const platform = sandboxPlatform();
      const section = config[platform];
      if (shields === undefined) {
        if (section) delete section.shields;
        writeSandboxConfigFile(path, config);
      } else {
        const next = { ...config, [platform]: { ...section, shields } };
        parseSandboxConfig(next);
        writeSandboxConfigFile(path, next);
      }
    });
  }

  async persistGrant(
    choice: GrantChoice,
    includeProject: boolean,
    field: SandboxGrantField,
    values: readonly string[],
    signal: AbortSignal,
  ): Promise<void> {
    const configPath =
      choice === 'global'
        ? this.globalPath
        : choice === 'project' && includeProject
          ? this.projectPath
          : undefined;
    if (!configPath || !values.length) return;
    try {
      await withFileMutationQueue(configPath, async () => {
        if (signal.aborted) return;
        const config = SandboxConfigStore.readOrEmpty(configPath).raw;
        const grants = SandboxConfigStore.grantList(config, field);
        const previousLength = grants.length;
        for (const value of values) {
          if (!grants.includes(value)) grants.push(value);
        }
        if (grants.length !== previousLength) writeSandboxConfigFile(configPath, config);
      });
    } catch (error) {
      throw new Error(
        `Failed to save sandbox permission to "${configPath}": ${formatError(error)}`,
        {
          cause: error,
        },
      );
    }
  }
}

class SessionGrants {
  private readonly domains: string[] = [];
  private readonly readPaths: string[] = [];
  private readonly writePaths: string[] = [];
  private readonly unixSockets = new Set<string>();
  private readonly targets = new Set<string>();

  private static addUnique(target: string[] | undefined, value: string): void {
    if (target && !target.includes(value)) target.push(value);
  }

  reset(): void {
    this.domains.length = 0;
    this.readPaths.length = 0;
    this.writePaths.length = 0;
    this.unixSockets.clear();
    this.targets.clear();
  }

  overview() {
    const sessionEndpoints: string[] = [];
    for (const key of this.targets) {
      const separator = key.indexOf('\u0000');
      const target = key.slice(separator + 1);
      if (!this.unixSockets.has(target))
        sessionEndpoints.push(`${key.slice(0, separator)} ${target}`);
    }
    return {
      sessionDomains: [...this.domains],
      sessionReadPaths: [...this.readPaths],
      sessionWritePaths: [...this.writePaths],
      sessionUnixSockets: [...this.unixSockets],
      sessionEndpoints,
      sessionGrantCount:
        this.domains.length +
        this.readPaths.length +
        this.writePaths.length +
        this.unixSockets.size +
        sessionEndpoints.length,
    };
  }

  domainOverrides({ domains }: ExecutionAllowances): readonly string[] {
    if (!domains.length) return this.domains;
    if (!this.domains.length) return domains;
    return this.domains.concat(domains);
  }

  effectiveUnixSockets(base: readonly string[]): string[] {
    return [...new Set([...base, ...this.unixSockets])];
  }

  effectiveAllowRead(
    config: SandboxConfig,
    cwd: string,
    allowances?: ExecutionAllowances,
  ): string[] {
    const paths = [
      ...new Set([
        ...config.filesystem.allowRead,
        ...this.readPaths,
        ...(allowances?.readPaths ?? []),
      ]),
    ];
    if (process.platform !== 'win32') return paths;

    return paths.filter(
      (path) => !path.startsWith('/') && (path.includes('*') || existsSync(expandPath(path, cwd))),
    );
  }

  effectiveAllowWrite(config: SandboxConfig, allowances?: ExecutionAllowances): string[] {
    const paths = [
      ...new Set([
        ...config.filesystem.allowWrite,
        ...this.writePaths,
        ...(allowances?.writePaths ?? []),
      ]),
    ];
    return process.platform === 'win32' ? paths.filter((path) => !path.startsWith('/')) : paths;
  }

  explicitAllowRead(base: string[], approvedPaths: readonly string[]): string[] {
    return mergeArray(base, [...this.readPaths, ...approvedPaths]);
  }

  hasTarget(key: string): boolean {
    return this.targets.has(key);
  }

  grantDomain(choice: GrantChoice, domain: string, allowances: ExecutionAllowances): void {
    SessionGrants.addUnique(choice === 'once' ? allowances.domains : this.domains, domain);
  }

  grantTarget(choice: GrantChoice, key: string, allowances: ExecutionAllowances): void {
    if (choice === 'once') allowances.targetVerdicts.set(key, 'allow');
    else this.targets.add(key);
  }

  grantUnixSocket(
    choice: GrantChoice,
    socketPath: string,
    key: string,
    allowances: ExecutionAllowances,
  ): void {
    this.grantTarget(choice, key, allowances);
    if (choice !== 'once') this.unixSockets.add(socketPath);
  }

  grantRead(
    choice: GrantChoice,
    scopes: readonly string[],
    allowances?: ExecutionAllowances,
  ): void {
    const target = choice === 'once' ? allowances?.readPaths : this.readPaths;
    for (const entry of scopes) {
      SessionGrants.addUnique(target, entry);
      SessionGrants.addUnique(allowances?.explicitDenyRead?.approvedPaths, entry);
    }
  }

  grantWrite(
    choice: GrantChoice,
    scopes: readonly string[],
    allowances?: ExecutionAllowances,
  ): void {
    const target = choice === 'once' ? allowances?.writePaths : this.writePaths;
    for (const entry of scopes) {
      SessionGrants.addUnique(target, entry);
    }
  }
}

function shouldStartProxy(config: SandboxConfig, shields: ShieldSelection): boolean {
  return sandboxNetworkMode(config, shields) === 'proxied';
}

export function matchesPattern(
  filePath: string,
  patterns: string[],
  cwd: string,
  explicitDenyGlobRoots?: Map<string, string[]>,
): boolean {
  if (!explicitDenyGlobRoots) {
    return matchesPathPattern(filePath, patterns, cwd);
  }
  const abs = normalizePathSeparators(canonicalizePath(filePath, cwd));

  return patterns.some((pattern) => {
    const absPattern = normalizePathSeparators(canonicalizeGlobPattern(pattern, cwd));

    if (hasGlobMagic(pattern)) {
      // Mirror landstrip's matcher: `**/` spans directories, `**` spans any run,
      // but a single `*` stops at `/` — so `/srv/*/pub` cannot reach
      // `/srv/a/secret/pub`. Compiling `*` to `.*` would over-match across `/`.
      const matcher = globToRegExp(absPattern);
      // Native glob matches name directory roots as well as files. Descendants
      // inherit the matched directory's rule, including paths not created yet.
      for (let candidate = abs; ;) {
        if (matcher.test(candidate)) return true;
        const parent = normalizePathSeparators(dirname(candidate));
        if (parent === candidate) break;
        candidate = parent;
      }

      // Only explicit worker denies need native glob lowering. Retain the
      // canonical roots per worker so trap queries never repeat the traversal.
      let roots = explicitDenyGlobRoots.get(absPattern);
      if (!roots) {
        const resolvedRoots: string[] = [];
        const wildcard = globMagicIndex(absPattern);
        const base = absPattern.slice(0, absPattern.lastIndexOf('/', wildcard) + 1);
        const suffix = absPattern.slice(base.length);
        const segments = suffix.match(/(?:\[[^\]]*\]|[^/])+/g) ?? [];
        const recursive = segments.findIndex((segment) => segment.includes('**'));
        const visit = (directory: string, depth: number): void => {
          if (depth >= 40) throw new Error(`Glob traversal depth exceeded for "${pattern}"`);
          const descend = recursive >= 0 && depth >= recursive;
          const next =
            !descend && depth + 1 < segments.length ? globToRegExp(segments[depth]!) : undefined;
          let entries;
          try {
            entries = opendirSync(directory);
          } catch (error) {
            if (
              isRecord(error) &&
              ['ENOENT', 'ENOTDIR', 'EACCES', 'EPERM'].includes(String(error.code))
            ) {
              return;
            }
            throw error;
          }
          try {
            for (let entry; (entry = entries.readSync()) !== null;) {
              if (entry.isSymbolicLink()) {
                const candidate = normalizePathSeparators(join(directory, entry.name));
                // Match the alias before canonicalizing: `/runtime/ali*` can lower
                // to a root such as `/opt/worker` that does not match lexically.
                if (matcher.test(candidate)) {
                  resolvedRoots.push(normalizePathSeparators(canonicalizePath(candidate, cwd)));
                }
              } else if (entry.isDirectory() && (descend || next?.test(entry.name))) {
                visit(join(directory, entry.name), depth + 1);
              }
            }
          } finally {
            entries.closeSync();
          }
        };
        visit(base, 0);
        roots = resolvedRoots;
        explicitDenyGlobRoots.set(absPattern, roots);
      }
      return roots.some(
        (target) => abs === target || abs.startsWith(target.endsWith('/') ? target : `${target}/`),
      );
    }

    const sep = absPattern.endsWith('/') ? '' : '/';
    return abs === absPattern || abs.startsWith(absPattern + sep);
  });
}

function containerBuildArchive(path: string, cwd: string): string | undefined {
  if (
    process.platform !== 'darwin' ||
    !/\/[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(path) ||
    dirname(path) !==
      canonicalizePath('~/Library/Application Support/com.apple.container/builder', cwd)
  ) {
    return;
  }
  // Apple Container stages a second UUID in Darwin's per-user temp directory,
  // even when the shell overrides TMPDIR. Both names change on replay.
  const temp = execFileSync('/usr/bin/getconf', ['DARWIN_USER_TEMP_DIR'], { encoding: 'utf8' });
  return join(realpathSync.native(temp.trim()), '????????-????-????-????-????????????.tar');
}

function extractDeniedPathMention(
  output: string,
  cwd: string,
  denied: (path: string) => boolean,
): string | null {
  const start = /(?<=^|['"`\s=:(])(?=\/|[a-zA-Z]:[\\/])/g;
  for (const line of output.split(/\r?\n/)) {
    for (const match of line.matchAll(start)) {
      const raw = line.slice(match.index);
      const quoted = raw.match(/^([^'"`]+)['"`]/);
      const words = (quoted ? quoted[1]! : raw).replace(/[.,:;)\]]+$/, '').split(' ');
      for (let count = words.length; count > 0; count -= 1) {
        const candidate = words.slice(0, count).join(' ');
        if (!existsSync(candidate)) continue;
        const path = normalizeBlockedPath(candidate, cwd);
        if (denied(path)) return path;
        break;
      }
    }
  }
  return null;
}

export function extractRetryableNativeReadDeniedPath(
  output: string,
  cwd: string,
  allowRead: string[],
  denyRead: string[],
): string | null {
  const denied = (path: string): boolean => !isPathReadAllowed(path, allowRead, denyRead, cwd);
  const path = extractNativeDeniedPath(output, cwd);
  if (path) return denied(path) ? path : null;
  return extractDeniedPathMention(output, cwd, denied);
}

function notify(ctx: ExtensionContext, message: string, level: NotificationLevel): void {
  if (!ctx.hasUI) return;
  ctx.ui.notify(message, level);
}

function hasTuiStatus(ctx: ExtensionContext): boolean {
  if (!ctx.hasUI) return false;
  const mode = ctx.mode;
  return mode === undefined || mode === 'tui';
}

// Write the full environment to a temporary shell file.
//
// Sandboxed process reaches environment through the filesystem instead of the
// execve() argument buffer, which has a ~128 KiB cap.
export function writeEnvFile(
  env: NodeJS.ProcessEnv,
  proxyPort: number | null,
  proxyToken?: string,
): { dir: string; path: string } {
  const lines: string[] = [];
  for (const [key, value] of Object.entries(env)) {
    if (value === undefined) continue;
    // Bash exports non-identifier names (e.g. `BASH_FUNC_foo%%`) that
    // `export NAME=...` rejects. Skip them so loading the file succeeds.
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    lines.push(`export ${key}=${quoteShell([value])}`);
  }
  if (proxyPort !== null) {
    const proxyVars = createProxyEnvironment(proxyPort, { token: proxyToken });
    for (const [name, value] of Object.entries(proxyVars)) {
      if (value === undefined) continue;
      lines.push(`export ${name}=${quoteShell([value])}`);
    }
  }
  const contents = lines.join('\n');
  const dir = mkdtempSync(join(tmpdir(), 'pi-landstrip-env-'));
  const path = join(dir, 'env.sh');
  try {
    writeFileSync(path, contents, 'utf-8');
  } catch (error) {
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch (cleanupError) {
      throw new AggregateError(
        [error, cleanupError],
        `Failed to remove partial Landstrip environment directory "${dir}"`,
      );
    }
    throw error;
  }
  return { dir, path };
}

export const POSIX_SHELL_PROVIDER_ID = 'posix';

// Pi 0.82.0 does not export SHELL_COMMAND_ENV_VAR.
const PI_BASH_COMMAND = 'PI_BASH_COMMAND';

export function createPosixShellProvider(): LandstripShellProvider {
  return {
    id: POSIX_SHELL_PROVIDER_ID,
    prepare(options: LandstripShellPrepareOptions): LandstripShellInvocation {
      if (options.signal?.aborted) throw new Error('aborted');
      const config = getShellConfig(SettingsManager.create(options.cwd).getShellPath());
      const transport = 'commandTransport' in config ? config.commandTransport : undefined;
      if (transport === 'stdin') {
        throw new Error(
          `Landstrip does not support shells that read commands from stdin: ${config.shell}`,
        );
      }
      if (transport !== undefined && transport !== 'argv' && transport !== 'env') {
        throw new Error(`Unsupported Pi shell command transport: ${String(transport)}`);
      }
      const useEnv = transport === 'env';
      // Do not restore the transport variable after Pi's bootstrap unsets it.
      const env = useEnv
        ? Object.fromEntries(
            Object.entries(options.env).filter(([name]) => name.toUpperCase() !== PI_BASH_COMMAND),
          )
        : options.env;
      const envFile = writeEnvFile(env, null);
      const command = `. ${quoteShell([envFile.path])} && ${options.command}`;
      const launcherEnv: NodeJS.ProcessEnv = { PATH: process.env.PATH, HOME: process.env.HOME };
      if (useEnv) launcherEnv[PI_BASH_COMMAND] = command;
      let disposed = false;

      return {
        executable: config.shell,
        args: useEnv ? config.args : [...config.args, command],
        launcherEnv,
        readPaths: [envFile.path],
        dispose() {
          if (disposed) return;
          disposed = true;
          rmSync(envFile.dir, { recursive: true, force: true });
        },
      };
    },
  };
}

// The runner needs ProgramData and LOCALAPPDATA to set up the AppContainer
// (without them the launch fails with ERROR_ENVVAR_NOT_FOUND, os error 203),
// and the sandboxed program needs SystemRoot and its companions to start.
const WINDOWS_LAUNCHER_ENVIRONMENT = [
  'ProgramData',
  'LOCALAPPDATA',
  'SystemRoot',
  'windir',
  'ComSpec',
  'PATHEXT',
] as const;

export function createLandstripLauncherEnvironment(
  providerEnv: NodeJS.ProcessEnv,
  hostEnv: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): NodeJS.ProcessEnv {
  if (platform !== 'win32') return providerEnv;
  const result: NodeJS.ProcessEnv = { ...providerEnv };
  for (const name of WINDOWS_LAUNCHER_ENVIRONMENT) {
    const value = hostEnv[name];
    if (value !== undefined) result[name] = value;
  }
  return result;
}

export function createWindowsDenyRead(denyRead: readonly string[], volumeRoot: string): string[] {
  return [...new Set([...denyRead.filter((path) => !path.startsWith('/')), volumeRoot])];
}

/** Options for creating a landstrip sandbox integration. */
export interface LandstripIntegrationOptions {
  /** Register a sandboxed bash tool when the integration is registered. */
  readonly registerBashTool?: boolean;
  /** Working directory used when registering the default bash tool. */
  readonly cwd?: string;
  /** Subagent and background task runtime. */
  readonly subagentRuntime?: SubagentRuntime;
}

/** Filesystem access requested by a primary Pi file tool. */
export interface FilesystemToolAccess {
  readonly operation: 'read' | 'write';
  readonly path: string;
}

/** Result of applying sandbox filesystem policy before a Pi file tool runs. */
export interface FilesystemToolAuthorization {
  readonly allowed: boolean;
  readonly prompted: boolean;
  readonly reason?: string;
}

export interface FilesystemToolAuthorizationOptions {
  readonly signal?: AbortSignal;
  readonly authorizationNote?: string;
}

/** Landstrip sandbox integration hooks for Pi. */
export interface LandstripIntegration extends PiLandstripRuntimeV3 {
  /** Resolve a permission ask through the registered external provider. */
  resolvePermissionAsk(
    request: LandstripPermissionAskRequest,
  ): Promise<LandstripPermissionAskDecision>;
  /** Prepare a full Pi RPC process constrained by the effective sandbox policy. */
  prepareRpcWorker(options: LandstripRpcWorkerOptions): Promise<LandstripRpcWorkerLaunch>;
  /** Apply sandbox filesystem rules before a primary Pi file tool runs. */
  authorizeFilesystemToolAccess(
    ctx: ExtensionContext,
    accesses: readonly FilesystemToolAccess[],
    options?: FilesystemToolAuthorizationOptions,
  ): Promise<FilesystemToolAuthorization>;
  /** Register the integration's tools, events, flags, and commands with Pi. */
  register(pi: ExtensionAPI): void;
  /** Return the active Pi extension context, when a session is running. */
  getExtensionContext(): ExtensionContext | undefined;
  /** Publish an integration lifecycle event from an embedded runtime. */
  emit(event: LandstripEvent): void;
  /** Read the sandbox overview and change the selected shields. */
  readonly sandboxCallbacks?: SandboxCallbacks;
  /** Run a command through the effective Landstrip shell environment and sandbox. */
  runSandboxedCommand?(
    command: string,
    cwd: string,
    options: ShellOptions & Partial<Parameters<BashOperations['exec']>[2]>,
    ctx: ExtensionContext,
  ): Promise<{ exitCode: number | null }>;
  /** Connect the subagent and background task runtime. */
  setSubagentRuntime?(runtime: SubagentRuntime): void;
}

/** Callbacks for editing sandbox state from the agents dashboard. */
export interface SandboxCallbacks {
  setShields(
    ctx: ExtensionContext,
    shields: ShieldSelection | undefined,
    scope: SandboxConfigScope,
  ): Promise<void>;
  overview(cwd: string, includeProject: boolean): SandboxOverview;
}

/** Display data for the sandbox section of the settings pane. */
export interface SandboxOverview {
  readonly running: boolean;
  readonly networkMode: 'unrestricted' | 'blocked' | 'proxied';
  readonly shellReadMode: 'host' | 'policy';
  readonly readRuleScope: string;
  readonly shields: ShieldSelection;
  readonly changeScope: SandboxConfigScope;
  readonly paths: { readonly global: string; readonly project: string };
  readonly config: SandboxConfig;
  readonly sources: Readonly<Record<'Bundled' | 'Global' | 'Project', SandboxConfigFile>>;
  readonly ignoredFields: readonly string[];
  readonly sessionDomains: readonly string[];
  readonly sessionReadPaths: readonly string[];
  readonly sessionWritePaths: readonly string[];
  readonly sessionUnixSockets: readonly string[];
  readonly sessionEndpoints: readonly string[];
  readonly sessionGrantCount: number;
}

export interface LandstripRpcWorkerOptions extends LandstripProcessOptions {
  readonly permissionPromptLabel?: string;
  readonly env: NodeJS.ProcessEnv;
  readonly readPaths: readonly string[];
  readonly writePaths: readonly string[];
  readonly protectedPaths?: readonly string[];
  readonly hasBash?: boolean;
  /** Domains the worker may reach through the filter proxy without prompting. */
  readonly domains?: readonly string[];
}

export interface LandstripRpcWorkerLaunch {
  readonly spawn: RpcSpawn;
  dispose(): Promise<void>;
}

export type {
  LandstripContextV3,
  LandstripEvent,
  LandstripPermissionAsk,
  LandstripPermissionAskDecision,
  LandstripPermissionAskProvider,
  LandstripPermissionAskRequest,
  LandstripPreparedProcess,
  LandstripProcessOptions,
  LandstripSandboxState,
  LandstripShellInvocation,
  LandstripShellPrepareOptions,
  LandstripShellProvider,
  LandstripWorkerExtension,
  PiLandstripRuntimeV3,
} from './api.ts';

/** Register the landstrip extension with Pi. */
export default function (pi: ExtensionAPI) {
  const workerConfig = workerConfigFromEnvironment();
  if (workerConfig) {
    registerSubagentWorker(pi, workerConfig);
    return;
  }
  const permissionPrompts = new PermissionPromptCoordinator();
  const integration = createLandstripIntegrationWithPrompts({}, permissionPrompts);
  const subagentRuntime = registerSubagents(pi, integration, permissionPrompts);
  integration.setSubagentRuntime?.(subagentRuntime);
  integration.register(pi);
}

/** Create a landstrip integration for registration or custom embedding. */
export function createLandstripIntegration(
  options: LandstripIntegrationOptions = {},
): LandstripIntegration {
  return createLandstripIntegrationWithPrompts(options, new PermissionPromptCoordinator());
}

function createLandstripIntegrationWithPrompts(
  options: LandstripIntegrationOptions,
  permissionPrompts: PermissionPromptCoordinator,
): LandstripIntegration {
  const shouldRegisterBashTool = options.registerBashTool ?? true;
  const localCwd = options.cwd ?? process.cwd();
  let subagentRuntime: SubagentRuntime | undefined = options.subagentRuntime;

  function loadConfig(ctx: ExtensionContext): LoadedSandboxConfig {
    // Trust belongs to Pi's project, not the command's cwd or a detached worktree.
    return new SandboxConfigStore(ctx.cwd).load(isProjectTrusted(ctx));
  }

  let sandboxState: LandstripSandboxState = 'unavailable';
  let activeContext: ExtensionContext | undefined;
  let unpublishRuntime: (() => void) | undefined;
  const defaultShellProvider = createPosixShellProvider();
  let externalShellProvider: LandstripShellProvider | undefined;
  let externalPermissionAskProvider: LandstripPermissionAskProvider | undefined;
  const eventHandlers = new Set<(event: LandstripEvent) => void>();
  const workerExtensions = new Map<string, { entry: string; registrations: number }>();
  const sessionGrants = new SessionGrants();
  function getContext(ctx = activeContext): LandstripContextV3 {
    return {
      version: LANDSTRIP_RUNTIME_VERSION,
      host: 'pi',
      role: 'primary',
      sandbox: sandboxState,
      cwd: ctx?.cwd ?? localCwd,
      sessionId: ctx?.sessionManager?.getSessionId(),
      depth: 0,
    };
  }

  function emitEvent(event: LandstripEvent): void {
    for (const handler of eventHandlers) {
      try {
        handler(event);
      } catch (error) {
        console.error(`pi-landstrip: lifecycle listener failed: ${formatError(error)}`);
      }
    }
  }

  function setSandboxState(state: LandstripSandboxState, ctx: ExtensionContext): void {
    if (sandboxState === state) return;
    sandboxState = state;
    emitEvent({ type: 'sandbox.changed', context: getContext(ctx) });
  }

  function on<T extends LandstripEvent['type']>(
    type: T,
    handler: (event: Extract<LandstripEvent, { type: T }>) => void,
  ): () => void {
    const listener = (event: LandstripEvent): void => {
      if (event.type === type) handler(event as Extract<LandstripEvent, { type: T }>);
    };
    eventHandlers.add(listener);
    return () => eventHandlers.delete(listener);
  }

  function registerShellProvider(provider: LandstripShellProvider): () => void {
    const id = provider.id.trim();
    if (!id) throw new Error('Shell provider id must not be empty');
    if (id === POSIX_SHELL_PROVIDER_ID) {
      throw new Error(`Shell provider id "${POSIX_SHELL_PROVIDER_ID}" is reserved`);
    }
    if (externalShellProvider) {
      throw new Error(
        `Shell provider "${externalShellProvider.id}" is already registered; cannot register "${id}"`,
      );
    }

    externalShellProvider = provider;
    let disposed = false;
    return () => {
      if (disposed) return;
      disposed = true;
      if (externalShellProvider === provider) externalShellProvider = undefined;
    };
  }

  function registerPermissionAskProvider(provider: LandstripPermissionAskProvider): () => void {
    const id = provider.id.trim();
    if (!id) throw new Error('Permission ask provider id must not be empty');
    if (externalPermissionAskProvider) {
      throw new Error(
        `Permission ask provider "${externalPermissionAskProvider.id}" is already registered; cannot register "${id}"`,
      );
    }

    externalPermissionAskProvider = provider;
    let disposed = false;
    return () => {
      if (disposed) return;
      disposed = true;
      if (externalPermissionAskProvider === provider) externalPermissionAskProvider = undefined;
    };
  }

  async function resolvePermissionAsk(
    request: LandstripPermissionAskRequest,
  ): Promise<LandstripPermissionAskDecision> {
    const provider = externalPermissionAskProvider;
    if (!provider) return { decision: 'abstain' };

    const result: unknown = await provider.decide(request);
    if (isRecord(result)) {
      const { decision, reason } = result;
      if (reason === undefined || typeof reason === 'string') {
        if (decision === 'allow' || decision === 'abstain') return { decision };
        if (decision === 'deny') return reason === undefined ? { decision } : { decision, reason };
      }
    }
    throw new Error(`Permission ask provider "${provider.id}" returned an invalid decision`);
  }

  function activeShellProvider(): LandstripShellProvider {
    return externalShellProvider ?? defaultShellProvider;
  }

  function registerWorkerExtension(extension: LandstripWorkerExtension): () => void {
    const id = extension.id.trim();
    if (!id) throw new Error('Worker extension id must not be empty');
    const requestedEntry = extension.entry.startsWith('file:')
      ? fileURLToPath(extension.entry)
      : extension.entry;
    if (!isAbsolute(requestedEntry)) {
      throw new Error('Worker extension entry must be an absolute path or file URL');
    }
    if (!existsSync(requestedEntry)) {
      throw new Error(`Worker extension entry does not exist: ${requestedEntry}`);
    }
    const entry = realpathSync(requestedEntry);

    const existing = workerExtensions.get(id);
    if (existing && existing.entry !== entry) {
      throw new Error(`Worker extension id is already registered with another entry: ${id}`);
    }
    if (existing) existing.registrations += 1;
    else workerExtensions.set(id, { entry, registrations: 1 });

    let disposed = false;
    return () => {
      if (disposed) return;
      disposed = true;
      const registration = workerExtensions.get(id);
      if (!registration || registration.entry !== entry) return;
      registration.registrations -= 1;
      if (registration.registrations === 0) workerExtensions.delete(id);
    };
  }

  function getWorkerExtensions(): readonly LandstripWorkerExtension[] {
    return [...workerExtensions].map(([id, extension]) => ({ id, entry: extension.entry }));
  }

  function getEffectiveDenyRead(config: SandboxConfig, cwd: string): string[] {
    if (process.platform !== 'win32') return config.filesystem.denyRead;

    // Windows sandbox ACLs propagate to existing descendants, so make read policy
    // an explicit allowlist instead of scanning and granting a volume tree. Ignore
    // POSIX-only absolute paths because no corresponding ACL target exists.
    const volumeRoot = parse(resolve(cwd)).root;
    return createWindowsDenyRead(config.filesystem.denyRead, volumeRoot);
  }

  function hasBaselineWindowsApplicationAccess(filePath: string): boolean {
    const normalizedPath = normalizePathSeparators(resolve(filePath)).toLowerCase();
    const systemRoots = [
      process.env.ProgramFiles,
      process.env['ProgramFiles(x86)'],
      process.env.ProgramW6432,
      process.env.SystemRoot,
    ];

    return systemRoots.some((root) => {
      if (!root) return false;
      return pathUnderDirectory(
        normalizedPath,
        normalizePathSeparators(resolve(root)).toLowerCase(),
      );
    });
  }

  function withWindowsProcessReadAccess(
    allowances: ExecutionAllowances,
    command: string,
    cwd: string,
    additionalPaths: string[] = [],
  ): ExecutionAllowances {
    if (process.platform !== 'win32') return allowances;

    const executable = resolve(cwd, command);
    // Both standard AppContainers and restricted-user tokens receive baseline
    // read/execute access to Windows and Program Files through ALL APPLICATION
    // PACKAGES. Adding a sandbox-specific ACE there requires elevated WRITE_DAC.
    const executablePaths = hasBaselineWindowsApplicationAccess(executable) ? [] : [executable];
    return {
      ...allowances,
      readPaths: [...new Set([...allowances.readPaths, ...executablePaths, ...additionalPaths])],
    };
  }

  type FilesystemAllowLists = Partial<Record<FilesystemToolAccess['operation'], string[]>>;

  async function askFilesystem(
    ctx: ExtensionContext,
    cwd: string,
    config: SandboxConfig,
    accesses: readonly FilesystemToolAccess[],
    signal: AbortSignal,
    options: {
      allowances?: ExecutionAllowances;
      allowLists?: FilesystemAllowLists;
      scope?: string;
      onceOnly?: boolean;
      note?: string;
      retryCommand?: string;
    },
  ): Promise<boolean> {
    const { allowances, scope, onceOnly, note } = options;
    const store = new SandboxConfigStore(ctx.cwd);
    const { denyRead, denyWrite, denyWriteAlways } = config.filesystem;
    const explicit = allowances?.explicitDenyRead;
    const effectiveDenyRead = explicit
      ? mergeArray(denyRead, [...explicit.patterns, ...[...explicit.globRoots.values()].flat()])
      : denyRead;
    const reads =
      options.allowLists?.read ?? sessionGrants.effectiveAllowRead(config, cwd, allowances);
    const writes =
      options.allowLists?.write ?? sessionGrants.effectiveAllowWrite(config, allowances);
    const requests = accesses.map(({ operation, path }) => {
      const scopes =
        operation === 'read'
          ? readGrantScopesFor(path, reads, effectiveDenyRead, cwd, scope)
          : writeGrantScopesFor(path, writes, denyWrite, cwd, scope);
      if (operation === 'write' && options.retryCommand !== undefined) {
        const archive = containerBuildArchive(path, cwd);
        if (
          archive &&
          !matchesPathPattern(archive, writes, cwd) &&
          !matchesWriteDenyPattern(
            archive,
            [...denyWrite, ...denyWriteAlways, ...(allowances?.protectedPaths ?? [])],
            cwd,
            // Native policy anchors relative denials at the glob's fixed directory.
            [...writes, dirname(archive)],
          )
        ) {
          scopes.push(archive);
        }
      }
      const allowed = operation === 'read' ? reads : writes;
      allowed.push(...scopes);
      return { permission: operation, resource: path, scopes };
    });
    const choice = await new PermissionPanel({
      title: 'Filesystem permission',
      label: allowances?.permissionPromptLabel,
      retryCommand: options.retryCommand,
      requests,
      note,
      once: allowances ? 'run' : 'call',
      limit: onceOnly ? 'once' : store,
    }).ask(ctx, signal);
    if (choice === 'abort' || signal.aborted) return false;
    if (onceOnly || (choice === 'once' && !allowances)) return true;
    for (const { permission, scopes } of requests) {
      const field = permission === 'read' ? 'allowRead' : 'allowWrite';
      await store.persistGrant(choice, isProjectTrusted(ctx), field, scopes, signal);
      if (signal.aborted) return false;
      if (permission === 'read') sessionGrants.grantRead(choice, scopes, allowances);
      else sessionGrants.grantWrite(choice, scopes, allowances);
    }
    return true;
  }

  async function authorizeFilesystemToolAccess(
    ctx: ExtensionContext,
    accesses: readonly FilesystemToolAccess[],
    options: FilesystemToolAuthorizationOptions = {},
  ): Promise<FilesystemToolAuthorization> {
    const normalized = [
      ...new Map(
        accesses.map((access) => {
          const path = normalizeBlockedPath(access.path, ctx.cwd);
          return [`${access.operation}\u0000${path}`, { ...access, path }] as const;
        }),
      ).values(),
    ];

    let pending: {
      config: SandboxConfig;
      accesses: FilesystemToolAccess[];
      allowLists: FilesystemAllowLists;
    };
    const current = (): FilesystemToolAuthorization | undefined => {
      const config = loadConfig(ctx);
      if (sandboxShields(config).length === 0) return { allowed: true, prompted: false };

      const allowLists: FilesystemAllowLists = {};
      const allowWrite = () => (allowLists.write ??= sessionGrants.effectiveAllowWrite(config));
      for (const access of normalized) {
        const denied =
          access.operation === 'read'
            ? matchesPattern(access.path, config.filesystem.denyReadAlways, ctx.cwd)
            : matchesWriteDenyPattern(
                access.path,
                config.filesystem.denyWriteAlways,
                ctx.cwd,
                allowWrite(),
              );
        if (denied) {
          return {
            allowed: false,
            prompted: false,
            reason: `${access.operation === 'read' ? 'Read' : 'Write'} denied by sandbox policy: ${access.path}`,
          };
        }
      }

      const enforceReads = enforcesShellReadPolicy(config.shell.readAccess);
      let denyRead: string[] | undefined;
      const blocked = normalized.filter((access) =>
        access.operation === 'read'
          ? enforceReads &&
            !isPathReadAllowed(
              access.path,
              (allowLists.read ??= sessionGrants.effectiveAllowRead(config, ctx.cwd)),
              (denyRead ??= getEffectiveDenyRead(config, ctx.cwd)),
              ctx.cwd,
            )
          : shouldPromptForWrite(access.path, allowWrite(), config.filesystem.denyWrite, ctx.cwd),
      );
      if (blocked.length === 0) return { allowed: true, prompted: false };
      pending = { config, accesses: blocked, allowLists };
    };

    if (!ctx.hasUI) {
      return (
        current() ?? {
          allowed: false,
          prompted: false,
          reason: 'Filesystem access requires approval',
        }
      );
    }
    return permissionPrompts.resolve(
      current,
      async (promptSignal) => {
        // The queue rechecks current() immediately before requesting approval.
        const allowed = await askFilesystem(
          ctx,
          ctx.cwd,
          pending.config,
          pending.accesses,
          promptSignal,
          {
            allowLists: pending.allowLists,
            note: options.authorizationNote,
          },
        );
        return allowed
          ? { allowed, prompted: true }
          : { allowed, prompted: true, reason: 'Filesystem access denied' };
      },
      options.signal,
    );
  }

  function currentDomainAccess(
    ctx: ExtensionContext,
    domain: string,
    allowances: ExecutionAllowances,
  ): boolean | undefined {
    const { network } = loadConfig(ctx);
    if (network.allowNetwork) return !domainMatchesAny(domain, network.deniedDomains);
    const decision = evaluateDomainAccess(domain, network, {
      allowedDomainsOverrides: sessionGrants.domainOverrides(allowances),
    });
    if (decision !== 'ask') return decision === 'allow';
    if (
      process.platform !== 'win32' &&
      network.allowLocalBinding &&
      (domain === '127.0.0.1' || domain === '::1')
    )
      return true;
    return undefined;
  }

  function promptDomainAccess(
    ctx: ExtensionContext,
    domain: string,
    allowances: ExecutionAllowances,
    current: () => boolean | undefined,
    signal: AbortSignal,
  ): Promise<boolean> {
    return permissionPrompts.resolve(
      current,
      async (promptSignal) => {
        const store = new SandboxConfigStore(ctx.cwd);
        const choice = await new PermissionPanel({
          title: 'Network permission',
          label: allowances.permissionPromptLabel,
          requests: [{ permission: 'domain', resource: domain }],
          once: 'run',
          limit: store,
        }).ask(ctx, promptSignal);
        if (choice === 'abort' || promptSignal.aborted || current() === false) return false;
        await store.persistGrant(
          choice,
          isProjectTrusted(ctx),
          'allowedDomains',
          [domain],
          promptSignal,
        );
        if (promptSignal.aborted) return false;
        sessionGrants.grantDomain(choice, domain, allowances);
        return true;
      },
      signal,
    );
  }

  function buildLandstripPolicy(
    cwd: string,
    proxyPort: number | null,
    audience: PolicyAudience,
    allowances: ExecutionAllowances,
    config: LoadedSandboxConfig,
  ): LandstripPolicy {
    const readPolicy = resolveProcessReadPolicy(
      audience,
      config.shell.readAccess,
      mergeArray(getEffectiveDenyRead(config, cwd), [
        ...(allowances.explicitDenyRead?.patterns ?? []),
        ...[...(allowances.explicitDenyRead?.globRoots.values() ?? [])].flat(),
      ]),
      sessionGrants.effectiveAllowRead(config, cwd, allowances),
    );

    return assembleLandstripPolicy({
      network: {
        ...config.network,
        allowUnixSockets: sessionGrants.effectiveUnixSockets(config.network.allowUnixSockets),
      },
      filesystem: {
        ...readPolicy,
        denyReadAlways: mergeArray(config.filesystem.denyReadAlways, allowances.protectedPaths),
        allowWrite: sessionGrants.effectiveAllowWrite(config, allowances),
        denyWrite: mergeArray(config.filesystem.denyWrite, allowances.protectedPaths),
        denyWriteAlways: mergeArray(config.filesystem.denyWriteAlways, allowances.protectedPaths),
      },
      macos:
        allowances.darwinLogTag !== undefined
          ? { ...config.macos, logTag: allowances.darwinLogTag }
          : config.macos,
      windows: config.windows,
      httpProxyPort: proxyPort,
    });
  }

  function writePolicyFile(
    cwd: string,
    proxyPort: number | null,
    audience: PolicyAudience,
    allowances: ExecutionAllowances,
    config: LoadedSandboxConfig,
  ): { dir: string; path: string } {
    return writeLandstripPolicyFile(
      buildLandstripPolicy(cwd, proxyPort, audience, allowances, config),
      'pi-landstrip-',
    );
  }

  function loadLaunch(ctx: ExtensionContext): Launch<'run'> {
    const { globalPath, projectPath } = getPiConfigPaths(ctx.cwd, 'launch.json');
    return loadPluginLaunch(globalPath, isProjectTrusted(ctx) ? projectPath : undefined);
  }

  function withTimeout(launch: Launch<'run'>, timeoutMs?: number): Launch<'run'> {
    const limit = launch.supervision?.timeoutMs;
    if (timeoutMs === undefined || timeoutMs === 0 || (limit !== undefined && limit <= timeoutMs)) {
      return launch;
    }
    return { ...launch, supervision: { ...launch.supervision, timeoutMs } };
  }

  async function startProxy(
    ctx: ExtensionContext,
    allowances: ExecutionAllowances,
    shields: ShieldSelection,
    signal?: AbortSignal,
  ) {
    const { token, authorization } = createProxyCredentials();
    const shutdown = new AbortController();
    const proxySignal = signal ? AbortSignal.any([signal, shutdown.signal]) : shutdown.signal;
    const domainPrompts = new Map<
      string,
      { controller: AbortController; waiters: Set<(decision: Promise<boolean>) => void> }
    >();

    async function isDomainAllowed(domain: string, clientSignal: AbortSignal): Promise<boolean> {
      if (proxySignal.aborted || clientSignal.aborted) return false;
      const current = () => currentDomainAccess(ctx, domain, allowances);
      const immediate = current();
      if (immediate !== undefined || !ctx.hasUI) return immediate ?? false;

      let prompt = domainPrompts.get(domain);
      if (!prompt) {
        const controller = new AbortController();
        const waiters = new Set<(decision: Promise<boolean>) => void>();
        prompt = { controller, waiters };
        domainPrompts.set(domain, prompt);
        const promptSignal = AbortSignal.any([proxySignal, controller.signal]);
        const decision = promptDomainAccess(ctx, domain, allowances, current, promptSignal);
        const settleWaiters = () => {
          if (domainPrompts.get(domain)?.controller === controller) domainPrompts.delete(domain);
          for (const waiter of waiters) waiter(decision);
        };
        void decision.then(settleWaiters, settleWaiters);
      }

      const { controller, waiters } = prompt;
      const allowed = await new Promise<boolean>((resolve) => {
        const resolveClient = (decision: Promise<boolean>) => {
          clientSignal.removeEventListener('abort', cancelClient);
          resolve(decision);
        };
        const cancelClient = () => {
          waiters.delete(resolveClient);
          // Other connected clients still need the shared prompt.
          if (waiters.size === 0) {
            domainPrompts.delete(domain);
            controller.abort();
          }
          resolve(false);
        };
        waiters.add(resolveClient);
        clientSignal.addEventListener('abort', cancelClient, { once: true });
      });
      return allowed && !proxySignal.aborted && !clientSignal.aborted && current() === true;
    }

    const connectActivity = {
      permission: 'checking domain permission',
      dns: 'resolving the destination',
      upstream: 'connecting upstream',
    };
    const reportedConnectFailures = new Set<string>();
    const proxy = await startFilterProxy({
      isDomainAllowed,
      onConnectFailure(stage, reason) {
        if (signal?.aborted) return;
        if (stage === 'permission' && reason === 'client-disconnected') return;
        const description = reason === 'client-disconnected' ? 'client disconnected' : 'failed';
        const message = `HTTPS proxy: ${description} while ${connectActivity[stage]}.`;
        if (reportedConnectFailures.has(message)) return;
        reportedConnectFailures.add(message);
        notify(ctx, message, 'warning');
      },
      authorization,
      portRange:
        shields[0] === 'restricted-user' ? await restrictedUserProxyPortRange(signal) : undefined,
    });
    return {
      token,
      port: proxy.port,
      stop: () => {
        const stopped = proxy.stop();
        shutdown.abort();
        return stopped;
      },
    };
  }

  type MonitorQueryResult =
    | { action: 'allow'; granted?: true }
    | { action: 'deny'; reason: 'unprompted' | 'rejected' | 'hard-deny' };

  async function resolveMonitorQuery(
    trap: Question | (FilesystemToolAccess & { kind: 'filesystem'; retryCommand?: string }),
    ctx: ExtensionContext,
    cwd: string,
    allowances: ExecutionAllowances,
    promptOnBlock: boolean,
    signal?: AbortSignal,
    readScope?: string,
  ): Promise<MonitorQueryResult> {
    // Config paths cannot represent an arbitrary native byte string.
    if (
      'question' in trap &&
      (trap.kind === 'filesystem' ? trap.pathBytes !== undefined : trap.targetBytes !== undefined)
    ) {
      return { action: 'deny', reason: 'hard-deny' };
    }
    // Non-loopback IP endpoints only carry address:port and can only be granted
    // for the current command or session. Filesystem Unix domain sockets carry
    // their socket path and can also be persisted to network.allowUnixSockets.
    if (trap.kind !== 'filesystem') {
      const isUnixSocket = isAbsolute(trap.target);
      const socketPath = isUnixSocket ? normalizeBlockedPath(trap.target, cwd) : trap.target;
      const key = `${trap.operation}\u0000${socketPath}`;
      const current = (): MonitorQueryResult | undefined => {
        const verdict = allowances.targetVerdicts.get(key);
        if (verdict === 'deny') return { action: 'deny', reason: 'rejected' };
        if (verdict === 'allow' || sessionGrants.hasTarget(key)) {
          return { action: 'allow' };
        }
        if (isUnixSocket) {
          const config = loadConfig(ctx);
          if (
            config.network.allowAllUnixSockets ||
            matchesPattern(
              socketPath,
              sessionGrants.effectiveUnixSockets(config.network.allowUnixSockets),
              cwd,
            )
          ) {
            return { action: 'allow' };
          }
        }
        return undefined;
      };
      if (!ctx.hasUI || !promptOnBlock) {
        return current() ?? { action: 'deny', reason: 'unprompted' };
      }

      return permissionPrompts.resolve(
        current,
        async (promptSignal) => {
          const store = isUnixSocket ? new SandboxConfigStore(ctx.cwd) : undefined;
          const choice = await new PermissionPanel({
            title: isUnixSocket ? 'Unix socket permission' : 'Network permission',
            label: allowances.permissionPromptLabel,
            requests: [{ permission: trap.operation, resource: socketPath }],
            once: 'run',
            limit: store ?? 'session',
          }).ask(ctx, promptSignal);
          if (choice === 'abort' || promptSignal.aborted) {
            if (!promptSignal.aborted) allowances.targetVerdicts.set(key, 'deny');
            return { action: 'deny', reason: 'rejected' };
          }
          if (store) {
            try {
              await store.persistGrant(
                choice,
                isProjectTrusted(ctx),
                'allowUnixSockets',
                [socketPath],
                promptSignal,
              );
              if (promptSignal.aborted) return { action: 'deny', reason: 'rejected' };
              sessionGrants.grantUnixSocket(choice, socketPath, key, allowances);
            } catch (error) {
              if (!promptSignal.aborted) allowances.targetVerdicts.set(key, 'deny');
              throw error;
            }
          } else {
            sessionGrants.grantTarget(choice, key, allowances);
          }
          return { action: 'allow' };
        },
        signal,
      );
    }

    const path = normalizeBlockedPath(trap.path, cwd);
    const isBind = 'syscall' in trap && trap.syscall === 'bind';
    // String permissions interpret metacharacters as globs. Leave such an
    // approval in the broker's exact-path cache for this invocation only.
    const onceOnly = isBind && /[*?[\]\uFFFD]/.test(path);
    const current = (): MonitorQueryResult | undefined => {
      if (matchesPattern(path, allowances.protectedPaths ?? [], cwd)) {
        return { action: 'deny', reason: 'hard-deny' };
      }
      const config = loadConfig(ctx);
      if (trap.operation === 'write') {
        const allowWrite = sessionGrants.effectiveAllowWrite(config, allowances);
        const decision = evaluateWriteAccess(
          path,
          { ...config.filesystem, allowWrite },
          { baseDirectory: cwd },
        );
        if (decision === 'deny') return { action: 'deny', reason: 'hard-deny' };
        return decision === 'allow' ? { action: 'allow' } : undefined;
      }
      if (matchesPattern(path, config.filesystem.denyReadAlways, cwd)) {
        return { action: 'deny', reason: 'hard-deny' };
      }
      if (
        allowances.explicitDenyRead &&
        matchesPattern(
          path,
          mergeArray(allowances.explicitDenyRead.patterns, config.explicitDenyRead),
          cwd,
          allowances.explicitDenyRead.globRoots,
        )
      ) {
        return isPathReadAllowed(
          path,
          sessionGrants.explicitAllowRead(
            config.explicitAllowRead,
            allowances.explicitDenyRead.approvedPaths,
          ),
          mergeArray(config.explicitDenyRead, [
            ...allowances.explicitDenyRead.patterns,
            ...[...allowances.explicitDenyRead.globRoots.values()].flat(),
          ]),
          cwd,
          { requireAllowMatch: true },
        )
          ? { action: 'allow' }
          : undefined;
      }
      return isPathReadAllowed(
        path,
        sessionGrants.effectiveAllowRead(config, cwd, allowances),
        getEffectiveDenyRead(config, cwd),
        cwd,
      )
        ? { action: 'allow' }
        : undefined;
    };
    if (!ctx.hasUI || !promptOnBlock) {
      return current() ?? { action: 'deny', reason: 'unprompted' };
    }

    return permissionPrompts.resolve(
      current,
      async (promptSignal) => {
        const config = loadConfig(ctx);
        const read = trap.operation === 'read';
        const denied = read
          ? matchesPattern(path, config.filesystem.denyRead, cwd)
          : matchesWriteDenyPattern(
              path,
              config.filesystem.denyWrite,
              cwd,
              sessionGrants.effectiveAllowWrite(config, allowances),
            );
        const allowed = await askFilesystem(
          ctx,
          cwd,
          config,
          [{ operation: trap.operation, path }],
          promptSignal,
          {
            allowances,
            scope: isBind ? path : readScope,
            retryCommand: 'retryCommand' in trap ? trap.retryCommand : undefined,
            onceOnly,
            note: denied
              ? `Approval overrides ${read ? 'denyRead' : 'denyWrite'}${onceOnly ? ' for this run only' : ''}.`
              : `Not in ${read ? 'allowRead' : 'allowWrite'}.`,
          },
        );
        return allowed
          ? { action: 'allow', granted: true }
          : { action: 'deny', reason: 'rejected' };
      },
      signal,
    );
  }

  function attachWorkerMonitor(
    socket: NetSocket,
    ctx: ExtensionContext,
    cwd: string,
    allowances: ExecutionAllowances,
    signal?: AbortSignal,
  ): void {
    const reportedErrors = new Map<string, number>();
    let retainedBytes = 0;
    const reportMonitorError = (message: string): void => {
      if (reportedErrors.has(message)) return;
      // Bound the deduplication history, not the errors delivered to the user.
      const bytes = Buffer.byteLength(message) + 1;
      if (bytes <= DIAGNOSTIC_LIMIT_BYTES) {
        for (const [oldest, size] of reportedErrors) {
          if (retainedBytes + bytes <= DIAGNOSTIC_LIMIT_BYTES) break;
          reportedErrors.delete(oldest);
          retainedBytes -= size;
        }
        reportedErrors.set(message, bytes);
        retainedBytes += bytes;
      }
      notify(ctx, message, 'error');
      if (!ctx.hasUI) console.error(`pi-landstrip: ${message}`);
    };
    attachMonitor(socket, {
      async onQuestion(trap, connectionSignal) {
        const querySignal = signal ? AbortSignal.any([signal, connectionSignal]) : connectionSignal;
        if (querySignal.aborted) return 'deny';
        try {
          const result = await resolveMonitorQuery(trap, ctx, cwd, allowances, true, querySignal);
          return querySignal.aborted ? 'deny' : result.action;
        } catch (error) {
          if (querySignal.aborted) return 'deny';
          const message = formatError(error);
          if (message !== 'Permission request cancelled') {
            const target = isFilesystemDenial(trap) ? trap.path : trap.target;
            reportMonitorError(
              `Sandbox permission request failed (${trap.operation} "${target}"): ${message}`,
            );
          }
          return 'deny';
        }
      },
      onReport(trap) {
        if (signal?.aborted) return;
        if (
          isFilesystemDenial(trap) &&
          matchesPattern(normalizeBlockedPath(trap.path, cwd), allowances.protectedPaths ?? [], cwd)
        ) {
          return;
        }
        reportMonitorError(formatMonitorEvent(trap));
      },
      onError(error) {
        if (!signal?.aborted) {
          reportMonitorError(`Worker monitor protocol failed: ${formatError(error)}`);
        }
      },
    });
  }

  // Seatbelt cannot extend the running worker's read policy after a failed PATH lookup.
  async function requestWorkerToolchain(
    { ctx, cwd, env, signal }: LandstripRpcWorkerOptions,
    allowances: ExecutionAllowances,
  ): Promise<void> {
    const candidates = rustWorkerReadPaths(cwd, env);
    if (!candidates.length) return;
    const pending = () => {
      const config = loadConfig(ctx);
      const hardDenies = mergeArray(config.filesystem.denyReadAlways, allowances.protectedPaths);
      const reads = sessionGrants.effectiveAllowRead(config, cwd, allowances);
      return candidates.filter(
        (path) =>
          !matchesPattern(path, hardDenies, cwd) &&
          !isPathReadAllowed(path, reads, config.filesystem.denyRead, cwd),
      );
    };
    await permissionPrompts.resolve(
      () => (pending().length ? undefined : true),
      async (promptSignal) => {
        const paths = pending();
        if (!paths.length) return true;
        const choice = await new PermissionPanel({
          title: 'Rust toolchain and dependency caches',
          label: allowances.permissionPromptLabel,
          requests: paths.map((resource) => ({ permission: 'read', resource })),
          note: 'Keep blocked to start the worker without this access.',
          once: 'run',
          limit: 'session',
        }).ask(ctx, promptSignal);
        if (choice === 'abort' || promptSignal.aborted) return false;
        sessionGrants.grantRead(choice, paths, allowances);
        return true;
      },
      signal,
    );
  }
  async function prepareManagedProcess(
    input: LandstripRpcWorkerOptions,
    launch: 'process' | 'rpc-worker',
  ): Promise<LandstripRpcWorkerLaunch> {
    if (input.signal?.aborted) throw new Error('Task cancelled');
    if (!Array.isArray(input.args) || !isRecord(input.env)) {
      throw new TypeError('Expected process arguments and environment');
    }
    const options = { ...input, args: [...input.args], env: { ...input.env } };
    if (typeof options.command !== 'string' || !options.command.trim()) {
      throw new TypeError('Process command must not be empty');
    }
    if (typeof options.cwd !== 'string' || !options.cwd) {
      throw new TypeError('Process working directory must not be empty');
    }
    if (options.args.some((arg) => typeof arg !== 'string')) {
      throw new TypeError('Process arguments must be strings');
    }
    if (
      Object.values(options.env).some((entry) => entry !== undefined && typeof entry !== 'string')
    ) {
      throw new TypeError('Process environment values must be strings or undefined');
    }
    const config = ensureManaged(options.ctx);
    const workerLaunch = loadLaunch(options.ctx);
    const shields = sandboxShields(config);
    let startupAllowances: ExecutionAllowances | undefined;
    if (shields.length > 0) {
      const allowances: ExecutionAllowances = {
        permissionPromptLabel: options.permissionPromptLabel,
        domains: [...(options.domains ?? [])],
        readPaths: [...options.readPaths],
        writePaths: [...options.writePaths],
        targetVerdicts: new Map(),
        protectedPaths: [
          ...new Set(
            (options.protectedPaths ?? []).flatMap((path) => {
              if (hasGlobMagic(path)) {
                throw new Error(
                  `Worker protected path "${path}" must be a concrete path, not a glob`,
                );
              }
              return [expandPath(path, options.cwd), canonicalizePath(path, options.cwd)];
            }),
          ),
        ],
      };
      const processAllowances = withWindowsProcessReadAccess(
        allowances,
        options.command,
        options.cwd,
      );
      const explicitDenyGlobRoots = new Map<string, string[]>();
      processAllowances.explicitDenyRead = {
        patterns: config.explicitDenyRead,
        globRoots: explicitDenyGlobRoots,
        approvedPaths: [],
      };
      const startupPaths = [
        ...new Set([options.cwd, options.command, ...processAllowances.readPaths]),
      ];
      for (const path of startupPaths) {
        if (hasGlobMagic(path)) {
          throw new Error(`Worker startup read path "${path}" must be a concrete path, not a glob`);
        }
        if (
          matchesPattern(
            path,
            mergeArray(config.filesystem.denyReadAlways, processAllowances.protectedPaths),
            options.cwd,
          )
        ) {
          throw new Error(`Worker startup read path "${path}" is denied by sandbox policy`);
        }
      }
      for (const path of startupPaths) {
        const result = await resolveMonitorQuery(
          { kind: 'filesystem', operation: 'read', path },
          options.ctx,
          options.cwd,
          processAllowances,
          true,
          options.signal,
          normalizeBlockedPath(path, options.cwd),
        );
        if (result.action !== 'allow') {
          throw new Error(`Worker startup read access denied: ${path} (${result.reason})`);
        }
      }
      if (
        process.platform === 'darwin' &&
        options.hasBash &&
        options.ctx.hasUI &&
        isProjectTrusted(options.ctx)
      ) {
        await requestWorkerToolchain(options, processAllowances);
      }
      startupAllowances = processAllowances;
    }
    const processAllowances = startupAllowances;
    const proxy =
      processAllowances && shouldStartProxy(config, shields)
        ? await startProxy(options.ctx, processAllowances, shields, options.signal)
        : null;
    let policy: ReturnType<typeof writePolicyFile> | undefined;
    let monitorSocket: NetSocket | undefined;
    let childEnd: NetSocket | undefined;
    let monitorPipe: MonitorPipe | undefined;
    let preparedJob: ManagedJob | undefined;
    let disposed = false;
    const closeMonitorPipe = () => {
      monitorPipe?.close();
      monitorPipe = undefined;
    };
    const pendingReleases = new Set<() => unknown>([
      () => preparedJob?.stop(),
      closeMonitorPipe,
      () => monitorSocket?.destroy(),
      () => childEnd?.destroy(),
      () => {
        if (policy) rmSync(policy.dir, { recursive: true, force: true });
      },
      () => proxy?.stop(),
    ]);
    const cleanup = async (): Promise<unknown[]> => {
      const errors: unknown[] = [];
      for (const release of pendingReleases) {
        try {
          await release();
          pendingReleases.delete(release);
        } catch (error) {
          errors.push(error);
        }
      }
      return errors;
    };
    try {
      if (options.signal?.aborted) throw new Error('Task cancelled');
      if (processAllowances) {
        const policyProxyPort = shields[0] === 'appcontainer' ? null : (proxy?.port ?? null);
        policy = writePolicyFile(options.cwd, policyProxyPort, 'worker', processAllowances, config);
        const attachSocket = (socket: NetSocket): void => {
          monitorSocket = socket;
          attachWorkerMonitor(socket, options.ctx, options.cwd, processAllowances, options.signal);
        };
        if (process.platform !== 'win32') {
          [monitorSocket, childEnd] = await createMonitorPair();
          if (options.signal?.aborted) throw new Error('Task cancelled');
          attachSocket(monitorSocket);
        } else {
          const pipe = await MonitorPipe.listen();
          monitorPipe = pipe;
          if (options.signal?.aborted) throw new Error('Task cancelled');
          void pipe.accepted().then((socket) => {
            if (!socket) return;
            if (disposed) socket.destroy();
            else attachSocket(socket);
          });
        }
      }
    } catch (error) {
      const cleanupErrors = await cleanup();
      if (cleanupErrors.length > 0) {
        throw new AggregateError(
          [error, ...cleanupErrors],
          'Landstrip process preparation cleanup failed',
        );
      }
      throw error;
    }

    const workerPolicy = policy;
    const workerEnv = processAllowances
      ? createProxyEnvironment(proxy?.port ?? null, {
          token: proxy?.token,
          baseEnv: options.env,
        })
      : options.env;
    const separateEnv =
      launch === 'rpc-worker' &&
      process.platform === 'linux' &&
      (shields.length === 0 || (shields.length === 1 && shields[0] === 'container'));
    const launcherEnv = separateEnv
      ? {
          DBUS_SESSION_BUS_ADDRESS: process.env.DBUS_SESSION_BUS_ADDRESS,
          DBUS_SYSTEM_BUS_ADDRESS: process.env.DBUS_SYSTEM_BUS_ADDRESS,
          HOME: process.env.HOME,
          PATH: process.env.PATH,
          XDG_CACHE_HOME: process.env.XDG_CACHE_HOME,
          XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR,
        }
      : createLandstripLauncherEnvironment(workerEnv);
    let spawned = false;
    let disposePromise: Promise<void> | undefined;
    const spawnWorker: RpcSpawn = (spawnOptions) => {
      if (disposed) throw new Error('Prepared process has been disposed');
      if (spawned) throw new Error('Prepared process can only be spawned once');
      spawned = true;
      const { authPipe } = spawnOptions;
      if (authPipe && process.platform === 'win32') {
        throw new Error('Authenticated workers require inherited Unix file descriptors');
      }
      const stdio: StdioOptions = ['pipe', 'pipe', 'pipe'];
      if (childEnd || authPipe) stdio.push(childEnd ?? 'ignore');
      if (authPipe) {
        stdio.push('pipe');
      }
      const landstripArgs = buildLandstripRunArgs(
        workerPolicy?.path,
        options.command,
        options.args,
        {
          shields,
          ...(authPipe ? { inheritFd: WORKER_AUTH_FD } : {}),
          ...(childEnd ? { monitorFd: 3 } : {}),
          ...(monitorPipe ? { monitorPipe } : {}),
        },
      );
      const job = runJob(landstripArgs, {
        cwd: options.cwd,
        env: launcherEnv,
        ...(separateEnv ? { payloadEnv: workerEnv } : {}),
        uid: spawnOptions.uid,
        gid: spawnOptions.gid,
        windowsHide: spawnOptions.windowsHide,
        launch: withTimeout(workerLaunch, spawnOptions.timeout),
        stdio,
      });
      preparedJob = job;
      childEnd?.destroy();
      childEnd = undefined;
      // Landstrip connects before it starts the command, so stop accepting
      // once it is gone.
      job.child.once('exit', closeMonitorPipe);
      return job;
    };

    return {
      spawn: spawnWorker,
      dispose() {
        disposed = true;
        disposePromise ??= Promise.resolve()
          .then(cleanup)
          .then((errors) => {
            if (errors.length > 0) {
              throw new AggregateError(errors, 'Landstrip process disposal cleanup failed');
            }
          })
          .catch((error) => {
            disposePromise = undefined;
            throw error;
          });
        return disposePromise;
      },
    };
  }

  async function prepareProcess(
    options: LandstripProcessOptions,
  ): Promise<LandstripPreparedProcess> {
    const prepared = await prepareManagedProcess(
      {
        ...options,
        env: options.env ?? process.env,
        readPaths: options.readPaths ?? [],
        writePaths: options.writePaths ?? [],
      },
      'process',
    );
    return {
      dispose: prepared.dispose,
      spawn(spawnOptions = {}) {
        if (
          !isRecord(spawnOptions) ||
          'stdio' in spawnOptions ||
          'authPipe' in spawnOptions ||
          Object.keys(spawnOptions).some(
            (key) => !['gid', 'signal', 'timeout', 'uid', 'windowsHide'].includes(key),
          )
        ) {
          throw new TypeError('Invalid Landstrip spawn options');
        }
        const { gid, signal, timeout, uid, windowsHide } = spawnOptions;
        signal?.throwIfAborted();
        const job = prepared.spawn({ authPipe: false, gid, timeout, uid, windowsHide });
        if (signal) {
          const abort = () => void job.stop().catch((error) => job.child.emit('error', error));
          signal.addEventListener('abort', abort, { once: true });
          job.child.once('close', () => signal.removeEventListener('abort', abort));
        }
        return job.child;
      },
    };
  }

  async function rethrowAfterCleanup(error: unknown, cleanup: () => unknown): Promise<never> {
    try {
      await cleanup();
    } catch (cleanupError) {
      throw new AggregateError([error, cleanupError], 'Shell execution and cleanup failed');
    }
    throw error;
  }
  function createShellAttempt(
    ctx: ExtensionContext,
    callbacks: ShellOptions,
    allowances: ExecutionAllowances,
    config: LoadedSandboxConfig,
    shields: ShieldSelection,
  ): { exec(...args: Parameters<BashOperations['exec']>): Promise<ShellOutcome> } {
    return {
      async exec(command, cwd, { onData, signal, timeout, env }) {
        if (signal?.aborted) throw new Error('aborted');
        if (!existsSync(cwd)) throw new Error(`Working directory does not exist: ${cwd}`);
        const launch = withTimeout(
          loadLaunch(ctx),
          timeout !== undefined && timeout > 0 ? Math.ceil(timeout * 1000) : undefined,
        );
        const timeoutMs = launch.supervision?.timeoutMs;

        const provider = activeShellProvider();
        const shielded = shields.length > 0;
        // Both the proxy and monitor ask on behalf of this attempt only.
        const execAbort = new AbortController();
        const querySignal = signal ? AbortSignal.any([signal, execAbort.signal]) : execAbort.signal;
        const proxy = shouldStartProxy(config, shields)
          ? await startProxy(ctx, allowances, shields, querySignal)
          : null;

        let policy: ReturnType<typeof writePolicyFile> | undefined;
        let invocation: LandstripShellInvocation | undefined;
        let monitorPipe: MonitorPipe | undefined;
        let processAllowances = allowances;
        let teardownPromise: Promise<void> | undefined;
        const teardownResources = (): Promise<void> => {
          execAbort.abort();
          teardownPromise ??= Promise.allSettled([
            Promise.resolve().then(() => invocation?.dispose?.()),
            Promise.resolve().then(() => {
              if (policy) rmSync(policy.dir, { recursive: true, force: true });
            }),
            Promise.resolve().then(() => proxy?.stop()),
            Promise.resolve().then(() => monitorPipe?.close()),
          ]).then((results) => {
            const errors = results.flatMap((result) =>
              result.status === 'rejected' ? [result.reason] : [],
            );
            if (errors.length) throw new AggregateError(errors, 'Shell cleanup failed');
          });
          return teardownPromise;
        };

        let landstripArgs: string[];
        try {
          invocation = await provider.prepare({
            command,
            cwd,
            env: {
              ...process.env,
              ...env,
              PWD: resolve(cwd),
              ...(proxy && createProxyEnvironment(proxy.port, { token: proxy.token })),
            },
            signal,
          });
          if (!invocation.executable.trim()) {
            throw new Error(`Shell provider "${provider.id}" returned an empty executable`);
          }
          if (signal?.aborted) throw new Error('aborted');
          if (shielded) {
            const darwinLogTag =
              process.platform === 'darwin'
                ? createDarwinLogTag('pi-landstrip', config.macos?.logTag)
                : undefined;
            processAllowances = {
              ...allowances,
              ...(darwinLogTag ? { darwinLogTag } : {}),
              readPaths: [...allowances.readPaths, ...(invocation.readPaths ?? [])],
            };
            processAllowances = withWindowsProcessReadAccess(
              processAllowances,
              invocation.executable,
              cwd,
            );
            const policyProxyPort = shields[0] === 'appcontainer' ? null : (proxy?.port ?? null);
            policy = writePolicyFile(cwd, policyProxyPort, 'shell', processAllowances, config);
            if (process.platform === 'win32') monitorPipe = await MonitorPipe.listen();
          }
          landstripArgs = buildLandstripRunArgs(
            policy?.path,
            invocation.executable,
            invocation.args,
            {
              shields,
              ...(monitorPipe ? { monitorPipe } : shielded ? { monitorFd: 3 } : {}),
            },
          );
        } catch (error) {
          return rethrowAfterCleanup(error, teardownResources);
        }

        return new Promise((resolvePromise, reject) => {
          let pendingSocketPair: [NetSocket, NetSocket] | undefined;
          (async () => {
            let cleaned = false;
            let monitorSocket: NetSocket | undefined;
            let childEnd: NetSocket | undefined;
            if (shielded && process.platform !== 'win32') {
              pendingSocketPair = await createMonitorPair();
              [monitorSocket, childEnd] = pendingSocketPair;
            }
            if (signal?.aborted) throw new Error('aborted');
            const cleanup = async () => {
              if (cleaned) return;
              cleaned = true;
              signal?.removeEventListener('abort', onAbort);
              monitorSocket?.destroy();
              await teardownResources();
            };

            const stdio: StdioOptions = childEnd
              ? ['ignore', 'pipe', 'pipe', childEnd]
              : ['ignore', 'pipe', 'pipe'];
            const job = runJob(landstripArgs, {
              cwd,
              env: createLandstripLauncherEnvironment(invocation.launcherEnv),
              launch,
              stdio,
            });
            const { child } = job;

            // Child has dup'd its end; parent can close its copy.
            childEnd?.destroy();
            pendingSocketPair = undefined;

            function onAbort(): void {
              execAbort.abort();
              void job.stop().catch(onChildError);
            }

            signal?.addEventListener('abort', onAbort, { once: true });
            if (signal?.aborted) onAbort();
            const stderr = new DiagnosticTail();
            let messageBytes = 0;
            const blocked: ShellOutcome['blocked'] = {};
            const messages = new Map<string, MonitorEvent['kind']>();
            let rejected = false;

            let execSettled = false;
            let childExited = false;
            let childExitCode: number | null = null;
            let postExitTimer: NodeJS.Timeout | undefined;
            let stdoutEnded = child.stdout === null;
            let stderrEnded = child.stderr === null;
            let monitorEnded = monitorSocket === undefined && monitorPipe === undefined;
            const reportMonitorEvent = (event: MonitorEvent): void => {
              if (execSettled || signal?.aborted) return;
              if (ctx.hasUI || callbacks.onMonitorMessages) {
                if (isFilesystemDenial(event) && event.pathBytes === undefined) {
                  blocked[event.operation] ??= normalizeBlockedPath(event.path, cwd);
                }
                if (messageBytes < DIAGNOSTIC_LIMIT_BYTES) {
                  const message = formatMonitorEvent(event);
                  if (!messages.has(message)) {
                    messageBytes += Buffer.byteLength(message) + 1;
                    if (messageBytes <= DIAGNOSTIC_LIMIT_BYTES) messages.set(message, event.kind);
                    else messages.set('[Further sandbox diagnostics omitted]', event.kind);
                  }
                }
              }
              callbacks.onErrorFd?.(Buffer.from(serializeMonitorEvent(event), 'utf8'));
            };

            const reportMonitorFailure = (message: string): void => {
              reportMonitorEvent({
                kind: 'failure',
                error: 'io.github.landstrip.Sandbox.InternalError',
                parameters: { diagnostic: { message } },
              });
            };

            const settleExec = (): boolean => {
              if (execSettled) return false;
              execSettled = true;
              execAbort.abort();
              if (postExitTimer) clearTimeout(postExitTimer);
              child.stdout?.destroy();
              child.stderr?.destroy();
              return true;
            };

            const finalizeExec = (code: number | null): void => {
              if (!settleExec()) return;
              void (async () => {
                await cleanup();
                if (messages.size) callbacks.onMonitorMessages?.([...messages.keys()].join('\n'));
                if (signal?.aborted) {
                  reject(new Error('aborted'));
                  return;
                }
                if (
                  code === 124 &&
                  timeoutMs !== undefined &&
                  (await job.get()).state === 'timedOut'
                ) {
                  reject(new Error(`timeout:${timeoutMs / 1000}`));
                  return;
                }

                // Structured traps are trusted only from the trap socket; on
                // macOS query correlated Seatbelt unified logs, and on Windows
                // fall back to native kernel-denial text from stderr.
                const seatbeltDenials =
                  code !== 0 &&
                  ctx.hasUI &&
                  process.platform === 'darwin' &&
                  processAllowances.darwinLogTag !== undefined
                    ? await querySeatbeltDenials(processAllowances.darwinLogTag, { cwd })
                    : [];
                const output = stderr.toString();
                if (
                  shielded &&
                  ctx.hasUI &&
                  !blocked.read &&
                  !blocked.write &&
                  !findReportedSeatbeltDenial(seatbeltDenials, output) &&
                  !extractNativeDeniedPath(output, cwd)
                ) {
                  const denials: string[] = [];
                  const failures: string[] = [];
                  for (const [message, kind] of messages) {
                    if (kind === 'failure') failures.push(message);
                    else denials.push(message);
                  }
                  const nonFsSeatbeltDenials = seatbeltDenials.filter(
                    (denial) => denial.kind !== 'filesystem',
                  );
                  if (denials.length > 0) {
                    const formatted = denials.join('\n');
                    notify(ctx, `Sandbox blocked an operation: ${formatted}`, 'warning');
                  } else if (nonFsSeatbeltDenials.length > 0) {
                    const summary = nonFsSeatbeltDenials
                      .map((denial) =>
                        denial.kind === 'mach'
                          ? `${denial.action} ${denial.service}`
                          : `${denial.action} ${denial.target}`,
                      )
                      .join(', ');
                    notify(ctx, `Sandbox blocked an operation: ${summary}`, 'warning');
                  }

                  if (failures.length > 0) {
                    notify(ctx, `Sandbox failed: ${failures.join('\n')}`, 'error');
                  }
                }

                resolvePromise({
                  exitCode: code,
                  stderr: output,
                  blocked,
                  seatbeltDenials,
                  rejected,
                });
              })().catch(reject);
            };

            const maybeFinalizeAfterExit = (): void => {
              if (childExited && !execSettled && stdoutEnded && stderrEnded && monitorEnded) {
                finalizeExec(childExitCode);
              }
            };

            const onStdoutEnd = (): void => {
              stdoutEnded = true;
              maybeFinalizeAfterExit();
            };

            const onStderrEnd = (): void => {
              stderrEnded = true;
              maybeFinalizeAfterExit();
            };

            const onMonitorEnd = (): void => {
              if (monitorEnded) return;
              monitorEnded = true;
              maybeFinalizeAfterExit();
            };

            child.stdout?.on('data', onData);
            child.stderr?.on('data', (data: Buffer) => {
              if (ctx.hasUI) stderr.append(data);
              onData(data);
            });
            child.stdout?.once('end', onStdoutEnd);
            child.stdout?.once('close', onStdoutEnd);
            child.stderr?.once('end', onStderrEnd);
            child.stderr?.once('close', onStderrEnd);

            const attachSocket = (socket: NetSocket): void => {
              monitorSocket = socket;
              attachMonitor(socket, {
                async onQuestion(trap, connectionSignal) {
                  const promptSignal = AbortSignal.any([querySignal, connectionSignal]);
                  if (promptSignal.aborted) return 'deny';
                  try {
                    const result = await resolveMonitorQuery(
                      trap,
                      ctx,
                      cwd,
                      processAllowances,
                      callbacks.promptOnBlock === true,
                      promptSignal,
                    );
                    if (promptSignal.aborted) return 'deny';
                    if (result.action === 'deny' && result.reason === 'rejected') rejected = true;
                    return result.action;
                  } catch (error) {
                    if (promptSignal.aborted) return 'deny';
                    rejected = true;
                    const detail = formatError(error);
                    if (detail !== 'Permission request cancelled') {
                      const target = isFilesystemDenial(trap) ? trap.path : trap.target;
                      const message = `Sandbox permission request failed (${trap.operation} "${target}"): ${detail}`;
                      reportMonitorFailure(message);
                      if (!promptSignal.aborted) {
                        onData(Buffer.from(`pi-landstrip: ${message}\n`, 'utf8'));
                      }
                    }
                    return 'deny';
                  }
                },
                onReport: reportMonitorEvent,
                onError(error) {
                  if (execSettled || signal?.aborted) return;
                  rejected = true;
                  reportMonitorFailure(`Monitor protocol failed: ${formatError(error)}`);
                  onAbort();
                },
                onClose: onMonitorEnd,
              });
            };
            if (monitorSocket) attachSocket(monitorSocket);
            void monitorPipe?.accepted().then((socket) => {
              if (!socket) onMonitorEnd();
              else if (cleaned) socket.destroy();
              else attachSocket(socket);
            });

            function onChildError(error: unknown): void {
              if (!settleExec()) return;
              void rethrowAfterCleanup(error, cleanup).catch(reject);
            }
            child.on('error', onChildError);

            child.once('exit', (code) => {
              // Landstrip connects before it starts the command.
              monitorPipe?.close();
              childExited = true;
              childExitCode = code;
              execAbort.abort();
              maybeFinalizeAfterExit();
              if (!execSettled) {
                postExitTimer = setTimeout(() => finalizeExec(code), EXIT_STDIO_GRACE_MS);
              }
            });
            child.once('close', (code) => {
              childExited = true;
              childExitCode ??= code;
              stdoutEnded = true;
              stderrEnded = true;
              execAbort.abort();
              maybeFinalizeAfterExit();
              if (!execSettled && !postExitTimer) {
                postExitTimer = setTimeout(() => finalizeExec(childExitCode), EXIT_STDIO_GRACE_MS);
              }
            });
          })().catch((error: unknown) => {
            // A failure before the child is wired (for example, creating the trap
            // channel) never reaches cleanup(), so free temporary resources here.
            pendingSocketPair?.forEach((socket) => socket.destroy());
            void rethrowAfterCleanup(error, teardownResources).catch(reject);
          });
        });
      },
    };
  }

  function retryableAccess(
    { blocked, stderr, seatbeltDenials }: ShellOutcome,
    command: string,
    cwd: string,
    ctx: ExtensionContext,
    allowances: ExecutionAllowances,
  ): FilesystemToolAccess | undefined {
    const write =
      blocked.write ??
      findReportedSeatbeltDenial(seatbeltDenials, stderr, 'write')?.path ??
      extractNativeWriteDeniedPath(stderr, cwd, command);
    if (write) return { operation: 'write', path: write };

    const config = loadConfig(ctx);
    if (!enforcesShellReadPolicy(config.shell.readAccess)) return;
    const read =
      blocked.read ??
      findReportedSeatbeltDenial(seatbeltDenials, stderr, 'read')?.path ??
      extractRetryableNativeReadDeniedPath(
        stderr,
        cwd,
        sessionGrants.effectiveAllowRead(config, cwd, allowances),
        getEffectiveDenyRead(config, cwd),
      );
    if (read) return { operation: 'read', path: read };
  }

  function createLandstripBashOps(ctx: ExtensionContext, callbacks: ShellOptions): BashOperations {
    return {
      async exec(command, cwd, options) {
        const allowances: ExecutionAllowances = {
          permissionPromptLabel: callbacks.permissionPromptLabel,
          domains: [],
          readPaths: [],
          writePaths: [],
          targetVerdicts: new Map(),
        };
        const config = ensureManaged(ctx);
        const shields = sandboxShields(config);
        const shell = createShellAttempt(ctx, callbacks, allowances, config, shields);
        const { signal } = options;
        const run = async () => {
          const outcome = await shell.exec(command, cwd, options);
          if (signal?.aborted) throw new Error('aborted');
          return outcome;
        };
        const result = await run();
        const { exitCode, rejected } = result;
        if (
          shields.length === 0 ||
          !ctx.hasUI ||
          !callbacks.promptOnBlock ||
          exitCode === 0 ||
          exitCode === null ||
          rejected
        ) {
          return { exitCode };
        }

        // The first process has exited. Only a new, explicit grant for this
        // command may replay it, never a concurrent session grant or a teardown error.
        const access = retryableAccess(result, command, cwd, ctx, allowances);
        if (!access) return { exitCode };
        let decision: MonitorQueryResult;
        try {
          decision = await resolveMonitorQuery(
            { kind: 'filesystem', ...access, retryCommand: command },
            ctx,
            cwd,
            allowances,
            true,
            signal,
          );
        } catch (error) {
          if (
            signal?.aborted ||
            (error instanceof Error && error.message === 'Permission request cancelled')
          ) {
            throw new Error('aborted', { cause: error });
          }
          throw error;
        }
        if (signal?.aborted) throw new Error('aborted');
        if (decision.action === 'deny') {
          if (decision.reason === 'hard-deny') {
            const rule = access.operation === 'write' ? 'denyWriteAlways' : 'denyReadAlways';
            notify(ctx, `"${access.path}" is blocked by ${rule}.`, 'warning');
          }
          return { exitCode };
        }
        if (!decision.granted) return { exitCode };
        if (access.operation === 'write') {
          const config = loadConfig(ctx);
          if (
            matchesWriteDenyPattern(
              access.path,
              config.filesystem.denyWriteAlways,
              cwd,
              sessionGrants.effectiveAllowWrite(config, allowances),
            )
          ) {
            notify(ctx, `"${access.path}" is still blocked by denyWriteAlways.`, 'warning');
            return { exitCode };
          }
        }
        options.onData(Buffer.from('\nAccess granted. Rerunning the command.\n'));
        return { exitCode: (await run()).exitCode };
      },
    };
  }

  function warnIfAllDomainsAllowed(ctx: ExtensionContext, config: SandboxConfig): void {
    if (config.network.allowNetwork) {
      notify(ctx, 'Network sandbox is disabled because network.allowNetwork is true.', 'warning');
      return;
    }
    if (!allowsAllDomains(config.network.allowedDomains)) return;
    notify(
      ctx,
      'Network sandbox allows all domains because network.allowedDomains contains "*".',
      'warning',
    );
  }

  function warnIfWindowsSecurityDowngraded(ctx: ExtensionContext, config: SandboxConfig): void {
    if (process.platform !== 'win32' || sandboxShields(config, 'win32')[0] !== 'appcontainer')
      return;
    if (config.windows.appContainerMode === 'standard') {
      notify(
        ctx,
        'Windows uses standard AppContainer mode, which is weaker than LPAC isolation.',
        'warning',
      );
    }
    if (config.windows.allowLoopback) {
      notify(
        ctx,
        'Windows loopback access includes all local loopback services, not only the Landstrip proxy.',
        'warning',
      );
    }
  }

  function setSandboxStatus(ctx: ExtensionContext, status: string): void {
    if (subagentRuntime) subagentRuntime.updateAgentStatus(ctx, status);
    else ctx.ui.setStatus('sandbox', `LDSP:${status}`);
  }

  function enableStatus(ctx: ExtensionContext, config: SandboxConfig): void {
    if (!hasTuiStatus(ctx)) return;
    const { theme } = ctx.ui;
    const { allowNetwork, allowedDomains } = config.network;
    let network: string;
    if (allowNetwork) {
      network = theme.fg('warning', 'OPEN');
    } else if (
      process.platform === 'win32' &&
      !config.windows.allowLoopback &&
      sandboxShields(config, 'win32')[0] === 'appcontainer'
    ) {
      network = theme.fg('accent', 'BLOCK');
    } else if (allowsAllDomains(allowedDomains)) {
      network = theme.fg('warning', '*D');
    } else {
      network = theme.fg('accent', `${allowedDomains.length}D`);
    }
    const write = theme.fg('accent', `${config.filesystem.allowWrite.length}W`);
    setSandboxStatus(ctx, `${network}:${write}`);
  }

  function ensureManaged(ctx: ExtensionContext, refresh = false): LoadedSandboxConfig {
    try {
      const config = loadConfig(ctx);
      binaryPath();
      const state = sandboxShields(config).length > 0 ? 'shielded' : 'unshielded';
      if (refresh || state !== sandboxState) {
        setSandboxState(state, ctx);
        if (state === 'shielded') {
          warnIfAllDomainsAllowed(ctx, config);
          warnIfWindowsSecurityDowngraded(ctx, config);
          if (
            blocksNativeLookups(
              config.network,
              sessionGrants.effectiveUnixSockets(config.network.allowUnixSockets),
              ctx.cwd,
            )
          ) {
            notify(ctx, RESOLVER_NOTICE, 'info');
          }
          enableStatus(ctx, config);
        } else if (hasTuiStatus(ctx)) {
          setSandboxStatus(ctx, ctx.ui.theme.fg('warning', 'OFF'));
        }
      }
      return config;
    } catch (error) {
      setSandboxState('unavailable', ctx);
      if (hasTuiStatus(ctx)) setSandboxStatus(ctx, ctx.ui.theme.fg('error', 'UNAVAILABLE'));
      throw error;
    }
  }

  function createBashTool(cwd: string): LandstripBashTool {
    const localBash = createBashToolDefinition(cwd, {
      shellPath: SettingsManager.create(cwd).getShellPath(),
    });
    const baseRenderCall = localBash.renderCall;
    const baseRenderResult = localBash.renderResult;

    return {
      ...localBash,
      label: 'bash (landstrip)',
      description: 'Execute commands with the active Landstrip shell provider.',
      promptGuidelines: [
        ...(localBash.promptGuidelines ?? []),
        'After launching a bash command with background: true, continue only independent work that does not wait on the command; otherwise end the current turn and wait for the automatic completion follow-up turn. Do not sleep or poll tasks to wait.',
      ],
      parameters: LandstripBashSchema,
      outputSchema:
        localBash.outputSchema && Type.Union([localBash.outputSchema, BackgroundBashSchema]),
      renderCall(args, theme, context) {
        if (args.background) {
          const nameSuffix = args.name ? theme.fg('dim', ` (${args.name})`) : '';
          return new Text(
            theme.fg('accent', '$ ' + args.command) + theme.fg('muted', ' [bg]') + nameSuffix,
            0,
            0,
          );
        }
        return baseRenderCall ? baseRenderCall(args, theme, context) : new Text(args.command, 0, 0);
      },
      renderResult(result, options, theme, context) {
        const { details } = result;
        if (details && 'taskId' in details) {
          const text = result.content[0]?.type === 'text' ? result.content[0].text : '';
          return new Text(
            theme.fg('success', `✓ Task ${details.taskId.slice(0, 8)} started`) +
              '\n' +
              theme.fg('dim', text),
            0,
            0,
          );
        }
        return baseRenderResult
          ? baseRenderResult({ ...result, details }, options, theme, context)
          : new Text('', 0, 0);
      },
      async execute(id, params, signal, onUpdate, ctx) {
        if (!ctx) throw new Error('Sandbox context is unavailable');
        if (params.background) {
          ensureManaged(ctx);
          if (!subagentRuntime) {
            throw new Error('Background task runtime is unavailable');
          }
          return subagentRuntime.runBackgroundShellTask(params, ctx);
        }

        let messages: string | undefined;
        const bash = createBashToolDefinition(ctx.cwd, {
          operations: createLandstripBashOps(ctx, {
            promptOnBlock: true,
            onMonitorMessages: (text) => {
              messages = messages ? `${messages}\n${text}` : text;
            },
          }),
          shellPath: SettingsManager.create(ctx.cwd).getShellPath(),
        });
        try {
          const result = await bash.execute(id, params, signal, onUpdate, ctx);
          if (messages) result.content.unshift({ type: 'text', text: `\n${messages}\n` });
          return result;
        } catch (error) {
          if (!messages) throw error;
          throw new Error(`${messages}\n\n${formatError(error)}`, { cause: error });
        }
      },
    };
  }

  function register(pi: ExtensionAPI): void {
    unpublishRuntime?.();
    unpublishRuntime = publishLandstripRuntime(pi, integration);

    if (shouldRegisterBashTool) pi.registerTool(createBashTool(localCwd));

    pi.on('before_agent_start', (event, ctx) => {
      const config = ensureManaged(ctx);
      const session = sessionGrants.overview();
      const lines = formatSandboxPromptGuidelines(config, {
        allowWrite: session.sessionWritePaths,
        allowRead: session.sessionReadPaths,
        domains: session.sessionDomains,
        effectiveUnixSockets: sessionGrants.effectiveUnixSockets(config.network.allowUnixSockets),
        cwd: ctx.cwd,
        interactive: ctx.hasUI,
      });
      if (lines.length === 0) return;
      return {
        systemPrompt: `${event.systemPrompt}\n\n<sandbox_policy>\n${lines.join('\n')}\n</sandbox_policy>`,
      };
    });

    pi.on('user_bash', (_event, ctx) => ({
      operations: createLandstripBashOps(ctx, { promptOnBlock: true }),
    }));

    pi.on('session_start', async (_event, ctx) => {
      activeContext = ctx;
      permissionPrompts.reset();
      sessionGrants.reset();
      ensureManaged(ctx, true);
      if (!unpublishRuntime) unpublishRuntime = publishLandstripRuntime(pi, integration);
    });
    pi.on('session_shutdown', () => {
      permissionPrompts.reset();
      activeContext = undefined;
      unpublishRuntime?.();
      unpublishRuntime = undefined;
    });
  }

  async function applyShieldSelection(
    ctx: ExtensionContext,
    shields: ShieldSelection | undefined,
    scope: SandboxConfigScope,
  ): Promise<void> {
    await new SandboxConfigStore(ctx.cwd).setShields(scope, shields);
    ensureManaged(ctx, true);
    if (subagentRuntime?.getTasks().some((task) => task.state === 'running')) {
      notify(
        ctx,
        'Running tasks keep their original shields. Restart them to apply the change.',
        'info',
      );
    }
  }

  function sandboxOverview(cwd: string, includeProject: boolean): SandboxOverview {
    const store = new SandboxConfigStore(cwd);
    const ignoredFields: string[] = [];
    const { config, sources } = store.snapshot(includeProject, ignoredFields);
    const shields = sandboxShields(config);
    const network = sandboxNetworkMode(config, shields);
    return {
      running: sandboxState !== 'unavailable',
      networkMode: network === 'open' ? 'unrestricted' : network,
      shellReadMode: process.platform === 'win32' ? 'policy' : config.shell.readAccess,
      readRuleScope: enforcesShellReadPolicy(config.shell.readAccess)
        ? 'Workers and shell'
        : 'Workers only',
      shields,
      changeScope: store.changeScope(includeProject),
      paths: { global: store.globalPath, project: store.projectPath },
      config,
      sources,
      ignoredFields,
      ...sessionGrants.overview(),
    };
  }

  const sandboxCallbacks: SandboxCallbacks = {
    setShields: applyShieldSelection,
    overview: sandboxOverview,
  };

  const integration: LandstripIntegration = {
    version: LANDSTRIP_RUNTIME_VERSION,
    getContext,
    getExtensionContext: () => activeContext,
    registerShellProvider,
    registerPermissionAskProvider,
    resolvePermissionAsk,
    prepareProcess,
    prepareRpcWorker: (options) => prepareManagedProcess(options, 'rpc-worker'),
    authorizeFilesystemToolAccess,
    registerWorkerExtension,
    getWorkerExtensions,
    on,
    register,
    emit: emitEvent,
    async runSandboxedCommand(command, cwd, execOptions, ctx) {
      return createLandstripBashOps(ctx, execOptions).exec(command, cwd, {
        onData: execOptions.onData ?? (() => {}),
        signal: execOptions.signal,
        timeout: execOptions.timeout,
        env: execOptions.env,
      });
    },
    setSubagentRuntime(runtime: SubagentRuntime) {
      subagentRuntime = runtime;
    },
    sandboxCallbacks,
  };
  return integration;
}
