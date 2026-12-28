// SPDX-License-Identifier: Apache-2.0

import type {
  ProbeReport,
  FeatureCapabilities,
  LandstripDarwinPolicy,
  LandstripFilesystemPolicy,
  LandstripNetworkPolicy,
  LandstripPathSelector,
  LandstripPolicy,
  Launch,
  LandstripWindowsPolicy,
  Shields,
  ShieldSelection,
  SandboxConfig,
  SandboxConfigFile,
  SandboxConfigOverrides,
  SandboxDarwinConfig,
  SandboxDarwinConfigFile,
  SandboxFilesystemConfig,
  SandboxFilesystemConfigFile,
  SandboxLinuxConfig,
  SandboxLinuxConfigFile,
  SandboxNetworkConfig,
  SandboxNetworkConfigFile,
  SandboxPlatform,
  SandboxShellConfig,
  SandboxShellConfigFile,
  SandboxWindowsConfig,
  SandboxWindowsConfigFile,
  ShellReadAccess,
} from './index.js';
import type { ProxyPortRange } from './proxy.js';

/** A named Varlink failure with its structured parameters intact. */
export class VarlinkError extends Error {
  readonly error: string;
  readonly parameters: Record<string, unknown>;
  constructor(error: string, parameters: Record<string, unknown>);
}

/** Parse one NUL-terminated UTF-8 reply; throw VarlinkError on failure. */
export function parseCommandReply(output: Uint8Array): Record<string, unknown>;

/** Parse and validate a Probe reply from either the CLI or the service. */
export function parseProbeReply(output: Uint8Array): ProbeReport;

export type HostReadiness =
  | { status: 'ready'; binary?: string }
  | { status: 'unavailable' | 'probe-failed'; binary?: string; reason: string };

export function probeHostReadiness(
  shields: ShieldSelection,
  options?: { signal?: AbortSignal; endpoint?: string },
): Promise<HostReadiness>;

export function restrictedUserProxyPortRange(
  signal?: AbortSignal,
): Promise<ProxyPortRange>;

export * from './monitor.js';

export type {
  ProbeReport,
  FeatureCapabilities,
  LandstripDarwinPolicy,
  LandstripPathSelector,
  Launch,
  Shields,
  ShieldSelection,
  SandboxConfig,
  SandboxConfigFile,
  SandboxConfigOverrides,
  SandboxDarwinConfig,
  SandboxDarwinConfigFile,
  SandboxFilesystemConfig,
  SandboxFilesystemConfigFile,
  SandboxLinuxConfig,
  SandboxLinuxConfigFile,
  SandboxNetworkConfig,
  SandboxNetworkConfigFile,
  SandboxPlatform,
  SandboxShellConfig,
  SandboxShellConfigFile,
  SandboxWindowsConfig,
  SandboxWindowsConfigFile,
  ShellReadAccess,
};

export function isRecord(value: unknown): value is Record<string, unknown>;

export function globMagicIndex(value: string): number;

export function hasGlobMagic(value: string): boolean;

export type SandboxNetworkMode = 'open' | 'blocked' | 'proxied';

/** Classify network access for the selected shields and parsed sandbox config. */
export function networkMode(
  config: SandboxConfig,
  shields: ShieldSelection,
): SandboxNetworkMode;

export function expandHomePath(path: string): string;

export function expandPath(filePath: string, baseDirectory: string): string;

export function canonicalizePath(
  filePath: string,
  baseDirectory: string,
): string;

export function canonicalizeGlobPattern(
  pattern: string,
  baseDirectory: string,
): string;

export function normalizePathSeparators(path: string): string;

export function normalizePathForComparison(filePath: string): string;

export function globToRegExp(globPattern: string): RegExp;

export function pathUnderDirectory(filePath: string, dir: string): boolean;

export function sessionAllows(
  prefixes: ReadonlySet<string>,
  filePath: string,
): boolean;

export function sessionScopeFor(
  filePath: string,
  baseDirectory: string,
): string;

export function canonicalizeHost(host: string): string | null;

export function domainMatchesPattern(domain: string, pattern: string): boolean;

export function domainMatchesAny(
  domain: string,
  patterns: readonly string[],
): boolean;

export function allowsAllDomains(allowedDomains: readonly string[]): boolean;

export interface BuildLandstripPolicyOptions {
  filesystem?: LandstripFilesystemPolicy | undefined;
  network?: LandstripNetworkPolicy | undefined;
  macos?: LandstripDarwinPolicy | undefined;
  windows?: LandstripWindowsPolicy | undefined;
  baseDirectory?: string | undefined;
  httpProxyPort?: number | null | undefined;
  socksProxyPort?: number | null | undefined;
}

export function resolveFilesystemPatterns(
  patterns: readonly LandstripPathSelector[] | undefined,
  baseDirectory?: string,
): LandstripPathSelector[];

export function resolveFilesystemPolicy(
  filesystem?: LandstripFilesystemPolicy,
  baseDirectory?: string,
): LandstripFilesystemPolicy;

export function buildLandstripPolicy(
  options: BuildLandstripPolicyOptions,
): LandstripPolicy;

export function serializeLandstripPolicy(policy: LandstripPolicy): string;

export function writeLandstripPolicyFile(
  policy: LandstripPolicy,
  prefix?: string,
): { dir: string; path: string };

export function mergeArray<T = string>(base: T[], override?: readonly T[]): T[];
export function mergeArray<T = string>(
  base: readonly T[],
  override: readonly T[],
): T[];
export function mergeArray<T = string>(
  base: readonly T[],
  override?: readonly T[],
): readonly T[];

export function parseLaunch<Command extends 'run' | 'start'>(
  value: unknown,
  command: Command,
): Launch<Command>;

export function loadPluginLaunch(
  globalPath: string,
  projectPath?: string,
): Launch<'run'>;

export type LaunchInspection =
  | { rows: readonly (readonly [label: string, value: string])[] }
  | { error: string };

export function inspectPluginLaunch(
  globalPath: string,
  projectPath?: string,
): LaunchInspection;

export function parseSandboxConfig(
  value: unknown,
  onUnknownField?: (field: string) => void,
): SandboxConfigFile;

/** Read and parse sandbox.json, retaining the original fields for write-back. */
export function readSandboxConfigFile(
  filePath: string,
  onUnknownField?: (field: string) => void,
): {
  raw: SandboxConfigFile & Record<string, unknown>;
  config: SandboxConfigFile;
};

/** Atomically replace a sandbox config up to 1 MiB, following symlinks. No writer lock is taken. */
export function writeSandboxConfigFile(
  filePath: string,
  config: SandboxConfigFile,
): void;

/** Omit the selection for the platform's default shield. Use [] for no shields. */
export function sandboxShields<P extends SandboxPlatform>(
  config: Pick<SandboxConfigFile, SandboxPlatform>,
  platform: P,
): ShieldSelection<P>;
export function sandboxShields(
  config: Pick<SandboxConfigFile, SandboxPlatform>,
  platform: 'darwin' | 'macos',
): ShieldSelection<'macos'>;
export function sandboxShields(
  config: Pick<SandboxConfigFile, SandboxPlatform>,
  platform: 'win32' | 'windows',
): ShieldSelection<'windows'>;
export function sandboxShields(
  config: Pick<SandboxConfigFile, SandboxPlatform>,
  platform?: string,
): ShieldSelection;

export function sandboxPlatform(platform?: string): SandboxPlatform;

export function sandboxShieldChoices<P extends SandboxPlatform>(
  platform: P,
): readonly ShieldSelection<P>[];

// A merge preserves required sections, not literal values or extra fields.
type MergedSandboxConfig<T extends SandboxConfig> = SandboxConfig & {
  [
    K in keyof SandboxConfig as undefined extends T[K] ? never : K
  ]-?: Required<SandboxConfig>[K];
};

/**
 * Merges arrays and applies override scalar precedence, including individual
 * resource limits and macos.logTag.
 */
export function deepMergeSandboxConfig<T extends SandboxConfig = SandboxConfig>(
  base: T,
  overrides?: SandboxConfigFile,
): MergedSandboxConfig<T>;

export type PathAccessDecision = 'allow' | 'ask' | 'deny';

export type DomainAccessDecision = 'allow' | 'ask' | 'deny';

export interface EvaluateReadOptions {
  baseDirectory?: string | undefined;
  allowReadOverrides?: readonly string[] | undefined;
  requireAllowMatch?: boolean | undefined;
}

export interface EvaluateWriteOptions {
  baseDirectory?: string | undefined;
  allowWriteOverrides?: readonly string[] | undefined;
}

export interface EvaluateDomainOptions {
  allowedDomainsOverrides?: readonly string[] | undefined;
}

export function matchesPathPattern(
  filePath: string,
  patterns: readonly LandstripPathSelector[],
  baseDirectory?: string,
): boolean;

/**
 * Relative write denies apply at the policy base and every effective write
 * root.
 */
export function matchesWriteDenyPattern(
  filePath: string,
  patterns: readonly LandstripPathSelector[],
  baseDirectory?: string,
  writeRoots?: readonly LandstripPathSelector[],
): boolean;

export function matchPathSpecificity(
  filePath: string,
  patterns: readonly LandstripPathSelector[],
  baseDirectory?: string,
): number;

export function isPathReadAllowed(
  filePath: string,
  allowRead: readonly LandstripPathSelector[],
  denyRead: readonly LandstripPathSelector[],
  baseDirectory?: string,
  options?: { requireAllowMatch?: boolean },
): boolean;

export function isPathWriteAllowed(
  filePath: string,
  allowWrite: readonly LandstripPathSelector[],
  denyWrite: readonly LandstripPathSelector[],
  baseDirectory?: string,
): boolean;

export function shouldPromptForWrite(
  filePath: string,
  allowWrite: readonly LandstripPathSelector[],
  denyWrite: readonly LandstripPathSelector[],
  baseDirectory?: string,
): boolean;

export function writeGrantScopesFor(
  filePath: string,
  allowWrite: readonly LandstripPathSelector[],
  denyWrite: readonly LandstripPathSelector[],
  baseDirectory?: string,
  scope?: string,
): string[];

export function readGrantScopesFor(
  filePath: string,
  allowRead: readonly LandstripPathSelector[],
  denyRead: readonly LandstripPathSelector[],
  baseDirectory?: string,
  scope?: string,
): string[];

export function evaluateReadAccess(
  filePath: string,
  filesystem?: LandstripFilesystemPolicy,
  options?: EvaluateReadOptions,
): PathAccessDecision;

export function evaluateWriteAccess(
  filePath: string,
  filesystem?: LandstripFilesystemPolicy,
  options?: EvaluateWriteOptions,
): PathAccessDecision;

export function isDomainAllowed(
  domain: string,
  network: SandboxNetworkConfig | SandboxNetworkConfigFile,
  allowedDomainsOverrides?: readonly string[],
): boolean;

export function evaluateDomainAccess(
  domain: string,
  network: SandboxNetworkConfig | SandboxNetworkConfigFile,
  options?: EvaluateDomainOptions,
): DomainAccessDecision;

export function normalizeBlockedPath(filePath: string, cwd?: string): string;

export function extractMonitorBlockedPath(
  trapOutput: string,
  cwd?: string,
  operation?: 'read' | 'write',
): string | null;

export function extractDomainsFromCommand(command: string): string[];

export function extractCandidatePaths(command: string): string[];

export function extractNativeDeniedPath(
  output: string,
  cwd?: string,
): string | null;

export function extractNativeWriteDeniedPath(
  output: string,
  cwd?: string,
  command?: string,
): string | null;

export interface ExtractDeniedPathOptions {
  cwd?: string | undefined;
  command?: string | undefined;
}

export function extractDeniedPath(
  output: string,
  options?: ExtractDeniedPathOptions,
): string | null;

export interface SeatbeltFilesystemDenial {
  kind: 'filesystem';
  operation: 'read' | 'write';
  path: string;
  action: string;
}

export interface SeatbeltMachDenial {
  kind: 'mach';
  service: string;
  action: string;
}

export interface SeatbeltNetworkDenial {
  kind: 'network';
  target: string;
  action: string;
}

export type SeatbeltDenial =
  | SeatbeltFilesystemDenial
  | SeatbeltMachDenial
  | SeatbeltNetworkDenial;

export interface ParseSeatbeltDenialsOptions {
  logTag?: string | undefined;
  cwd?: string | undefined;
}

export interface QuerySeatbeltDenialsOptions {
  cwd?: string | undefined;
  lastSeconds?: number | undefined;
  runLogShow?: ((args: readonly string[]) => Promise<string>) | undefined;
}

/**
 * Creates a valid per-run `macos.logTag`, preserving the supplied base tag
 * prefix.
 */
export function createDarwinLogTag(prefix?: string, baseTag?: string): string;

/**
 * Parses macOS Seatbelt unified-log JSON or text output into normalized
 * denials.
 */
export function parseSeatbeltDenials(
  logOutput: string,
  options?: ParseSeatbeltDenialsOptions,
): SeatbeltDenial[];

/**
 * Queries `/usr/bin/log show` on macOS for Seatbelt denials matching `logTag`.
 */
export function querySeatbeltDenials(
  logTag: string,
  options?: QuerySeatbeltDenialsOptions,
): Promise<SeatbeltDenial[]>;

/**
 * Returns the first filesystem denial whose path is named on a
 * permission-error line of the command output.
 */
export function findReportedSeatbeltDenial(
  denials: readonly SeatbeltDenial[],
  output: string,
  operation?: 'read' | 'write',
): SeatbeltFilesystemDenial | undefined;
