// SPDX-License-Identifier: Apache-2.0

export type {
  MonitorEvent,
  MonitorFailure,
  MonitorProcess,
  FilesystemDenial,
  NetworkDenial,
  Denial,
  Question,
  Verdict,
} from './monitor.js';

export type LandstripPathSelector =
  | string
  | { literal: string; glob?: never }
  | { glob: string; literal?: never };

export interface LandstripFilesystemPolicy {
  denyRead?: LandstripPathSelector[];
  denyReadAlways?: LandstripPathSelector[];
  allowRead?: LandstripPathSelector[];
  allowWrite?: LandstripPathSelector[];
  denyWrite?: LandstripPathSelector[];
  denyWriteAlways?: LandstripPathSelector[];
}

export interface LandstripNetworkPolicy {
  allowNetwork?: boolean;
  allowLocalBinding?: boolean;
  allowAllUnixSockets?: boolean;
  allowUnixSockets?: LandstripPathSelector[];
  /** Linux: replace the automatically discovered supervisor socket paths. */
  supervisorSockets?: LandstripPathSelector[];
  httpProxyPort?: number;
  socksProxyPort?: number;
}

export interface LandstripDarwinPolicy {
  /**
   * Seatbelt log correlation tag: nonempty, without double quotes, backslashes,
   * ASCII controls or DEL; not null.
   */
  logTag?: string;
  allowTrustd?: boolean;
  allowMachLookup?: string[];
  allowAppleEvents?: boolean;
  allowPty?: boolean;
}

export type LandstripWindowsAppContainerMode = 'lpac' | 'standard';

export interface LandstripWindowsPolicy {
  appContainerMode?: LandstripWindowsAppContainerMode;
  allowLoopback?: boolean;
  /**
   * Accept the additive grants the restricted-user shield applies on top of
   * the sandbox account's own rights.
   */
  allowAdditiveGrants?: boolean;
}

export interface LandstripResourceLimits {
  /** Bytes, or a string with a K, M, G or T suffix (powers of 1024). */
  memory?: number | string;
  /** CPUs' worth of time per second, at least 0.001. */
  cpu?: number;
  /** Processes and threads at once. */
  pids?: number;
}

export interface LandstripLinuxPolicy {
  /**
   * Limits for the whole sandbox, enforced through a cgroup. A launch fails
   * with ResourceLimitsUnavailable when the host offers none.
   */
  resources?: LandstripResourceLimits;
}

export interface LandstripPolicy {
  filesystem?: LandstripFilesystemPolicy;
  network?: LandstripNetworkPolicy;
  linux?: LandstripLinuxPolicy;
  macos?: LandstripDarwinPolicy;
  windows?: LandstripWindowsPolicy;
}

export type SandboxPlatform = 'linux' | 'macos' | 'windows';

/** Shield names in activation order. A platform narrows the allowed lists. */
export type Shields<P extends SandboxPlatform = SandboxPlatform> = {
  linux:
    | readonly ['container']
    | readonly ['machine']
    | readonly ['container', 'machine']
    | readonly ['machine', 'container'];
  macos: readonly ['seatbelt'];
  windows: readonly ['appcontainer'] | readonly ['restricted-user'];
}[P];

type ShieldArgument<S extends Shields> = S extends readonly [string, string]
  ? `${S[0]},${S[1]}`
  : S[0];

/** CLI spelling of an ordered shield list. */
export type ShieldSelection<P extends SandboxPlatform = SandboxPlatform> =
  ShieldArgument<Shields<P>>;

export interface FeatureCapabilities {
  filesystemTiers: (keyof LandstripFilesystemPolicy)[];
  networkMediation: boolean;
  unixSocketFiltering: boolean;
  processIsolation: boolean;
}

export interface PlacementReport {
  tier: 'systemd' | 'cgroup' | 'pid';
  controllers: ('cpu' | 'memory' | 'pids')[];
}

export type DoctorReport = {
  supported: FeatureCapabilities;
  available: FeatureCapabilities;
} & ({ ok: true; error?: never } | { ok: false; error: string }) &
  (
    | {
        platform: 'linux';
        shields: Shields<'linux'>;
        placement: PlacementReport;
      }
    | { platform: 'macos'; shields: Shields<'macos'>; placement?: never }
    | { platform: 'windows'; shields: Shields<'windows'>; placement?: never }
  );

export interface SandboxFilesystemConfig {
  denyRead: string[];
  denyReadAlways: string[];
  allowRead: string[];
  allowWrite: string[];
  denyWrite: string[];
  denyWriteAlways: string[];
}

export type ShellReadAccess = 'host' | 'policy';

export interface SandboxShellConfig {
  readAccess: ShellReadAccess;
}

export interface SandboxNetworkConfig {
  allowNetwork: boolean;
  allowLocalBinding: boolean;
  allowAllUnixSockets: boolean;
  allowUnixSockets: string[];
  allowedDomains: string[];
  deniedDomains: string[];
}

export interface SandboxLinuxConfig {
  shield: ShieldSelection<'linux'>;
}

export interface SandboxDarwinConfig {
  shield?: ShieldSelection<'macos'>;
  /**
   * Optional Seatbelt log correlation tag; same restrictions as
   * LandstripDarwinPolicy.logTag.
   */
  logTag?: string;
  allowTrustd: boolean;
  allowMachLookup: string[];
  allowAppleEvents: boolean;
  allowPty: boolean;
}

export interface SandboxWindowsConfig {
  shield: ShieldSelection<'windows'>;
  appContainerMode: LandstripWindowsAppContainerMode;
  allowLoopback: boolean;
  /**
   * Accept the additive grants the restricted-user shield applies on top of
   * the sandbox account's own rights.
   */
  allowAdditiveGrants?: boolean;
}

export interface SandboxConfig {
  enabled: boolean;
  shell?: SandboxShellConfig;
  network: SandboxNetworkConfig;
  filesystem: SandboxFilesystemConfig;
  linux?: SandboxLinuxConfig;
  macos?: SandboxDarwinConfig;
  windows?: SandboxWindowsConfig;
}

export type SandboxFilesystemConfigFile = Partial<SandboxFilesystemConfig>;
export type SandboxShellConfigFile = Partial<SandboxShellConfig>;
export type SandboxNetworkConfigFile = Partial<SandboxNetworkConfig>;
export type SandboxLinuxConfigFile = Partial<SandboxLinuxConfig>;
export type SandboxDarwinConfigFile = Partial<SandboxDarwinConfig>;
export type SandboxWindowsConfigFile = Partial<SandboxWindowsConfig>;

export interface SandboxConfigFile {
  enabled?: boolean;
  shell?: SandboxShellConfigFile;
  network?: SandboxNetworkConfigFile;
  filesystem?: SandboxFilesystemConfigFile;
  linux?: SandboxLinuxConfigFile;
  macos?: SandboxDarwinConfigFile;
  windows?: SandboxWindowsConfigFile;
}

export type SandboxConfigOverrides = SandboxConfigFile;

export type {
  PathAccessDecision,
  DomainAccessDecision,
  EvaluateReadOptions,
  EvaluateWriteOptions,
  EvaluateDomainOptions,
  ExtractDeniedPathOptions,
} from './shared.js';

export { binaryPath, packageName } from '@landstrip/landstrip';

export type {
  ProxyPortRange,
  FilterProxyOptions,
  FilterProxyHandle,
  ProxyEnvironmentVariable,
  ProxyCredentials,
  CreateProxyEnvironmentOptions,
} from './proxy.js';
