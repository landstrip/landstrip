// SPDX-License-Identifier: Apache-2.0

export type {
  JobState,
  JobInfo,
  RunningJob,
  TerminalJob,
  ManagedJob,
  JobContext,
  RunJobOptions,
  JobLaunch,
} from './jobs.js';

export type {
  MonitorEvent,
  MonitorReport,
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

/** Per-run limits for native supervision and shielded runs. */
export interface LandstripResourceLimits {
  /** Bytes or a K, M, G or T suffix. On macOS, limits each process's data segment. */
  memory?: number | string;
  /** CPUs' worth of time per second, from 0.001 to 1,048,576. */
  cpu?: number;
  /** Concurrent processes (including threads on Linux). */
  pids?: number;
}

export interface LandstripPolicy {
  filesystem?: LandstripFilesystemPolicy;
  network?: LandstripNetworkPolicy;
  resources?: LandstripResourceLimits;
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

/** An empty list selects native supervision; otherwise shields run in order. */
export type ShieldSelection<P extends SandboxPlatform = SandboxPlatform> =
  | readonly []
  | Shields<P>;

export interface FeatureCapabilities {
  filesystemTiers: (keyof LandstripFilesystemPolicy)[];
  networkMediation: boolean;
  unixSocketFiltering: boolean;
  processIsolation: boolean;
}

export interface PlacementReport {
  tier: 'systemd' | 'cgroup' | 'pid';
  controllers: (keyof LandstripResourceLimits)[];
}

export type DoctorReport = {
  supported: FeatureCapabilities;
  available: FeatureCapabilities;
} & ({ ok: true; error?: never } | { ok: false; error: string }) &
  (
    | {
        platform: 'linux';
        shields: ShieldSelection<'linux'>;
        placement: PlacementReport;
      }
    | {
        platform: 'macos';
        shields: ShieldSelection<'macos'>;
        placement?: never;
      }
    | {
        platform: 'windows';
        shields: ShieldSelection<'windows'>;
        placement?: never;
      }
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
  shields: ShieldSelection<'linux'>;
}

export interface SandboxDarwinConfig {
  shields?: ShieldSelection<'macos'>;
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
  shields: ShieldSelection<'windows'>;
  appContainerMode: LandstripWindowsAppContainerMode;
  allowLoopback: boolean;
  /**
   * Accept the additive grants the restricted-user shield applies on top of
   * the sandbox account's own rights.
   */
  allowAdditiveGrants?: boolean;
}

export interface SandboxConfig {
  shell?: SandboxShellConfig;
  network: SandboxNetworkConfig;
  filesystem: SandboxFilesystemConfig;
  resources?: LandstripResourceLimits;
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
  shell?: SandboxShellConfigFile;
  network?: SandboxNetworkConfigFile;
  filesystem?: SandboxFilesystemConfigFile;
  resources?: LandstripResourceLimits;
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
