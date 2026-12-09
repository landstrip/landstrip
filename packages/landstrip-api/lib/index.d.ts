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
  | { literal: string }
  | { glob: string };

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
   * Accept the additive grants the restricted-user backend applies on top of
   * the sandbox account's own rights.
   */
  allowAdditiveGrants?: boolean;
}

export interface LandstripPolicy {
  filesystem?: LandstripFilesystemPolicy;
  network?: LandstripNetworkPolicy;
  macos?: LandstripDarwinPolicy;
  windows?: LandstripWindowsPolicy;
}

export type SandboxPlatform = 'linux' | 'macos' | 'windows';

export interface FeatureCapabilities {
  filesystemTiers: string[];
  networkMediation: boolean;
  unixSocketFiltering: boolean;
  processIsolation: boolean;
}

export interface DoctorReport {
  ok: boolean;
  platform: SandboxPlatform;
  backend?: 'container' | 'machine';
  supported: FeatureCapabilities;
  available: FeatureCapabilities;
  error?: string;
}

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

export type LandstripLinuxBackend = 'container' | 'machine';

export interface SandboxLinuxConfig {
  backend: LandstripLinuxBackend;
}

export interface SandboxDarwinConfig {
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
  appContainerMode: LandstripWindowsAppContainerMode;
  allowLoopback: boolean;
  /**
   * Accept the additive grants the restricted-user backend applies on top of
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

/**
 * Canonical path to the native landstrip binary in an official Landstrip
 * package.
 *
 * @throws if the target is unsupported, the binary is missing, or ownership
 * cannot be verified.
 */
export function binaryPath(platform?: string, arch?: string): string;

/** Name of the binary package for the given platform. */
export function packageName(platform?: string, arch?: string): string;

export type {
  ProxyPortRange,
  FilterProxyOptions,
  FilterProxyHandle,
  ProxyEnvironmentVariable,
  ProxyCredentials,
  CreateProxyEnvironmentOptions,
} from './proxy';
