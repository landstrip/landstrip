// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import type { Plugin } from '@opencode/plugin';

import { randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { rmSync } from 'node:fs';
import { type AddressInfo, createServer, type Socket } from 'node:net';
import { basename } from 'node:path';
import { gte, parse } from 'semver';
import { parse as parseShell, quote as quoteShell } from 'shell-quote';

import {
  createProxyCredentials,
  createProxyEnvironment,
  startFilterProxy,
  type ProxyPortRange,
} from '@landstrip/landstrip-api/proxy';

import type { LandstripLinuxBackend, LandstripTrap } from '@landstrip/landstrip-api';
import {
  type SandboxConfig,
  allowsAllDomains,
  buildLandstripPolicy,
  canonicalizePath,
  controlResponseStanza,
  createDarwinLogTag,
  evaluateDomainAccess,
  evaluateReadAccess,
  evaluateWriteAccess,
  extractDeniedPath,
  extractDomainsFromCommand,
  extractNativeDeniedPath,
  findReportedSeatbeltDenial,
  formatLandstripTraps,
  isDomainAllowed,
  isFilesystemTrap,
  isQueryTrap,
  isRecord,
  parseLandstripTraps,
  parseTrapStanza,
  querySeatbeltDenials,
  writeLandstripPolicyFile,
} from '@landstrip/landstrip-api/shared';

import {
  SandboxConfigStore,
  TrapPortDiscovery,
  landstripBinaryPath,
  normalizeOptions,
  trapSessionHelloStanza,
} from './shared.js';

interface BashSandboxState {
  originalCommand: string;
  wrappedCommand: string;
  sessionID: string | undefined;
  policyDir: string;
  port: number | null;
  proxyToken: string | null;
  stop: (() => Promise<void>) | null;
  trapServer: Awaited<ReturnType<typeof startTrapServer>> | null;
  tuiConnected: boolean;
  darwinLogTag?: string | undefined;
  pendingShellTimer?: NodeJS.Timeout;
  shellID?: string;
  shellExited?: boolean;
  finishOnShellExit?: boolean;
}

type SandboxPermissionKind = 'read' | 'write' | 'domain';

interface SandboxPermissionDecision {
  status: 'allow' | 'ask' | 'deny';
  kind: SandboxPermissionKind;
  resource: string;
  message: string;
}

type ToastVariant = 'info' | 'success' | 'warning' | 'error';

const REQUIRED_LANDSTRIP_VERSION = '0.17.0';
const SUPPORTED_PLATFORMS = new Set<NodeJS.Platform>(['linux', 'darwin', 'win32']);
const SHELL_CREATION_EVENT_TIMEOUT_MS = 30_000;

function evaluateReadPermission(
  path: string,
  config: SandboxConfig,
  baseDirectory: string,
  effectiveAllowRead: string[],
): SandboxPermissionDecision {
  const filePath = canonicalizePath(path, baseDirectory);
  const decision = evaluateReadAccess(filePath, config.filesystem, {
    baseDirectory,
    allowReadOverrides: effectiveAllowRead,
    requireAllowMatch: true,
  });

  if (decision === 'deny') {
    return {
      status: 'deny',
      kind: 'read',
      resource: filePath,
      message: `Sandbox: read access denied for "${filePath}" (denyReadAlways).`,
    };
  }

  if (decision === 'allow') {
    return { status: 'allow', kind: 'read', resource: filePath, message: '' };
  }

  return {
    status: 'ask',
    kind: 'read',
    resource: filePath,
    message: `Sandbox: read access requires approval for "${filePath}".`,
  };
}

function evaluateWritePermission(
  path: string,
  config: SandboxConfig,
  baseDirectory: string,
  effectiveAllowWrite: string[],
): SandboxPermissionDecision {
  const filePath = canonicalizePath(path, baseDirectory);
  const decision = evaluateWriteAccess(filePath, config.filesystem, {
    baseDirectory,
    allowWriteOverrides: effectiveAllowWrite,
  });

  if (decision === 'deny') {
    return {
      status: 'deny',
      kind: 'write',
      resource: filePath,
      message: `Sandbox: write access denied for "${filePath}" (denyWriteAlways).`,
    };
  }

  if (decision === 'allow') {
    return { status: 'allow', kind: 'write', resource: filePath, message: '' };
  }

  return {
    status: 'ask',
    kind: 'write',
    resource: filePath,
    message: `Sandbox: write access requires approval for "${filePath}".`,
  };
}

function evaluateDomainPermission(
  domain: string,
  config: SandboxConfig,
): SandboxPermissionDecision {
  const decision = evaluateDomainAccess(domain, config.network);

  if (decision === 'deny') {
    return {
      status: 'deny',
      kind: 'domain',
      resource: domain,
      message: `Sandbox: network access denied for "${domain}" (is blocked by network.deniedDomains).`,
    };
  }

  if (decision === 'allow') {
    return { status: 'allow', kind: 'domain', resource: domain, message: '' };
  }

  return {
    status: 'deny',
    kind: 'domain',
    resource: domain,
    message: `Sandbox: network access denied for "${domain}". Add it to network.allowedDomains in the sandbox configuration to permit access.`,
  };
}

function evaluateCommandDomains(
  command: string,
  config: SandboxConfig,
): SandboxPermissionDecision[] {
  if (config.network.allowNetwork) return [];
  return extractDomainsFromCommand(command).map((domain) =>
    evaluateDomainPermission(domain, config),
  );
}

// A piped "windows status" writes JSON. AppContainer has no per-port policy;
// restricted-user mode requires ports from its installed WFP range.
function windowsProxyPortRange(): ProxyPortRange | null {
  const result = spawnSync(landstripBinaryPath(), ['windows', 'status'], {
    encoding: 'utf8',
    windowsHide: true,
  });
  if (result.error) throw result.error;
  const failure = () =>
    new Error(
      result.stderr.trim() ||
        'Windows sandbox status check failed. Run "landstrip windows status".',
    );
  if (result.status !== 0) throw failure();

  let status: unknown;
  try {
    status = JSON.parse(result.stdout);
  } catch {
    throw failure();
  }
  if (!isRecord(status) || status.healthy !== true) throw failure();
  if (status.active === 'appContainer') return null;

  const { proxyPortLow: low, proxyPortHigh: high } = status;
  if (
    status.active !== 'restrictedUser' ||
    status.installed !== true ||
    typeof low !== 'number' ||
    typeof high !== 'number' ||
    !Number.isInteger(low) ||
    !Number.isInteger(high) ||
    low < 1 ||
    high < low ||
    high > 65535
  ) {
    throw failure();
  }
  return { low, high };
}

function writePolicyFile(
  config: SandboxConfig,
  baseDirectory: string,
  proxyPort: number | null,
  darwinLogTag?: string,
): { dir: string; path: string } {
  return writeLandstripPolicyFile(
    buildLandstripPolicy({
      network: config.network,
      filesystem: config.filesystem,
      macos: darwinLogTag !== undefined ? { ...config.macos, logTag: darwinLogTag } : config.macos,
      windows: config.windows,
      baseDirectory,
      httpProxyPort: proxyPort,
    }),
    'opencode-landstrip-',
  );
}

function proxyEnv(
  port: number | null,
  proxyToken?: string | null,
): Record<string, string> | undefined {
  if (port === null) return undefined;
  return createProxyEnvironment(port, { token: proxyToken }) as Record<string, string>;
}

function shellArgs(shell: string, command: string): string[] {
  const name = basename(shell).toLowerCase();
  if (name.includes('fish')) return [shell, '-c', command];
  return [shell, '-lc', command];
}

// Start a local TCP server that landstrip connects its trap fd to. Traps are
// handled in-process: query traps are answered immediately against the active
// config, and info traps are collected for post-execution error reporting.
function startTrapServer(
  effectiveAllowRead: string[],
  effectiveAllowWrite: string[],
  denyRead: string[],
  denyWrite: string[],
  baseDirectory: string,
  denyReadAlways: string[] = [],
  denyWriteAlways: string[] = [],
) {
  const trapStanzas: string[] = [];
  const sockets = new Set<Socket>();
  const server = createServer((trapSocket) => {
    sockets.add(trapSocket);
    trapSocket.once('close', () => sockets.delete(trapSocket));
    trapSocket.setEncoding('utf8');
    let buffer = '';
    const handleStanza = (stanza: string): void => {
      if (stanza.trim().length === 0) return;
      const trap = parseTrapStanza(stanza);
      if (trap && isQueryTrap(trap)) {
        const queryId = trap.query_id;
        if (trap.kind === 'filesystem') {
          const path = canonicalizePath(trap.path, baseDirectory);
          const operation = trap.operation;
          const allowed =
            operation === 'read'
              ? evaluateReadAccess(
                  path,
                  { allowRead: effectiveAllowRead, denyRead, denyReadAlways },
                  { baseDirectory, requireAllowMatch: true },
                ) === 'allow'
              : evaluateWriteAccess(
                  path,
                  { allowWrite: effectiveAllowWrite, denyWrite, denyWriteAlways },
                  { baseDirectory },
                ) === 'allow';
          trapSocket.write(controlResponseStanza(queryId, allowed ? 'allow' : 'deny'));
        } else {
          trapSocket.write(controlResponseStanza(queryId, 'deny'));
        }
      } else {
        trapStanzas.push(`${stanza}\n\n`);
      }
    };
    trapSocket.on('data', (data: string) => {
      buffer += data;
      let boundary = buffer.indexOf('\n\n');
      while (boundary !== -1) {
        const stanza = buffer.slice(0, boundary);
        buffer = buffer.slice(boundary + 2);
        boundary = buffer.indexOf('\n\n');
        handleStanza(stanza);
      }
    });
    trapSocket.once('end', () => {
      const rest = buffer.trim();
      buffer = '';
      if (rest.length > 0) handleStanza(rest);
    });
    trapSocket.on('error', () => {});
  });

  return new Promise<{
    port: number;
    trapStanzas: string[];
    stop: (drain: boolean) => Promise<void>;
  }>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject);
      const address = server.address() as AddressInfo;
      const destroySockets = () => {
        for (const socket of sockets) socket.destroy();
      };
      const stop = (drain: boolean): Promise<void> =>
        new Promise((closed, failed) => {
          // Let final diagnostics arrive, but don't wait indefinitely for open sockets.
          const timer = drain ? setTimeout(destroySockets, 250) : undefined;
          server.close((error) => {
            clearTimeout(timer);
            if (error) failed(error);
            else closed();
          });
          if (!drain) destroySockets();
        });
      resolve({ port: address.port, trapStanzas, stop });
    });
  });
}

function buildWrappedCommand(
  policyPath: string,
  shell: string,
  command: string,
  trapPort: number | null,
  sessionID?: string,
  linuxBackend?: LandstripLinuxBackend,
): string {
  const backendArgs =
    process.platform === 'linux' && linuxBackend !== undefined && linuxBackend !== 'auto'
      ? ['--backend', linuxBackend]
      : [];
  const baseArgs = ['run', ...backendArgs, '-p', policyPath, '--', ...shellArgs(shell, command)];
  const plain = quoteShell([landstripBinaryPath(), ...baseArgs]);
  if (trapPort === null) return plain;

  // Open fd 3 before landstrip starts the command. The wrapper must never use
  // the command's exit status to select a fallback: by then the command may
  // already have changed the workspace. A failed socket setup therefore stops
  // without invoking landstrip, while every started command runs exactly once.
  const trapped = quoteShell([
    landstripBinaryPath(),
    'run',
    '--trap',
    '3',
    ...backendArgs,
    '-p',
    policyPath,
    '--',
    ...shellArgs(shell, command),
  ]);
  const identifySession = sessionID
    ? ` && printf '%s' ${quoteShell([trapSessionHelloStanza(sessionID)])} >&3`
    : '';
  const openTrap = `exec 3<>/dev/tcp/127.0.0.1/${trapPort}${identifySession} && exec "$@"`;
  return quoteShell(['bash', '-c', openTrap, 'bash']) + ` ${trapped}`;
}

function isGeneratedWrappedCommand(command: string): boolean {
  return (
    // `.includes` rather than `.startsWith`: the query-response form prefixes
    // the landstrip invocation with a small bash fd-setup wrapper.
    command.includes(`${quoteShell([landstripBinaryPath()])} `) &&
    command.includes(` ${quoteShell(['-p'])} `) &&
    command.includes('opencode-landstrip-')
  );
}

function splitShellQuotedArgs(command: string): string[] {
  // Preserve variable references literally; never read the host environment.
  const args = parseShell(command, (name) => `$${name}`);
  return args.map((arg) => {
    if (typeof arg !== 'string') {
      throw new Error('Unexpected shell operator in generated landstrip command');
    }
    return arg;
  });
}

function extractOriginalCommand(wrappedCommand: string): string | null {
  const args = splitShellQuotedArgs(wrappedCommand);
  const pIdx = args.indexOf('-p');
  const flagIdx = args.findIndex((arg, i) => i > pIdx && (arg === '-lc' || arg === '-c'));
  if (flagIdx === -1) return null;
  return args.slice(flagIdx + 1).join(' ');
}
function extractPatchPaths(patchText: string): string[] {
  const paths: string[] = [];

  for (const line of patchText.split(/\r?\n/)) {
    const fileMatch = line.match(/^\*\*\* (?:Add|Update|Delete) File: (.+)$/);
    if (fileMatch?.[1]) {
      paths.push(fileMatch[1].trim());
      continue;
    }

    const moveMatch = line.match(/^\*\*\* Move to: (.+)$/);
    if (moveMatch?.[1]) paths.push(moveMatch[1].trim());
  }

  return paths;
}

function evaluateToolPermissions(
  tool: string,
  args: Record<string, unknown>,
  config: SandboxConfig,
  baseDirectory: string,
  effectiveAllowRead: string[],
  effectiveAllowWrite: string[],
): SandboxPermissionDecision[] {
  if (tool === 'read') {
    const paths = Array.isArray(args.paths)
      ? args.paths.filter((path): path is string => typeof path === 'string')
      : typeof args.path === 'string'
        ? [args.path]
        : [];
    return paths.map((path) =>
      evaluateReadPermission(path, config, baseDirectory, effectiveAllowRead),
    );
  }

  if (tool === 'glob' || tool === 'grep') {
    const searchPath = typeof args.path === 'string' ? args.path : '.';
    return [evaluateReadPermission(searchPath, config, baseDirectory, effectiveAllowRead)];
  }

  if (tool === 'write' || tool === 'edit') {
    const paths = Array.isArray(args.paths)
      ? args.paths.filter((path): path is string => typeof path === 'string')
      : typeof args.path === 'string'
        ? [args.path]
        : [];
    return paths.map((path) =>
      evaluateWritePermission(path, config, baseDirectory, effectiveAllowWrite),
    );
  }

  if (tool === 'patch' && typeof args.patchText === 'string') {
    return extractPatchPaths(args.patchText).map((path) =>
      evaluateWritePermission(path, config, baseDirectory, effectiveAllowWrite),
    );
  }

  if (tool === 'shell') {
    const commands = Array.isArray(args.commands)
      ? args.commands.filter((command): command is string => typeof command === 'string')
      : typeof args.command === 'string'
        ? [args.command]
        : [];
    return commands.flatMap((command) => evaluateCommandDomains(command, config));
  }
  return [];
}

const plugin: Plugin.Plugin = {
  id: 'opencode-landstrip',
  async setup(context: Plugin.Context) {
    const directory = context.location?.directory ?? process.cwd();
    const configStore = new SandboxConfigStore(directory, normalizeOptions(context.options));
    const discovery = new TrapPortDiscovery(directory);
    const pendingByCommand = new Map<string, { callID: string; sessionID: string | undefined }>();
    const activeBash = new Map<string, BashSandboxState>();
    const callByShellID = new Map<string, string>();
    const exitedShells = new Set<string>();
    const shellEventsAbort = new AbortController();
    const notified = new Set<string>();
    let enabledNotified = false;
    let landstripCheck: { ok: true; version: string } | { ok: false; reason: string } | undefined;
    async function notifyOnce(key: string, message: string, variant: ToastVariant): Promise<void> {
      if (notified.has(key)) return;
      notified.add(key);
      const output =
        variant === 'error' ? console.error : variant === 'warning' ? console.warn : console.info;
      output(`opencode-landstrip: ${message}`);
    }

    function checkLandstrip(): typeof landstripCheck {
      if (landstripCheck) return landstripCheck;

      if (!SUPPORTED_PLATFORMS.has(process.platform)) {
        landstripCheck = {
          ok: false,
          reason: `landstrip sandboxing is not supported on ${process.platform}`,
        };
        return landstripCheck;
      }

      let version: string | null;
      try {
        const result = spawnSync(landstripBinaryPath(), ['--version'], { encoding: 'utf-8' });
        version = result.status === 0 ? result.stdout.trim() : null;
      } catch (error) {
        landstripCheck = {
          ok: false,
          reason: error instanceof Error ? error.message : String(error),
        };
        return landstripCheck;
      }

      if (!version) {
        landstripCheck = {
          ok: false,
          reason: `landstrip was not found. Reinstall with: npm install @landstrip/landstrip-api`,
        };
        return landstripCheck;
      }

      const parsedVersion = parse(
        version.startsWith('landstrip ') ? version.slice('landstrip '.length) : version,
      );
      // Include prereleases at the minimum release, matching the historical release-number gate.
      if (!parsedVersion || !gte(parsedVersion, `${REQUIRED_LANDSTRIP_VERSION}-0`)) {
        landstripCheck = {
          ok: false,
          reason: `landstrip ${REQUIRED_LANDSTRIP_VERSION} or newer is required; found: ${version}`,
        };
        return landstripCheck;
      }

      landstripCheck = { ok: true, version };
      return landstripCheck;
    }

    async function activeConfig(): Promise<SandboxConfig | null> {
      const config = configStore.load();
      if (!config.enabled) {
        await notifyOnce(
          `not-configured:${directory}`,
          'Sandbox is disabled by configuration',
          'info',
        );
        return null;
      }

      const check = checkLandstrip();
      if (!check?.ok) {
        const reason = check?.reason ?? 'Unknown Landstrip installation error';
        await notifyOnce(`broken-installation:${reason}`, reason, 'error');
        throw new Error(`Broken @landstrip/landstrip-api installation: ${reason}`);
      }

      if (!enabledNotified) {
        enabledNotified = true;
        if (config.network.allowNetwork) {
          await notifyOnce(
            'network-allow',
            'Network sandbox is disabled because network.allowNetwork is true.',
            'warning',
          );
        } else {
          const networkLabel = allowsAllDomains(config.network.allowedDomains)
            ? 'all domains'
            : `${config.network.allowedDomains.length} domains`;
          await notifyOnce(
            'enabled',
            `Sandbox enabled: ${networkLabel}, ${config.filesystem.allowWrite.length} write paths`,
            'info',
          );
          if (allowsAllDomains(config.network.allowedDomains)) {
            await notifyOnce(
              'network-all',
              'Network sandbox allows all domains because network.allowedDomains contains "*".',
              'warning',
            );
          }
        }
      }

      return config;
    }

    function forgetPendingCommand(command: string): void {
      pendingByCommand.delete(command);
      if (pendingByCommand.size === 0) exitedShells.clear();
    }

    async function releaseBashResources(
      policyDir: string | undefined,
      stopProxy: (() => Promise<void>) | null,
      trapServer: BashSandboxState['trapServer'],
      drainTrap: boolean,
    ): Promise<void> {
      const results = await Promise.allSettled([
        Promise.resolve().then(() => stopProxy?.()),
        Promise.resolve().then(() => trapServer?.stop(drainTrap)),
      ]);
      const errors = results.flatMap((result) =>
        result.status === 'rejected' ? [result.reason] : [],
      );
      if (policyDir !== undefined) {
        try {
          rmSync(policyDir, { recursive: true, force: true });
        } catch (error) {
          errors.push(error);
        }
      }
      if (errors.length > 0) throw new AggregateError(errors, 'Shell sandbox cleanup failed');
    }

    async function cleanupBash(callID: string, drainTrap = false): Promise<void> {
      const state = activeBash.get(callID);
      if (!state) return;

      activeBash.delete(callID);
      clearTimeout(state.pendingShellTimer);
      if (pendingByCommand.get(state.wrappedCommand)?.callID === callID) {
        forgetPendingCommand(state.wrappedCommand);
      }
      if (state.shellID !== undefined) callByShellID.delete(state.shellID);
      await releaseBashResources(state.policyDir, state.stop, state.trapServer, drainTrap);
    }

    async function prepareBash(
      callID: string,
      sessionID: string | undefined,
      args: Record<string, unknown>,
      config: SandboxConfig,
      env?: Record<string, string | undefined>,
      overrideShell?: string,
      standalone = false,
    ): Promise<void> {
      if (typeof args.command !== 'string') return;
      const normalizedSessionID = sessionID?.trim() || undefined;

      const rewriteDescription = (): void => {
        if (typeof args.description === 'string' && !args.description.endsWith(' (landstrip)')) {
          args.description = `${args.description} (landstrip)`;
        }
      };

      const existing = activeBash.get(callID);
      if (existing) {
        if (
          existing.sessionID === normalizedSessionID &&
          (args.command === existing.originalCommand || args.command === existing.wrappedCommand)
        ) {
          args.command = existing.wrappedCommand;
          rewriteDescription();
          if (env) {
            const envVars = proxyEnv(existing.port, existing.proxyToken);
            if (envVars) Object.assign(env, envVars);
          }
          return;
        }

        await cleanupBash(callID);
      }

      if (isGeneratedWrappedCommand(args.command as string)) {
        if (activeBash.has(callID)) await cleanupBash(callID);
        const original = extractOriginalCommand(args.command as string);
        if (original) args.command = original;
      }

      const allowNetwork = config.network.allowNetwork;
      if (!allowNetwork) {
        for (const decision of evaluateCommandDomains(args.command as string, config)) {
          if (decision.status !== 'allow') throw configStore.errorWithPaths(decision.message);
        }
      }

      const portRange =
        process.platform === 'win32' && !allowNetwork ? windowsProxyPortRange() : undefined;
      const proxyCredentials =
        allowNetwork || (portRange === null && config.windows?.allowLoopback !== true)
          ? null
          : createProxyCredentials();
      const proxyToken = proxyCredentials ? proxyCredentials.token : null;
      const darwinLogTag =
        process.platform === 'darwin'
          ? createDarwinLogTag('opencode-landstrip', config.macos?.logTag)
          : undefined;
      const proxy = proxyCredentials
        ? await startFilterProxy({
            isDomainAllowed: (domain) => isDomainAllowed(domain, config.network),
            authorization: proxyCredentials.authorization,
            ...(portRange ? { portRange } : {}),
          })
        : null;
      const proxyPort = proxy ? proxy.port : null;
      let policy: { dir: string; path: string } | undefined;
      let trapServer: BashSandboxState['trapServer'] = null;

      try {
        const policyProxyPort = portRange === null ? null : proxyPort;
        policy = writePolicyFile(config, directory, policyProxyPort, darwinLogTag);
        const originalCommand = args.command as string;

        // The TUI owns interactive query handling. Fall back to an in-process
        // broker when no TUI endpoint or session identity is available, or when
        // sandbox prompts are configured to be denied automatically.
        const interactiveSessionID = normalizedSessionID ?? '';
        const tuiTrapPort =
          process.platform === 'linux' && interactiveSessionID && !config.autoDenySandboxPrompts
            ? await discovery.connectablePort()
            : null;
        if (process.platform !== 'win32' && tuiTrapPort === null) {
          trapServer = await startTrapServer(
            config.filesystem.allowRead,
            config.filesystem.allowWrite,
            config.filesystem.denyRead,
            config.filesystem.denyWrite,
            directory,
            config.filesystem.denyReadAlways,
            config.filesystem.denyWriteAlways,
          );
        }
        shellEventsAbort.signal.throwIfAborted();
        const trapPort = tuiTrapPort ?? trapServer?.port ?? null;

        const wrappedCommand = buildWrappedCommand(
          policy.path,
          overrideShell ?? process.env.SHELL ?? '/bin/sh',
          originalCommand,
          trapPort,
          tuiTrapPort === null ? undefined : interactiveSessionID,
          config.linux?.backend,
        );

        args.command = wrappedCommand;
        rewriteDescription();
        if (env) {
          const envVars = proxyEnv(proxyPort, proxyToken);
          if (envVars) Object.assign(env, envVars);
        }

        const state: BashSandboxState = {
          originalCommand,
          wrappedCommand,
          sessionID: normalizedSessionID,
          policyDir: policy.dir,
          port: proxyPort,
          proxyToken,
          stop: proxy ? proxy.stop : null,
          trapServer,
          tuiConnected: tuiTrapPort !== null,
          darwinLogTag,
          finishOnShellExit: standalone,
        };
        if (standalone) {
          // A failed standalone creation has no tool after-hook and may never publish a shell ID.
          state.pendingShellTimer = setTimeout(() => {
            void cleanupBash(callID).catch((error: unknown) => {
              console.error('opencode-landstrip: Untracked shell cleanup failed:', error);
            });
          }, SHELL_CREATION_EVENT_TIMEOUT_MS).unref();
        }
        activeBash.set(callID, state);
        pendingByCommand.set(wrappedCommand, { callID, sessionID });
      } catch (error) {
        try {
          await releaseBashResources(policy?.dir, proxy ? proxy.stop : null, trapServer, false);
        } catch (cleanupError) {
          throw new AggregateError([error, cleanupError], 'Shell sandbox setup and cleanup failed');
        }
        throw error;
      }
    }

    context.permission.hook('evaluate', async (evaluation) => {
      if (evaluation.effect === 'deny') return;
      const config = await activeConfig();
      if (!config) return;

      const action = evaluation.action;
      const resources = [...(evaluation.resources ?? [])];
      const effectiveAllowRead = config.filesystem.allowRead;
      const effectiveAllowWrite = config.filesystem.allowWrite;
      const args: Record<string, unknown> = { ...evaluation.metadata };
      if (action === 'read' || action === 'external_directory') args.paths = resources;
      if (action === 'edit') args.paths = resources;
      if (action === 'shell') args.commands = resources;
      const toolName = action === 'external_directory' ? 'read' : action;
      const decisions = evaluateToolPermissions(
        toolName,
        args,
        config,
        directory,
        effectiveAllowRead,
        effectiveAllowWrite,
      );

      const denied = decisions.find((item) => item.status === 'deny');
      if (denied) {
        evaluation.effect = 'deny';
        evaluation.message =
          denied.kind === 'domain'
            ? configStore.errorWithPaths(denied.message).message
            : denied.message;
        return;
      }

      const approvals = decisions.filter((item) => item.status === 'ask');
      if (approvals.length === 0) return;

      const detail = approvals.map((item) => item.message).join('\n');
      if (config.autoDenySandboxPrompts) {
        evaluation.effect = 'deny';
        evaluation.message = configStore.errorWithPaths(
          `${detail}\n\nSandbox prompts are disabled, so access is denied.`,
        ).message;
        return;
      }

      evaluation.effect = 'ask';
      evaluation.message = detail;
    });

    context.tool.hook('execute.before', async (event) => {
      const config = await activeConfig();
      if (!config) return;

      const args = isRecord(event.input) ? event.input : {};

      if (event.tool === 'shell') {
        if (typeof args.command === 'string') {
          await prepareBash(event.id, event.sessionID, args, config);
        }
        return;
      }

      const decisions = evaluateToolPermissions(
        event.tool,
        args,
        config,
        directory,
        config.filesystem.allowRead,
        config.filesystem.allowWrite,
      );
      for (const decision of decisions) {
        if (decision.status === 'allow') continue;
        if (decision.status === 'ask') {
          if (config.autoDenySandboxPrompts) {
            throw configStore.errorWithPaths(
              `${decision.message}\n\nSandbox prompts are disabled, so access is denied.`,
            );
          }
          if (['read', 'write', 'edit', 'patch'].includes(event.tool)) {
            // These host tools assert their own permission during execution.
            continue;
          }
        }
        throw configStore.errorWithPaths(decision.message);
      }
    });

    context.shell.hook('create.before', async (invocation) => {
      const config = await activeConfig();
      if (!config) return;

      const pending = pendingByCommand.get(invocation.command);
      const callID = pending?.callID || `shell-${randomBytes(6).toString('hex')}`;
      const sessionID = pending?.sessionID;

      await prepareBash(
        callID,
        sessionID,
        invocation as unknown as Record<string, unknown>,
        config,
        invocation.env,
        invocation.shell,
        pending === undefined,
      );
    });

    function trackShell(callID: string, state: BashSandboxState, shellID: string): void {
      clearTimeout(state.pendingShellTimer);
      delete state.pendingShellTimer;
      state.shellID = shellID;
      const alreadyExited = exitedShells.delete(shellID);
      state.shellExited ||= alreadyExited;
      if (!state.shellExited) callByShellID.set(shellID, callID);
    }

    const shellEvents = (async () => {
      for await (const event of context.event.subscribe({
        signal: shellEventsAbort.signal,
      })) {
        if (event.type === 'shell.created') {
          const { id, command, status } = event.data.info;
          const pending = pendingByCommand.get(command);
          if (!pending) continue;
          const state = activeBash.get(pending.callID);
          if (state) {
            state.shellExited ||= status !== 'running';
            trackShell(pending.callID, state, id);
          }
          forgetPendingCommand(command);
          if (state?.shellExited && state.finishOnShellExit) {
            await finishOnShellExit(pending.callID, state);
          }
          continue;
        }

        if (event.type !== 'shell.exited' && event.type !== 'shell.deleted') continue;
        const { id } = event.data;
        const callID = callByShellID.get(id);
        if (callID === undefined) {
          if (pendingByCommand.size > 0) exitedShells.add(id);
          continue;
        }
        callByShellID.delete(id);
        const state = activeBash.get(callID);
        if (!state) continue;
        state.shellExited = true;
        if (state.finishOnShellExit) await finishOnShellExit(callID, state);
      }
    })().catch((error: unknown) => {
      if (!shellEventsAbort.signal.aborted) {
        console.error('opencode-landstrip: Shell event subscription failed:', error);
      }
    });

    context.tool.hook('execute.after', async (event) => {
      if (event.tool !== 'shell') return;

      const state = activeBash.get(event.id);
      if (!state) return;

      if (event.status === 'error') {
        await finishBash(event.id, state, '', false);
        return;
      }

      let outputText = '';
      const { output, content } = event.result;
      if (isRecord(output) && output.status === 'running' && typeof output.shellID === 'string') {
        trackShell(event.id, state, output.shellID);
        if (!state.shellExited) {
          state.finishOnShellExit = true;
          return;
        }
      }
      if (typeof output === 'string') {
        outputText = output;
      } else if (isRecord(output) && typeof output.output === 'string') {
        outputText = output.output;
      } else if (typeof content === 'string') {
        outputText = content;
      } else if (Array.isArray(content)) {
        outputText = content
          .flatMap((part) =>
            isRecord(part) && part.type === 'text' && typeof part.text === 'string'
              ? [part.text]
              : [],
          )
          .join('\n');
      }
      await finishBash(event.id, state, outputText);
    });

    async function finishOnShellExit(callID: string, state: BashSandboxState): Promise<void> {
      await finishBash(callID, state, '').catch((error: unknown) => {
        console.error('opencode-landstrip: Shell cleanup failed:', error);
      });
    }

    async function finishBash(
      callID: string,
      state: BashSandboxState,
      outputText: string,
      drainTrap = true,
    ): Promise<void> {
      await cleanupBash(callID, drainTrap);
      const trapOutput =
        state.trapServer?.trapStanzas.join('') ?? (state.tuiConnected ? '' : outputText);
      const traps = parseLandstripTraps(trapOutput).filter(
        (trap: LandstripTrap) => !isQueryTrap(trap),
      );
      if (traps.length > 0) {
        console.error(`opencode-landstrip: ${formatLandstripTraps(traps)}`);
      }

      if (!state.tuiConnected) {
        const blockedTrap = traps.find(isFilesystemTrap);
        const seatbeltDenials =
          !blockedTrap && process.platform === 'darwin' && state.darwinLogTag !== undefined
            ? await querySeatbeltDenials(state.darwinLogTag, { cwd: directory })
            : [];
        const seatbeltFs = findReportedSeatbeltDenial(seatbeltDenials, outputText);
        const blockedPath = blockedTrap
          ? canonicalizePath(blockedTrap.path, directory)
          : (seatbeltFs?.path ??
            extractDeniedPath(trapOutput, {
              cwd: directory,
              command: state.originalCommand,
            }) ??
            extractNativeDeniedPath(outputText, directory));
        if (blockedPath) {
          const blockedOperation = blockedTrap?.operation ?? seatbeltFs?.operation ?? 'read';
          await notifyOnce(
            `blocked:${blockedPath}`,
            `Sandbox blocked ${blockedOperation} to "${blockedPath}". No sandbox approval was available, so access remains denied.`,
            'warning',
          );
        }
      }
    }

    return async () => {
      shellEventsAbort.abort();
      await shellEvents;
      await Promise.all([...activeBash.keys()].map((callID) => cleanupBash(callID)));
    };
  },
};

export { plugin };
export default plugin;
