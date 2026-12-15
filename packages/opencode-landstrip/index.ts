// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import type { Plugin } from '@opencode/plugin';

import { randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { rmSync } from 'node:fs';
import { createServer, type Socket } from 'node:net';
import { basename } from 'node:path';
import { gte, parse } from 'semver';
import { parse as parseShell, quote as quoteShell } from 'shell-quote';

import {
  createProxyCredentials,
  createProxyEnvironment,
  startFilterProxy,
  type ProxyPortRange,
} from '@landstrip/landstrip-api/proxy';

import type { LandstripLinuxBackend, MonitorEvent } from '@landstrip/landstrip-api';
import {
  type SandboxConfig,
  allowsAllDomains,
  buildLandstripPolicy,
  canonicalizePath,
  decisionReply,
  createDarwinLogTag,
  evaluateDomainAccess,
  evaluateReadAccess,
  evaluateWriteAccess,
  extractCandidatePaths,
  extractDomainsFromCommand,
  extractNativeDeniedPath,
  findReportedSeatbeltDenial,
  formatMonitorEvent,
  isDomainAllowed,
  isFilesystemDenial,
  isQuestion,
  isRecord,
  parseMonitorEvents,
  parseCommandReply,
  MonitorDecoder,
  normalizeBlockedPath,
  querySeatbeltDenials,
  writeLandstripPolicyFile,
} from '@landstrip/landstrip-api/shared';

import {
  SandboxConfigStore,
  MonitorPortDiscovery,
  landstripBinaryPath,
  normalizeOptions,
  monitorSessionHello,
} from './shared.js';

interface ShellArgs {
  command?: unknown;
  description?: unknown;
}

interface BashSandboxState {
  originalCommand: string;
  wrappedCommand: string;
  sessionID: string | undefined;
  policyDir: string;
  port: number | null;
  proxyToken: string | null;
  stop: (() => Promise<void>) | null;
  monitorServer: Awaited<ReturnType<typeof startMonitorServer>> | null;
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

// "windows status" writes a Varlink reply. AppContainer has no per-port policy;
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
  const status = parseCommandReply(result.stdout);
  if (result.status !== 0 || status.healthy !== true) throw failure();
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

function applyBashSandbox(
  args: ShellArgs,
  state: BashSandboxState,
  env?: Record<string, string | undefined>,
): void {
  args.command = state.wrappedCommand;
  if (typeof args.description === 'string' && !args.description.endsWith(' (landstrip)')) {
    args.description = `${args.description} (landstrip)`;
  }
  if (env && state.port !== null) {
    Object.assign(env, createProxyEnvironment(state.port, { token: state.proxyToken }));
  }
}

function shellArgs(shell: string, command: string): string[] {
  const name = basename(shell).toLowerCase();
  if (name.includes('fish')) return [shell, '-c', command];
  return [shell, '-lc', command];
}

// Keep the first blocked path for reporting even if other messages fill the budget.
class MonitorSummary {
  readonly messages = new Set<string>();
  private static readonly omitted = '[Further sandbox diagnostics omitted]';
  private remaining = 64 * 1024 - Buffer.byteLength(MonitorSummary.omitted);
  blocked?: { path: string; operation: 'read' | 'write' };
  failed = false;

  record(event: MonitorEvent): void {
    if (!this.blocked && isFilesystemDenial(event)) {
      this.blocked = { path: event.path, operation: event.operation };
    }
    if (event.kind === 'failure') this.failed = true;
    if (this.remaining < 0) return;
    const message = formatMonitorEvent(event);
    if (this.messages.has(message)) return;
    this.remaining -= Buffer.byteLength(message) + 1;
    this.messages.add(this.remaining < 0 ? MonitorSummary.omitted : message);
  }
}

// Serve the headless Varlink monitor: answer questions against the active
// config and collect reports for post-execution error reporting.
function startMonitorServer(filesystem: SandboxConfig['filesystem'], baseDirectory: string) {
  const summary = new MonitorSummary();
  const sockets = new Set<Socket>();
  const server = createServer((monitorSocket) => {
    sockets.add(monitorSocket);
    monitorSocket.once('close', () => sockets.delete(monitorSocket));
    const decoder = new MonitorDecoder();
    const handleEvent = (trap: MonitorEvent): void => {
      if (isQuestion(trap)) {
        const queryId = trap.question;
        if (trap.kind === 'filesystem') {
          const path = canonicalizePath(trap.path, baseDirectory);
          const allowed =
            trap.operation === 'read'
              ? evaluateReadAccess(path, filesystem, { baseDirectory, requireAllowMatch: true }) ===
                'allow'
              : evaluateWriteAccess(path, filesystem, { baseDirectory }) === 'allow';
          monitorSocket.write(decisionReply(queryId, allowed ? 'allow' : 'deny'));
        } else {
          monitorSocket.write(decisionReply(queryId, 'deny'));
        }
      } else {
        summary.record(trap);
      }
    };
    const failProtocol = (error: unknown): void => {
      summary.record({
        kind: 'failure',
        error: 'io.github.landstrip.Sandbox.InternalError',
        parameters: { diagnostic: { message: `Monitor protocol failed: ${String(error)}` } },
      });
      monitorSocket.destroy();
    };
    monitorSocket.on('data', (data: Buffer) => {
      try {
        for (const event of decoder.push(data)) handleEvent(event);
      } catch (error) {
        failProtocol(error);
      }
    });
    monitorSocket.once('end', () => {
      try {
        decoder.end();
      } catch (error) {
        failProtocol(error);
      }
    });
    monitorSocket.on('error', failProtocol);
  });

  return new Promise<{
    port: number;
    summary: MonitorSummary;
    stop: (drain: boolean) => Promise<void>;
  }>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject);
      const address = server.address();
      if (!address || typeof address === 'string') {
        server.close();
        reject(new Error('Monitor server did not bind a TCP port'));
        return;
      }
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
      resolve({ port: address.port, summary, stop });
    });
  });
}

function buildWrappedCommand(
  policyPath: string,
  shell: string,
  command: string,
  monitorPort: number | null,
  sessionID?: string,
  linuxBackend?: LandstripLinuxBackend,
): string {
  const backendArgs =
    process.platform === 'linux' && linuxBackend !== undefined ? ['--backend', linuxBackend] : [];
  const monitorArgs = monitorPort === null ? [] : ['--monitor', 'fd:3'];
  const wrapped = quoteShell([
    landstripBinaryPath(),
    'run',
    ...monitorArgs,
    ...backendArgs,
    '-p',
    policyPath,
    '--',
    ...shellArgs(shell, command),
  ]);
  if (monitorPort === null) return wrapped;

  // Open fd 3 before landstrip starts the command. The wrapper must never use
  // the command's exit status to select a fallback: by then the command may
  // already have changed the workspace. A failed socket setup therefore stops
  // without invoking landstrip, while every started command runs exactly once.
  const identifySession = sessionID
    ? ` && printf '%s\\0' ${quoteShell([monitorSessionHello(sessionID)])} >&3`
    : '';
  const openMonitor = `exec 3<>/dev/tcp/127.0.0.1/${monitorPort}${identifySession} && exec "$@"`;
  return quoteShell(['bash', '-c', openMonitor, 'bash']) + ` ${wrapped}`;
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
    const discovery = new MonitorPortDiscovery(directory);
    let commandSequence = 0;
    const pendingByCommand = new Map<
      string,
      { callID: string; sessionID: string | undefined; sequence: number }
    >();
    const activeBash = new Map<string, BashSandboxState>();
    const preparingBash = new Map<string, Promise<void>>();
    const callByShellID = new Map<string, string>();
    const exitedShells = new Map<string, number>();
    const shellEventsAbort = new AbortController();
    const notified = new Set<string>();
    let enabledNotified = false;
    let landstripCheck: { ok: true; version: string } | { ok: false; reason: string } | undefined;
    async function notifyOnce(key: string, message: string, variant: ToastVariant): Promise<void> {
      if (notified.has(key)) return;
      notified.add(key);
      // Long-lived hosts may see a different blocked path on every command.
      if (notified.size > 256) {
        const oldest = notified.values().next();
        if (!oldest.done) notified.delete(oldest.value);
      }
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

    function forgetPendingCommand(command: string, callID: string): void {
      if (pendingByCommand.get(command)?.callID !== callID) return;
      pendingByCommand.delete(command);
      // An early exit can only belong to a command already pending when it arrived.
      // Both maps are in arrival order, even if the pending queue never empties.
      const oldest = pendingByCommand.values().next().value;
      for (const [id, sequence] of exitedShells) {
        if (oldest && sequence >= oldest.sequence) break;
        exitedShells.delete(id);
      }
    }

    async function releaseBashResources(
      policyDir: string | undefined,
      stopProxy: (() => Promise<void>) | null,
      monitorServer: BashSandboxState['monitorServer'],
      drainMonitor: boolean,
    ): Promise<void> {
      const results = await Promise.allSettled([
        Promise.resolve().then(() => stopProxy?.()),
        Promise.resolve().then(() => monitorServer?.stop(drainMonitor)),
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

    async function cleanupBash(callID: string, drainMonitor = false): Promise<void> {
      const state = activeBash.get(callID);
      if (!state) return;

      activeBash.delete(callID);
      clearTimeout(state.pendingShellTimer);
      forgetPendingCommand(state.wrappedCommand, callID);
      if (state.shellID !== undefined) callByShellID.delete(state.shellID);
      await releaseBashResources(state.policyDir, state.stop, state.monitorServer, drainMonitor);
    }

    async function prepareBash(
      callID: string,
      sessionID: string | undefined,
      args: ShellArgs,
      config: SandboxConfig,
      env?: Record<string, string | undefined>,
      overrideShell?: string,
      standalone = false,
    ): Promise<void> {
      if (typeof args.command !== 'string') return;
      const normalizedSessionID = sessionID?.trim() || undefined;

      const existing = activeBash.get(callID);
      if (existing) {
        if (
          existing.sessionID === normalizedSessionID &&
          (args.command === existing.originalCommand || args.command === existing.wrappedCommand)
        ) {
          applyBashSandbox(args, existing, env);
          return;
        }

        await cleanupBash(callID);
      }

      let originalCommand = args.command;
      if (isGeneratedWrappedCommand(originalCommand)) {
        const original = extractOriginalCommand(originalCommand);
        if (original !== null) {
          originalCommand = original;
          args.command = original;
        }
      }

      const { network } = config;
      const { allowNetwork } = network;
      if (!allowNetwork) {
        for (const decision of evaluateCommandDomains(originalCommand, config)) {
          if (decision.status !== 'allow') throw configStore.errorWithPaths(decision.message);
        }
      }

      const portRange =
        process.platform === 'win32' && !allowNetwork ? windowsProxyPortRange() : undefined;
      const proxyCredentials =
        allowNetwork || (portRange === null && config.windows?.allowLoopback !== true)
          ? null
          : createProxyCredentials();
      const proxyToken = proxyCredentials?.token ?? null;
      const darwinLogTag =
        process.platform === 'darwin'
          ? createDarwinLogTag('opencode-landstrip', config.macos?.logTag)
          : undefined;
      const proxy = proxyCredentials
        ? await startFilterProxy({
            isDomainAllowed: (domain) => isDomainAllowed(domain, network),
            authorization: proxyCredentials.authorization,
            ...(portRange ? { portRange } : {}),
          })
        : null;
      const proxyPort = proxy?.port ?? null;
      const stopProxy = proxy?.stop ?? null;
      let policy: { dir: string; path: string } | undefined;
      let monitorServer: BashSandboxState['monitorServer'] = null;

      try {
        const policyProxyPort = portRange === null ? null : proxyPort;
        policy = writePolicyFile(config, directory, policyProxyPort, darwinLogTag);

        // The TUI owns interactive query handling. Fall back to an in-process
        // broker when no TUI endpoint or session identity is available.
        const interactiveSessionID = normalizedSessionID ?? '';
        const tuiMonitorPort =
          process.platform === 'linux' && interactiveSessionID
            ? await discovery.connectablePort()
            : null;
        if (process.platform !== 'win32' && tuiMonitorPort === null) {
          monitorServer = await startMonitorServer(config.filesystem, directory);
        }
        shellEventsAbort.signal.throwIfAborted();
        const monitorPort = tuiMonitorPort ?? monitorServer?.port ?? null;

        const wrappedCommand = buildWrappedCommand(
          policy.path,
          overrideShell ?? process.env.SHELL ?? '/bin/sh',
          originalCommand,
          monitorPort,
          tuiMonitorPort === null ? undefined : interactiveSessionID,
          config.linux?.backend,
        );

        const state: BashSandboxState = {
          originalCommand,
          wrappedCommand,
          sessionID: normalizedSessionID,
          policyDir: policy.dir,
          port: proxyPort,
          proxyToken,
          stop: stopProxy,
          monitorServer,
          tuiConnected: tuiMonitorPort !== null,
          darwinLogTag,
          finishOnShellExit: standalone,
        };
        applyBashSandbox(args, state, env);
        if (standalone) {
          // A failed standalone creation has no tool after-hook and may never publish a shell ID.
          state.pendingShellTimer = setTimeout(() => {
            void cleanupBash(callID).catch((error: unknown) => {
              console.error('opencode-landstrip: Untracked shell cleanup failed:', error);
            });
          }, SHELL_CREATION_EVENT_TIMEOUT_MS).unref();
        }
        activeBash.set(callID, state);
        pendingByCommand.set(wrappedCommand, { callID, sessionID, sequence: ++commandSequence });
      } catch (error) {
        try {
          await releaseBashResources(policy?.dir, stopProxy, monitorServer, false);
        } catch (cleanupError) {
          throw new AggregateError([error, cleanupError], 'Shell sandbox setup and cleanup failed');
        }
        throw error;
      }
    }

    // Concurrent deliveries for one call must reuse, not overwrite, its live resources.
    async function prepareBashOnce(...args: Parameters<typeof prepareBash>): Promise<void> {
      const [callID] = args;
      const previous = preparingBash.get(callID) ?? Promise.resolve();
      const preparation = previous.then(() => {
        shellEventsAbort.signal.throwIfAborted();
        return prepareBash(...args);
      });
      preparingBash.set(callID, preparation);
      try {
        await preparation;
      } finally {
        if (preparingBash.get(callID) === preparation) preparingBash.delete(callID);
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

      evaluation.effect = 'ask';
      evaluation.message = approvals.map((item) => item.message).join('\n');
    });

    context.tool.hook('execute.before', async (event) => {
      const config = await activeConfig();
      if (!config) return;

      const args = isRecord(event.input) ? event.input : {};

      if (event.tool === 'shell') {
        if (typeof args.command === 'string') {
          await prepareBashOnce(event.id, event.sessionID, args, config);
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
        if (decision.status === 'ask' && ['read', 'write', 'edit', 'patch'].includes(event.tool)) {
          // These host tools assert their own permission during execution.
          continue;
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

      await prepareBashOnce(
        callID,
        sessionID,
        invocation,
        config,
        invocation.env,
        invocation.shell,
        pending === undefined,
      );
    });

    function trackShell(callID: string, state: BashSandboxState, shellID: string): void {
      clearTimeout(state.pendingShellTimer);
      delete state.pendingShellTimer;
      if (state.shellID !== undefined) callByShellID.delete(state.shellID);
      state.shellID = shellID;
      const alreadyExited = exitedShells.delete(shellID);
      state.shellExited ||= alreadyExited;
      // The tool result can identify a background shell before (or without) shell.created.
      forgetPendingCommand(state.wrappedCommand, callID);
      if (!state.shellExited) callByShellID.set(shellID, callID);
    }

    const shellEvents = (async () => {
      for await (const event of context.event.subscribe({
        signal: shellEventsAbort.signal,
      })) {
        if (event.type === 'shell.created') {
          const { id, command, status } = event.data.info;
          const callID = pendingByCommand.get(command)?.callID ?? callByShellID.get(id);
          if (callID === undefined) continue;
          const state = activeBash.get(callID);
          if (!state || state.wrappedCommand !== command) continue;
          state.shellExited ||= status !== 'running';
          trackShell(callID, state, id);
          if (state.shellExited && state.finishOnShellExit) await finishOnShellExit(callID, state);
          continue;
        }

        if (event.type !== 'shell.exited' && event.type !== 'shell.deleted') continue;
        const { id } = event.data;
        const callID = callByShellID.get(id);
        if (callID === undefined) {
          if (pendingByCommand.size > 0 && !exitedShells.has(id)) {
            exitedShells.set(id, commandSequence);
          }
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

      const { output, content } = event.result;
      if (isRecord(output) && output.status === 'running' && typeof output.shellID === 'string') {
        trackShell(event.id, state, output.shellID);
        if (!state.shellExited) {
          state.finishOnShellExit = true;
          return;
        }
      }
      if (state.tuiConnected) {
        await finishBash(event.id, state, '');
        return;
      }

      let outputText = '';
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
      drainMonitor = true,
    ): Promise<void> {
      await cleanupBash(callID, drainMonitor);
      if (state.tuiConnected) return;
      const summary = state.monitorServer?.summary ?? new MonitorSummary();
      if (!state.monitorServer) {
        for (const event of parseMonitorEvents(outputText)) {
          if (!isQuestion(event)) summary.record(event);
        }
      }
      if (summary.messages.size) {
        console.error(`opencode-landstrip: ${[...summary.messages].join('\n')}`);
      }

      const blockedMonitor = summary.blocked;
      // Seatbelt reports only count when the command also named the denied path.
      const seatbeltFs =
        !blockedMonitor &&
        outputText &&
        process.platform === 'darwin' &&
        state.darwinLogTag !== undefined
          ? findReportedSeatbeltDenial(
              await querySeatbeltDenials(state.darwinLogTag, { cwd: directory }),
              outputText,
            )
          : undefined;
      let blockedPath = blockedMonitor
        ? canonicalizePath(blockedMonitor.path, directory)
        : (seatbeltFs?.path ?? extractNativeDeniedPath(outputText, directory));
      if (!blockedPath && summary.failed) {
        const [candidate] = extractCandidatePaths(state.originalCommand);
        if (candidate) blockedPath = normalizeBlockedPath(candidate, directory);
      }
      if (blockedPath) {
        const blockedOperation = blockedMonitor?.operation ?? seatbeltFs?.operation ?? 'read';
        await notifyOnce(
          `blocked:${blockedPath}`,
          `Sandbox blocked ${blockedOperation} to "${blockedPath}". No live TUI presenter was available, so access remains denied.`,
          'warning',
        );
      }
    }

    return async () => {
      shellEventsAbort.abort();
      await shellEvents;
      // The hooks propagate setup errors; wait for their cleanup before returning.
      await Promise.allSettled(preparingBash.values());
      await Promise.all([...activeBash.keys()].map((callID) => cleanupBash(callID)));
    };
  },
};

export { plugin };
export default plugin;
