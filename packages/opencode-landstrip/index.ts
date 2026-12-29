// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import type { Plugin } from '@opencode/plugin';
import type { PermissionHooks } from '@opencode/plugin/promise/permission';
import type { Registration } from '@opencode/plugin/promise/registration';
import type { ShellCreateBefore } from '@opencode/plugin/promise/shell';

import { randomBytes } from 'node:crypto';
import { rmSync } from 'node:fs';
import { createServer, type Socket } from 'node:net';
import { basename, win32 } from 'node:path';
import { parse as parseShell, quote as quoteShell } from 'shell-quote';

import {
  createProxyCredentials,
  createProxyEnvironment,
  startFilterProxy,
  type FilterProxyHandle,
  type ProxyCredentials,
} from '@landstrip/landstrip-api/proxy';

import type { MonitorEvent } from '@landstrip/landstrip-api';
import {
  type SandboxConfig,
  allowsAllDomains,
  attachMonitor,
  buildLandstripPolicy,
  canonicalizePath,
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
  sandboxShields,
  isRecord,
  monitorEvents,
  networkMode,
  normalizeBlockedPath,
  querySeatbeltDenials,
  restrictedUserProxyPortRange,
  writeLandstripPolicyFile,
} from '@landstrip/landstrip-api/shared';

import {
  InteractiveRpc,
  SandboxConfigStore,
  SessionMonitor,
  createLandstripCheck,
  landstripBinaryPath,
  normalizeOptions,
} from './shared.js';

interface ShellArgs {
  command?: unknown;
  description?: unknown;
}

interface WindowsShellLaunch {
  readonly id: string;
  readonly command: string;
  readonly shell: string;
  readonly timeout: number;
  readonly local: boolean;
  readonly sessionID: string | undefined;
  readonly toolCall: { readonly sessionID: string; readonly callID: string } | undefined;
  readonly env: Record<string, string | undefined>;
  executable: string;
  args: readonly string[];
}

type HeadlessMonitor = Awaited<ReturnType<typeof startMonitorServer>>;
type ShellMonitor = { kind: 'tui'; path: string } | { kind: 'output' } | HeadlessMonitor;

type ShellProxy = FilterProxyHandle & Pick<ProxyCredentials, 'token'>;

interface BashSandboxState {
  readonly originalCommand: string;
  readonly initialCommand: string;
  wrappedCommand: string;
  readonly sessionID: string | undefined;
  readonly policyDir: string | undefined;
  readonly runArgs: readonly string[];
  readonly shields: ReturnType<typeof sandboxShields>;
  readonly filesystem: SandboxConfig['filesystem'];
  readonly proxy: ShellProxy | null;
  monitor: ShellMonitor;
  readonly darwinLogTag?: string | undefined;
  watchdog: { phase: 'preparation' | 'launch'; timer: NodeJS.Timeout } | undefined;
  shell?: { readonly id: string; status: 'running' | 'exited' };
  finishOnShellExit: boolean;
}

interface ExpiredBashPreparation {
  readonly callID: string;
  readonly sessionID: string | undefined;
  readonly originalCommand: string;
  readonly config: SandboxConfig;
  readonly settings: ReturnType<SandboxConfigStore['loadLaunch']>;
}

type BashWatch =
  | { phase: 'preparation'; preparation: ExpiredBashPreparation }
  | { phase: 'launch'; timeout?: number };

type ToolEvent = Parameters<Parameters<Plugin.Context['tool']['hook']>[1]>[0];
type AfterToolEvent = Extract<ToolEvent, { status: 'completed' | 'error' }>;

type SandboxPermissionDecision =
  | { status: 'ask'; message: string }
  | { status: 'deny'; kind: 'filesystem' | 'domain'; message: string };

type ToastVariant = 'info' | 'success' | 'warning' | 'error';

const SHELL_PREPARATION_TIMEOUT_MS = 30_000;
const MAX_EXPIRED_PREPARATIONS = 256;
const MAX_EXPIRED_HISTORY_BYTES = 8 * 1024 * 1024;
const SHELL_LAUNCH_GRACE_MS = 30_000;
const MAX_TIMER_DELAY_MS = 2_147_483_647;
const MAX_EARLY_SHELL_EXITS = 256;

function estimateExpiredPreparationBytes(
  command: string,
  preparation: ExpiredBashPreparation,
): number {
  let bytes = 0;
  // The config and launch snapshots are plain data. Count their content without
  // allocating a serialized copy in the watchdog.
  function count(value: unknown): void {
    bytes += 8; // Fixed overhead per value or container.
    if (typeof value === 'string') {
      bytes +=
        value.length > MAX_EXPIRED_HISTORY_BYTES - bytes ? value.length : Buffer.byteLength(value);
    } else if (Array.isArray(value)) {
      for (let i = 0; i < value.length && bytes <= MAX_EXPIRED_HISTORY_BYTES; i++) count(value[i]);
    } else if (isRecord(value)) {
      for (const [key, field] of Object.entries(value)) {
        bytes += Buffer.byteLength(key);
        count(field);
        if (bytes > MAX_EXPIRED_HISTORY_BYTES) break;
      }
    }
  }
  count(command);
  if (bytes <= MAX_EXPIRED_HISTORY_BYTES) count(preparation);
  return bytes;
}

function commandDenial(command: string, config: SandboxConfig): string | undefined {
  if (config.network.allowNetwork) return;
  for (const domain of extractDomainsFromCommand(command)) {
    const decision = evaluateDomainAccess(domain, config.network);
    if (decision === 'deny') {
      return `Sandbox: network access denied for "${domain}" (is blocked by network.deniedDomains).`;
    }
    if (decision !== 'allow') {
      return `Sandbox: network access denied for "${domain}". Add it to network.allowedDomains in the sandbox configuration to permit access.`;
    }
  }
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
  if (env && state.proxy) {
    const { port, token } = state.proxy;
    Object.assign(env, createProxyEnvironment(port, { token }));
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
    if (!this.blocked && isFilesystemDenial(event) && event.pathBytes === undefined) {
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
    attachMonitor(monitorSocket, {
      onQuestion(trap) {
        if (trap.kind !== 'filesystem' || trap.pathBytes !== undefined) return 'deny';
        const path = canonicalizePath(trap.path, baseDirectory);
        const decision =
          trap.operation === 'read'
            ? evaluateReadAccess(path, filesystem, { baseDirectory, requireAllowMatch: true })
            : evaluateWriteAccess(path, filesystem, { baseDirectory });
        return decision === 'allow' ? 'allow' : 'deny';
      },
      onReport: (report) => summary.record(report),
      onError(error) {
        summary.record({
          kind: 'failure',
          error: 'io.github.landstrip.Sandbox.InternalError',
          parameters: { diagnostic: { message: `Monitor protocol failed: ${String(error)}` } },
        });
      },
      onClose: () => sockets.delete(monitorSocket),
    });
  });

  return new Promise<{
    kind: 'server';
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
      resolve({ kind: 'server', port: address.port, summary, stop });
    });
  });
}

function buildWrappedCommand(
  runArgs: readonly string[],
  shell: string,
  command: string,
  monitor: ShellMonitor,
): string {
  const monitorArgs =
    monitor.kind === 'output'
      ? []
      : ['--monitor', monitor.kind === 'tui' ? `unix:${monitor.path}` : 'fd:3'];
  const wrapped = quoteShell([
    landstripBinaryPath(),
    ...runArgs,
    ...monitorArgs,
    '--',
    ...shellArgs(shell, command),
  ]);
  if (monitor.kind !== 'server') return wrapped;

  // Open fd 3 before landstrip starts the command. The wrapper must never use
  // the command's exit status to select a fallback: by then the command may
  // already have changed the workspace. A failed socket setup therefore stops
  // without invoking landstrip, while every started command runs exactly once.
  const openMonitor = `exec 3<>/dev/tcp/127.0.0.1/${monitor.port} && exec "$@"`;
  return quoteShell(['bash', '-c', openMonitor, 'bash']) + ` ${wrapped}`;
}

function isGeneratedWrappedCommand(command: string): boolean {
  const binary = quoteShell([landstripBinaryPath()]);
  if (command.startsWith(`${binary} run --job-id `)) return true;
  return (
    // `.includes` rather than `.startsWith`: the query-response form prefixes
    // the landstrip invocation with a small bash fd-setup wrapper.
    command.includes(`${binary} `) &&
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
  const separator = args.indexOf('--');
  const flagIdx = args.findIndex((arg, i) => i > separator && (arg === '-lc' || arg === '-c'));
  if (flagIdx === -1) return null;
  return args.slice(flagIdx + 1).join(' ');
}
function* extractPatchPaths(patchText: string): Iterable<string> {
  const header = /(?:^|\n)\*\*\* (?:(?:Add|Update|Delete) File|Move to): (.+)\r?(?=\n|$)/g;
  for (const match of patchText.matchAll(header)) yield match[1]!.trim();
}

function evaluateToolPermissions(
  tool: string,
  args: Record<string, unknown>,
  config: SandboxConfig,
  baseDirectory: string,
  interactive: boolean,
): SandboxPermissionDecision | undefined {
  if (tool === 'shell') {
    const commands = Array.isArray(args.commands) ? args.commands : [args.command];
    for (const command of commands) {
      if (typeof command !== 'string') continue;
      const message = commandDenial(command, config);
      if (message) return { status: 'deny', kind: 'domain', message };
    }
    return;
  }

  let paths: Iterable<unknown>;
  if (tool === 'read' || tool === 'write' || tool === 'edit') {
    paths = Array.isArray(args.paths) ? args.paths : [args.path];
  } else if (tool === 'glob' || tool === 'grep') {
    paths = [typeof args.path === 'string' ? args.path : '.'];
  } else if (tool === 'patch' && typeof args.patchText === 'string') {
    paths = extractPatchPaths(args.patchText);
  } else {
    return;
  }

  const read = tool === 'read' || tool === 'glob' || tool === 'grep';
  const operation = read ? 'read' : 'write';
  const approvals: string[] = [];
  for (const path of paths) {
    if (typeof path !== 'string') continue;
    const file = canonicalizePath(path, baseDirectory);
    const decision = read
      ? evaluateReadAccess(file, config.filesystem, { baseDirectory, requireAllowMatch: true })
      : evaluateWriteAccess(file, config.filesystem, { baseDirectory });
    if (decision === 'deny' || (decision === 'ask' && !interactive)) {
      const always = read ? 'denyReadAlways' : 'denyWriteAlways';
      const rule = decision === 'deny' ? always : 'not allowed by policy';
      return {
        status: 'deny',
        kind: 'filesystem',
        message: `Sandbox: ${operation} access denied for "${file}" (${rule}).`,
      };
    }
    if (decision === 'ask') {
      approvals.push(`Sandbox: ${operation} access requires approval for "${file}".`);
    }
  }
  if (approvals.length) return { status: 'ask', message: approvals.join('\n') };
}

const plugin: Plugin.Plugin = {
  id: 'opencode-landstrip',
  async setup(context: Plugin.Context) {
    const directory = context.location?.directory ?? process.cwd();
    const { interactive = true, ...options } = context.options;
    if (typeof interactive !== 'boolean') throw new Error('interactive must be a boolean');
    const configStore = new SandboxConfigStore(directory, normalizeOptions(options));
    const shellKey = (event: { sessionID?: string | undefined; id: string }) =>
      JSON.stringify([event.sessionID, event.id]);
    let commandSequence = 0;
    const pendingByCommand = new Map<
      string,
      { callID: string; sessionID: string | undefined; sequence: number }
    >();
    const expiredByCommand = new Map<string, ExpiredBashPreparation & { readonly bytes: number }>();
    let expiredHistoryBytes = 0;
    const activeBash = new Map<string, BashSandboxState>();
    const preparingBash = new Map<string, Promise<void>>();
    const cleaningBash = new Map<string, Promise<void>>();
    const callByShellID = new Map<string, string>();
    const exitedShells = new Map<string, number>();
    const shellEventsAbort = new AbortController();
    let shellEventsEnded = false;
    const notified = new Set<string>();
    let enabledNotified = false;
    const checkLandstrip = createLandstripCheck();
    function notifyOnce(key: string, message: string, variant: ToastVariant): void {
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

    function activeConfig(): SandboxConfig {
      const config = configStore.load();
      const check = checkLandstrip();
      if (!check.ok) {
        const { reason } = check;
        notifyOnce(`broken-installation:${reason}`, reason, 'error');
        throw new Error(`Broken @landstrip/landstrip-api installation: ${reason}`);
      }

      if (!enabledNotified && sandboxShields(config).length > 0) {
        enabledNotified = true;
        if (config.network.allowNetwork) {
          notifyOnce(
            'network-allow',
            'Network sandbox is disabled because network.allowNetwork is true.',
            'warning',
          );
        } else {
          const networkLabel = allowsAllDomains(config.network.allowedDomains)
            ? 'all domains'
            : `${config.network.allowedDomains.length} domains`;
          notifyOnce(
            'enabled',
            `Sandbox enabled: ${networkLabel}, ${config.filesystem.allowWrite.length} write paths`,
            'info',
          );
          if (allowsAllDomains(config.network.allowedDomains)) {
            notifyOnce(
              'network-all',
              'Network sandbox allows all domains because network.allowedDomains contains "*".',
              'warning',
            );
          }
        }
      }

      return config;
    }

    function pruneExitedShells(): void {
      // An early exit can only belong to a command already pending when it arrived.
      const oldest = pendingByCommand.values().next().value;
      for (const [id, sequence] of exitedShells) {
        if (oldest && sequence >= oldest.sequence && exitedShells.size <= MAX_EARLY_SHELL_EXITS)
          break;
        exitedShells.delete(id);
      }
    }

    function forgetPendingCommand(state: BashSandboxState, callID: string): void {
      const { initialCommand, wrappedCommand } = state;
      if (pendingByCommand.get(initialCommand)?.callID !== callID) return;
      pendingByCommand.delete(initialCommand);
      if (wrappedCommand !== initialCommand) pendingByCommand.delete(wrappedCommand);
      pruneExitedShells();
    }

    function forgetExpiredPreparation(command: string): void {
      const entry = expiredByCommand.get(command);
      if (entry === undefined) return;
      expiredByCommand.delete(command);
      expiredHistoryBytes -= entry.bytes;
    }

    function rememberExpiredPreparation(
      command: string,
      preparation: ExpiredBashPreparation,
    ): void {
      const bytes = estimateExpiredPreparationBytes(command, preparation);
      if (bytes > MAX_EXPIRED_HISTORY_BYTES) {
        // Discard any stale snapshot for this key without evicting other entries.
        forgetExpiredPreparation(command);
        return;
      }

      expiredHistoryBytes += bytes - (expiredByCommand.get(command)?.bytes ?? 0);
      expiredByCommand.set(command, { ...preparation, bytes });
      for (const oldest of expiredByCommand.keys()) {
        if (
          expiredByCommand.size <= MAX_EXPIRED_PREPARATIONS &&
          expiredHistoryBytes <= MAX_EXPIRED_HISTORY_BYTES
        ) {
          break;
        }
        forgetExpiredPreparation(oldest);
      }
    }

    async function releaseBashResources(
      policyDir: string | undefined,
      proxy: FilterProxyHandle | null,
      monitor: ShellMonitor,
      drainMonitor: boolean,
    ): Promise<void> {
      const results = await Promise.allSettled([
        Promise.resolve().then(() => proxy?.stop()),
        Promise.resolve().then(() => {
          if (monitor.kind === 'server') return monitor.stop(drainMonitor);
        }),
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

    function cleanupBash(callID: string, drainMonitor = false): Promise<void> {
      const state = activeBash.get(callID);
      if (!state) return cleaningBash.get(callID) ?? Promise.resolve();

      activeBash.delete(callID);
      clearTimeout(state.watchdog?.timer);
      forgetPendingCommand(state, callID);
      if (state.shell) callByShellID.delete(state.shell.id);

      const { policyDir, proxy, monitor } = state;
      const cleanup = releaseBashResources(policyDir, proxy, monitor, drainMonitor).finally(() => {
        cleaningBash.delete(callID);
      });
      cleaningBash.set(callID, cleanup);
      return cleanup;
    }

    function watchShell(
      callID: string,
      state: BashSandboxState,
      watch: BashWatch = { phase: 'launch' },
    ): void {
      if (state.watchdog?.phase === watch.phase) return;
      clearTimeout(state.watchdog?.timer);
      // Creation and exit events can both be missed, even on an open subscription.
      const timeout = watch.phase === 'launch' ? watch.timeout : undefined;
      const runtime = timeout !== undefined && Number.isFinite(timeout) ? Math.max(0, timeout) : 0;
      const grace =
        watch.phase === 'preparation' ? SHELL_PREPARATION_TIMEOUT_MS : SHELL_LAUNCH_GRACE_MS;
      const deadline = performance.now() + runtime + grace;
      function checkDeadline(): void {
        const remaining = Math.ceil(deadline - performance.now());
        if (remaining > 0) {
          state.watchdog = {
            phase: watch.phase,
            timer: setTimeout(checkDeadline, Math.min(remaining, MAX_TIMER_DELAY_MS)).unref(),
          };
          return;
        }
        if (watch.phase === 'preparation') {
          rememberExpiredPreparation(state.initialCommand, watch.preparation);
        }
        void cleanupBash(callID).catch((error: unknown) => {
          console.error('opencode-landstrip: Shell watchdog cleanup failed:', error);
        });
      }
      checkDeadline();
    }

    async function selectMonitor(
      sessionID: string | undefined,
      filesystem: SandboxConfig['filesystem'],
      headless?: HeadlessMonitor,
    ): Promise<ShellMonitor> {
      if (process.platform === 'linux' && sessionID && interactive) {
        const path = await new SessionMonitor(directory, sessionID).find();
        if (path) return { kind: 'tui', path };
      }
      if (process.platform === 'win32') return { kind: 'output' };
      return headless ?? startMonitorServer(filesystem, directory);
    }
    async function prepareBash(
      callID: string,
      sessionID: string | undefined,
      args: ShellArgs,
      loadedConfig: SandboxConfig,
      env?: Record<string, string | undefined>,
      invocation?: Pick<ShellCreateBefore, 'shell' | 'timeout'>,
      standalone = false,
      launch?: WindowsShellLaunch,
    ): Promise<void> {
      const inputCommand = args.command;
      if (typeof inputCommand !== 'string') return;
      const normalizedSessionID = sessionID?.trim() || undefined;

      const existing = activeBash.get(callID);
      if (launch && existing) throw new Error('OpenCode shell has already been prepared');
      if (
        existing &&
        existing.sessionID === normalizedSessionID &&
        (inputCommand === existing.originalCommand ||
          inputCommand === existing.initialCommand ||
          inputCommand === existing.wrappedCommand)
      ) {
        if (invocation) {
          const { initialCommand, originalCommand, runArgs, filesystem } = existing;
          // Navigation can replace a TUI listener while the tool waits to launch.
          if (
            existing.watchdog?.phase === 'preparation' &&
            existing.shields.length > 0 &&
            process.platform === 'linux' &&
            normalizedSessionID
          ) {
            const headless = existing.monitor.kind === 'server' ? existing.monitor : undefined;
            const monitor = await selectMonitor(normalizedSessionID, filesystem, headless);
            if (activeBash.get(callID) === existing) {
              existing.monitor = monitor;
              if (headless && headless !== monitor) await headless.stop(false);
            } else if (monitor.kind === 'server' && monitor !== headless) {
              await monitor.stop(false);
            }
            if (activeBash.get(callID) !== existing) {
              throw new Error('Shell sandbox preparation ended during monitor selection');
            }
            shellEventsAbort.signal.throwIfAborted();
          }
          const command = buildWrappedCommand(
            runArgs,
            invocation.shell ?? process.env.SHELL ?? '/bin/sh',
            originalCommand,
            existing.monitor,
          );
          if (command !== existing.wrappedCommand) {
            // Keep the tool's initial wrapper as a lookup key for repeated hooks.
            const pending = pendingByCommand.get(initialCommand);
            if (existing.wrappedCommand !== initialCommand) {
              pendingByCommand.delete(existing.wrappedCommand);
            }
            existing.wrappedCommand = command;
            if (pending && command !== initialCommand) pendingByCommand.set(command, pending);
          }
          watchShell(callID, existing, { phase: 'launch', timeout: invocation.timeout });
        }
        applyBashSandbox(args, existing, env);
        return;
      }
      const expired = launch ? undefined : expiredByCommand.get(inputCommand);
      const recovery = expired?.callID === callID ? expired : undefined;
      if (existing || cleaningBash.has(callID)) {
        await cleanupBash(callID);
        shellEventsAbort.signal.throwIfAborted();
      }

      const config = recovery?.config ?? loadedConfig;
      let originalCommand = recovery?.originalCommand ?? inputCommand;
      if (!recovery && !launch && isGeneratedWrappedCommand(originalCommand)) {
        const original = extractOriginalCommand(originalCommand);
        if (original !== null) {
          originalCommand = original;
          args.command = original;
        }
      }

      const shields = sandboxShields(config);
      const shielded = shields.length > 0;
      const windowsShield = process.platform === 'win32' ? shields[0] : undefined;
      const { network } = config;
      const denial = shielded ? commandDenial(originalCommand, config) : undefined;
      if (denial) throw configStore.errorWithPaths(denial);
      const settings = recovery?.settings ?? configStore.loadLaunch();

      const darwinLogTag =
        process.platform === 'darwin' && shielded
          ? createDarwinLogTag('opencode-landstrip', config.macos?.logTag)
          : undefined;
      let proxy: ShellProxy | null = null;
      if (networkMode(config, shields) === 'proxied') {
        const { token, authorization } = createProxyCredentials();
        const handle = await startFilterProxy({
          isDomainAllowed: (domain) => isDomainAllowed(domain, network),
          authorization,
          portRange:
            windowsShield === 'restricted-user'
              ? await restrictedUserProxyPortRange(shellEventsAbort.signal)
              : undefined,
        });
        proxy = { ...handle, token };
      }
      let policy: { dir: string; path: string } | undefined;
      let monitor: ShellMonitor = { kind: 'output' };

      try {
        const runArgs = ['run', ...shields.flatMap((name) => ['--shield', name])];
        if (shielded) {
          policy = writeLandstripPolicyFile(
            buildLandstripPolicy({
              network: config.network,
              filesystem: config.filesystem,
              macos:
                darwinLogTag !== undefined
                  ? { ...config.macos, logTag: darwinLogTag }
                  : config.macos,
              windows: config.windows,
              httpProxyPort: windowsShield === 'appcontainer' ? null : (proxy?.port ?? null),
            }),
            'opencode-landstrip-',
          );
          runArgs.push('--policy-root', directory, '-p', policy.path);
          monitor = await selectMonitor(normalizedSessionID, config.filesystem);
        } else {
          runArgs.push('--job-id', randomBytes(16).toString('hex'));
        }
        if (settings.resources || settings.supervision) {
          runArgs.push('--launch', `json:${JSON.stringify(settings)}`);
        }
        shellEventsAbort.signal.throwIfAborted();

        const wrappedCommand = launch
          ? originalCommand
          : buildWrappedCommand(
              runArgs,
              invocation?.shell ?? process.env.SHELL ?? '/bin/sh',
              originalCommand,
              monitor,
            );
        if (launch) {
          const shellName = win32.parse(launch.shell).name.toLowerCase();
          const shellArgv =
            shellName === 'cmd'
              ? ['/d', '/s', '/c', originalCommand]
              : shellName === 'powershell' || shellName === 'pwsh'
                ? [
                    '-NoLogo',
                    '-NoProfile',
                    '-NonInteractive',
                    '-EncodedCommand',
                    Buffer.from(originalCommand, 'utf16le').toString('base64'),
                  ]
                : launch.args;
          launch.executable = landstripBinaryPath();
          launch.args = [...runArgs, '--', launch.shell, ...shellArgv];
        }

        const state: BashSandboxState = {
          originalCommand,
          initialCommand: recovery ? inputCommand : wrappedCommand,
          wrappedCommand,
          sessionID: normalizedSessionID,
          policyDir: policy?.dir,
          runArgs,
          shields,
          filesystem: config.filesystem,
          proxy,
          monitor,
          darwinLogTag,
          watchdog: undefined,
          finishOnShellExit: standalone,
          ...(launch && {
            shell: { id: launch.id, status: 'running' },
          }),
        };
        applyBashSandbox(args, state, env);
        activeBash.set(callID, state);
        if (launch) {
          callByShellID.set(launch.id, callID);
          watchShell(callID, state, { phase: 'launch', timeout: launch.timeout });
        } else {
          const pending = { callID, sessionID, sequence: ++commandSequence };
          pendingByCommand.set(state.initialCommand, pending);
          if (wrappedCommand !== state.initialCommand) {
            pendingByCommand.set(wrappedCommand, pending);
          }
          if (recovery) forgetExpiredPreparation(state.initialCommand);
          if (invocation) {
            watchShell(callID, state, { phase: 'launch', timeout: invocation.timeout });
          } else {
            // Release resources if authorization never reaches create.before. Keep a bounded
            // record so a delayed launch can rebuild with the same policy and session.
            watchShell(callID, state, {
              phase: 'preparation',
              preparation: { callID, sessionID, originalCommand, config, settings },
            });
          }
        }
      } catch (error) {
        try {
          await releaseBashResources(policy?.dir, proxy, monitor, false);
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

    async function evaluatePermission(evaluation: PermissionHooks['evaluate']): Promise<void> {
      if (evaluation.effect === 'deny') return;
      const config = activeConfig();
      if (sandboxShields(config).length === 0) return;

      const action = evaluation.action;
      const resources = evaluation.resources ?? [];
      const tool = action === 'external_directory' ? 'read' : action;
      const args =
        tool === 'read' || tool === 'edit'
          ? { paths: resources }
          : tool === 'shell'
            ? { commands: resources }
            : (evaluation.metadata ?? {});
      const decision = evaluateToolPermissions(tool, args, config, directory, interactive);
      if (!decision) return;
      evaluation.effect = decision.status;
      evaluation.message =
        decision.status === 'deny' && decision.kind === 'domain'
          ? configStore.errorWithPaths(decision.message).message
          : decision.message;
    }

    async function beforeTool(event: ToolEvent): Promise<void> {
      const config = activeConfig();

      const args = isRecord(event.input) ? event.input : {};

      if (event.tool === 'shell') {
        if (process.platform !== 'win32' && typeof args.command === 'string') {
          await prepareBashOnce(shellKey(event), event.sessionID, args, config);
        }
        return;
      }

      if (sandboxShields(config).length === 0) return;

      const decision = evaluateToolPermissions(event.tool, args, config, directory, interactive);
      if (!decision) return;
      // These host tools assert their own permission during execution.
      if (decision.status === 'ask' && ['read', 'write', 'edit', 'patch'].includes(event.tool))
        return;
      throw configStore.errorWithPaths(decision.message);
    }

    async function registerWindowsShell(): Promise<Registration | undefined> {
      if (
        'experimentalBeforeLaunch' in context.shell &&
        typeof context.shell.experimentalBeforeLaunch === 'function'
      ) {
        const registration: unknown = await context.shell.experimentalBeforeLaunch(
          async (launch: WindowsShellLaunch) => {
            if (!launch.local) throw new Error('Landstrip cannot manage a remote OpenCode shell');
            const { toolCall } = launch;
            const callID = toolCall
              ? shellKey({ sessionID: toolCall.sessionID, id: toolCall.callID })
              : `shell-${launch.id}`;
            await prepareBashOnce(
              callID,
              launch.sessionID,
              { command: launch.command },
              activeConfig(),
              launch.env,
              undefined,
              toolCall === undefined,
              launch,
            );
          },
        );
        if (isRecord(registration) && typeof registration.dispose === 'function') {
          const { dispose } = registration;
          return {
            async dispose() {
              await dispose.call(registration);
            },
          };
        }
        return;
      }
      // Refuse to run on older hosts rather than silently spawning unwrapped.
      return context.shell.hook('create.before', () => {
        throw new Error('This Windows plugin requires the OpenCode post-authorization launch hook');
      });
    }

    async function beforeShell(invocation: ShellCreateBefore): Promise<void> {
      const config = activeConfig();
      const pending =
        pendingByCommand.get(invocation.command) ?? expiredByCommand.get(invocation.command);
      const callID = pending?.callID ?? `shell-${randomBytes(6).toString('hex')}`;

      await prepareBashOnce(
        callID,
        pending?.sessionID,
        invocation,
        config,
        invocation.env,
        invocation,
        pending === undefined,
      );
    }

    function trackShell(
      callID: string,
      state: BashSandboxState,
      id: string,
      exited: boolean,
    ): boolean {
      if (state.shell) callByShellID.delete(state.shell.id);
      // Creation and the tool result can arrive in either order, even after exit.
      const earlyExit = exitedShells.get(id);
      const pending = pendingByCommand.get(state.initialCommand);
      const finished =
        exited ||
        (state.shell?.id === id && state.shell.status === 'exited') ||
        (earlyExit !== undefined && pending !== undefined && earlyExit >= pending.sequence);
      exitedShells.delete(id);
      state.shell = { id, status: finished ? 'exited' : 'running' };
      forgetPendingCommand(state, callID);
      if (!finished) {
        if (!shellEventsEnded) callByShellID.set(id, callID);
        watchShell(callID, state);
      }
      return finished;
    }

    async function subscribeShellEvents(): Promise<void> {
      for await (const event of context.event.subscribe({
        signal: shellEventsAbort.signal,
      })) {
        if (event.type === 'shell.created') {
          const { id, command, status } = event.data.info;
          const callID = callByShellID.get(id) ?? pendingByCommand.get(command)?.callID;
          if (callID === undefined) continue;
          const state = activeBash.get(callID);
          if (!state || (state.wrappedCommand !== command && state.initialCommand !== command)) {
            continue;
          }
          const finished = trackShell(callID, state, id, status !== 'running');
          if (finished && state.finishOnShellExit) await finishOnShellExit(callID, state);
          continue;
        }

        if (event.type !== 'shell.exited' && event.type !== 'shell.deleted') continue;
        const { id } = event.data;
        const callID = callByShellID.get(id);
        if (callID === undefined) {
          if (pendingByCommand.size > 0 && !exitedShells.has(id)) {
            exitedShells.set(id, commandSequence);
            pruneExitedShells();
          }
          continue;
        }
        callByShellID.delete(id);
        const state = activeBash.get(callID);
        if (!state?.shell || state.shell.id !== id) continue;
        state.shell.status = 'exited';
        if (state.finishOnShellExit) await finishOnShellExit(callID, state);
      }
    }

    async function afterTool(event: AfterToolEvent): Promise<void> {
      if (event.tool !== 'shell') return;

      const callID = shellKey(event);
      if (isRecord(event.input) && typeof event.input.command === 'string') {
        if (expiredByCommand.get(event.input.command)?.callID === callID) {
          forgetExpiredPreparation(event.input.command);
        }
      }
      const state = activeBash.get(callID);
      if (!state) return cleaningBash.get(callID);

      if (event.status === 'error') {
        await finishBash(callID, state, undefined, false);
        return;
      }

      const { output } = event.result;
      const shellOutput = isRecord(output) ? output : undefined;
      if (shellOutput?.status === 'running' && typeof shellOutput.shellID === 'string') {
        if (!trackShell(callID, state, shellOutput.shellID, false)) {
          state.finishOnShellExit = true;
          return;
        }
      }
      await finishBash(callID, state, () => {
        if (typeof output === 'string') return output;
        if (typeof shellOutput?.output === 'string') return shellOutput.output;
        const { content } = event.result;
        if (typeof content === 'string') return content;
        if (!Array.isArray(content)) return '';
        const text: string[] = [];
        for (const part of content) {
          if (isRecord(part) && part.type === 'text' && typeof part.text === 'string') {
            text.push(part.text);
          }
        }
        return text.join('\n');
      });
    }

    async function finishOnShellExit(callID: string, state: BashSandboxState): Promise<void> {
      await finishBash(callID, state).catch((error: unknown) => {
        console.error('opencode-landstrip: Shell cleanup failed:', error);
      });
    }

    async function finishBash(
      callID: string,
      state: BashSandboxState,
      readOutput?: () => string,
      drainMonitor = true,
    ): Promise<void> {
      await cleanupBash(callID, drainMonitor);
      if (state.shields.length === 0) return;
      const { monitor } = state;
      if (monitor.kind === 'tui') return;
      const summary = monitor.kind === 'server' ? monitor.summary : new MonitorSummary();
      let outputText = '';
      if (monitor.kind === 'output') {
        outputText = readOutput?.() ?? '';
        for (const event of monitorEvents(outputText)) {
          if (!isQuestion(event)) summary.record(event);
        }
      }
      if (summary.messages.size) {
        console.error(`opencode-landstrip: ${[...summary.messages].join('\n')}`);
      }

      const blockedMonitor = summary.blocked;
      if (monitor.kind === 'server' && !blockedMonitor) outputText = readOutput?.() ?? '';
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
        const operation = blockedMonitor?.operation ?? seatbeltFs?.operation;
        const access = operation ? `${operation} access` : 'access';
        notifyOnce(
          `blocked:${blockedPath}`,
          `Sandbox blocked ${access} to "${blockedPath}".` +
            (interactive ? ' No live TUI presenter was available, so access remains denied.' : ''),
          'warning',
        );
      }
    }

    const registrations: Registration[] = [];
    async function dispose(shellEvents?: Promise<void>): Promise<void> {
      shellEventsAbort.abort();
      // Keep failures from cleanups that settle while the event loop and hooks finish.
      const cleanups = new Set(cleaningBash.values());
      for (const registration of registrations.reverse()) {
        cleanups.add(Promise.resolve().then(() => registration.dispose()));
      }
      registrations.length = 0;
      const unregister = Promise.allSettled(cleanups);
      await shellEvents;
      // The hooks propagate setup errors; wait for their cleanup before returning.
      await Promise.allSettled(preparingBash.values());
      const remaining = new Set<Promise<void>>();
      for (const cleanup of cleaningBash.values()) {
        if (!cleanups.has(cleanup)) remaining.add(cleanup);
      }
      for (const callID of activeBash.keys()) remaining.add(cleanupBash(callID));
      expiredByCommand.clear();
      expiredHistoryBytes = 0;
      const results = await Promise.all([unregister, Promise.allSettled(remaining)]);
      const errors = results
        .flat()
        .flatMap((result) => (result.status === 'rejected' ? [result.reason] : []));
      if (errors.length === 1) throw errors[0];
      if (errors.length > 1) throw new AggregateError(errors, 'OpenCode sandbox cleanup failed');
    }

    try {
      registrations.push(await context.permission.hook('evaluate', evaluatePermission));
      registrations.push(await context.tool.hook('execute.before', beforeTool));
      const shellRegistration =
        process.platform === 'win32'
          ? await registerWindowsShell()
          : await context.shell.hook('create.before', beforeShell);
      if (shellRegistration) registrations.push(shellRegistration);
      registrations.push(await context.tool.hook('execute.after', afterTool));
      registrations.push(
        await context.rpc.register(InteractiveRpc, { interactive: async () => interactive }),
      );
    } catch (error) {
      try {
        await dispose();
      } catch (cleanupError) {
        throw new AggregateError(
          [error, cleanupError],
          'OpenCode sandbox setup and cleanup failed',
        );
      }
      throw error;
    }

    const shellEvents = subscribeShellEvents()
      .catch((error: unknown) => {
        if (!shellEventsAbort.signal.aborted) {
          console.error('opencode-landstrip: Shell event subscription failed:', error);
        }
      })
      .finally(() => {
        if (shellEventsAbort.signal.aborted) return;
        shellEventsEnded = true;
        callByShellID.clear();
        exitedShells.clear();
      });
    return () => dispose(shellEvents);
  },
};

export { plugin };
export default plugin;
