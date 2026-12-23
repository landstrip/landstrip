// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import type { Plugin } from '@opencode/plugin';

import { randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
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
  type ProxyPortRange,
} from '@landstrip/landstrip-api/proxy';

import type { MonitorEvent } from '@landstrip/landstrip-api';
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
  sandboxShields,
  isRecord,
  monitorEvents,
  parseCommandReply,
  MonitorDecoder,
  normalizeBlockedPath,
  querySeatbeltDenials,
  writeLandstripPolicyFile,
} from '@landstrip/landstrip-api/shared';

import {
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

type ShellMonitor =
  | { kind: 'tui'; path: string }
  | { kind: 'output' }
  | Awaited<ReturnType<typeof startMonitorServer>>;

type ShellProxy = FilterProxyHandle & Pick<ProxyCredentials, 'token'>;

interface BashSandboxState {
  readonly originalCommand: string;
  readonly initialCommand: string;
  wrappedCommand: string;
  readonly sessionID: string | undefined;
  readonly policy: { dir: string; path: string };
  readonly shields: ReturnType<typeof sandboxShields>;
  readonly proxy: ShellProxy | null;
  readonly monitor: ShellMonitor;
  readonly darwinLogTag?: string | undefined;
  pendingShellTimer?: NodeJS.Timeout;
  shell?: { readonly id: string; status: 'running' | 'exited' };
  finishOnShellExit: boolean;
  shellTimeout?: number;
}

type SandboxPermissionDecision =
  | { status: 'ask'; message: string }
  | { status: 'deny'; kind: 'filesystem' | 'domain'; message: string };

type ToastVariant = 'info' | 'success' | 'warning' | 'error';

const SHELL_CREATION_EVENT_TIMEOUT_MS = 30_000;
const MAX_EARLY_SHELL_EXITS = 256;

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

// "windows status" writes a Varlink reply. AppContainer has no per-port policy;
// restricted-user mode requires ports from its installed WFP range.
function windowsProxyPortRange(): ProxyPortRange {
  const result = spawnSync(landstripBinaryPath(), ['windows', 'status'], {
    windowsHide: true,
  });
  if (result.error) throw result.error;
  const failure = () =>
    new Error(
      result.stderr.toString('utf8').trim() ||
        'Windows sandbox status check failed. Run "landstrip windows status".',
    );
  const status = parseCommandReply(result.stdout);
  if (result.status !== 0 || status.healthy !== true) throw failure();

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
    monitorSocket.once('close', () => sockets.delete(monitorSocket));
    const decoder = new MonitorDecoder();
    const handleEvent = (trap: MonitorEvent): void => {
      if (isQuestion(trap)) {
        const queryId = trap.question;
        if (trap.kind === 'filesystem' && trap.pathBytes === undefined) {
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
        for (const event of decoder.frames(data)) handleEvent(event);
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
  policyPath: string,
  shell: string,
  command: string,
  monitor: ShellMonitor,
  shields: ReturnType<typeof sandboxShields>,
): string {
  const monitorArgs =
    monitor.kind === 'output'
      ? []
      : ['--monitor', monitor.kind === 'tui' ? `unix:${monitor.path}` : 'fd:3'];
  const wrapped = quoteShell([
    landstripBinaryPath(),
    'run',
    ...shields.flatMap((name) => ['--shield', name]),
    ...monitorArgs,
    '-p',
    policyPath,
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
    if (decision === 'deny') {
      const rule = read ? 'denyReadAlways' : 'denyWriteAlways';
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
    const configStore = new SandboxConfigStore(directory, normalizeOptions(context.options));
    const shellKey = (event: { sessionID?: string | undefined; id: string }) =>
      JSON.stringify([event.sessionID, event.id]);
    let commandSequence = 0;
    const pendingByCommand = new Map<
      string,
      { callID: string; sessionID: string | undefined; sequence: number }
    >();
    const activeBash = new Map<string, BashSandboxState>();
    const preparingBash = new Map<string, Promise<void>>();
    const cleaningBash = new Map<string, Promise<void>>();
    const callByShellID = new Map<string, string>();
    const exitedShells = new Map<string, { sequence: number; expiresAt: number }>();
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

    function pruneExitedShells(now = performance.now()): void {
      // An early exit can only belong to a command already pending when it arrived.
      const oldest = pendingByCommand.values().next().value;
      for (const [id, exit] of exitedShells) {
        if (
          oldest &&
          exit.sequence >= oldest.sequence &&
          exit.expiresAt > now &&
          exitedShells.size <= MAX_EARLY_SHELL_EXITS
        ) {
          break;
        }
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

    async function releaseBashResources(
      policyDir: string | undefined,
      proxy: FilterProxyHandle | null,
      monitor: ShellMonitor,
      drainMonitor: boolean,
    ): Promise<void> {
      const results = await Promise.allSettled([
        Promise.resolve().then(() => proxy?.stop()),
        Promise.resolve().then(() =>
          monitor.kind === 'server' ? monitor.stop(drainMonitor) : undefined,
        ),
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
      clearTimeout(state.pendingShellTimer);
      forgetPendingCommand(state, callID);
      if (state.shell) callByShellID.delete(state.shell.id);

      const { policy, proxy, monitor } = state;
      const cleanup = releaseBashResources(policy.dir, proxy, monitor, drainMonitor).finally(() => {
        cleaningBash.delete(callID);
      });
      cleaningBash.set(callID, cleanup);
      return cleanup;
    }

    function watchUntrackedShell(callID: string, state: BashSandboxState): void {
      clearTimeout(state.pendingShellTimer);
      // Without exit events, allow the shell its execution timeout plus creation grace.
      const timeout = shellEventsEnded ? Math.max(0, state.shellTimeout ?? 0) : 0;
      state.pendingShellTimer = setTimeout(
        () => {
          void cleanupBash(callID).catch((error: unknown) => {
            console.error('opencode-landstrip: Untracked shell cleanup failed:', error);
          });
        },
        Math.min(2_147_483_647, timeout + SHELL_CREATION_EVENT_TIMEOUT_MS),
      ).unref();
    }
    async function prepareBash(
      callID: string,
      sessionID: string | undefined,
      args: ShellArgs,
      config: SandboxConfig,
      env?: Record<string, string | undefined>,
      overrideShell?: string,
      standalone = false,
      launch?: WindowsShellLaunch,
    ): Promise<void> {
      if (typeof args.command !== 'string') return;
      const normalizedSessionID = sessionID?.trim() || undefined;

      const existing = activeBash.get(callID);
      if (launch && existing) throw new Error('OpenCode shell has already been prepared');
      if (
        existing &&
        existing.sessionID === normalizedSessionID &&
        (args.command === existing.originalCommand ||
          args.command === existing.initialCommand ||
          args.command === existing.wrappedCommand)
      ) {
        if (overrideShell !== undefined) {
          const { initialCommand, originalCommand, policy, monitor, shields } = existing;
          const command = buildWrappedCommand(
            policy.path,
            overrideShell,
            originalCommand,
            monitor,
            shields,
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
        }
        applyBashSandbox(args, existing, env);
        return;
      }
      if (existing || cleaningBash.has(callID)) {
        await cleanupBash(callID);
        shellEventsAbort.signal.throwIfAborted();
      }

      let originalCommand = args.command;
      if (!launch && isGeneratedWrappedCommand(originalCommand)) {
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

      const darwinLogTag =
        process.platform === 'darwin' && shielded
          ? createDarwinLogTag('opencode-landstrip', config.macos?.logTag)
          : undefined;
      let proxy: ShellProxy | null = null;
      if (
        shielded &&
        !network.allowNetwork &&
        (windowsShield !== 'appcontainer' || config.windows?.allowLoopback === true)
      ) {
        const { token, authorization } = createProxyCredentials();
        const handle = await startFilterProxy({
          isDomainAllowed: (domain) => isDomainAllowed(domain, network),
          authorization,
          ...(windowsShield === 'restricted-user' ? { portRange: windowsProxyPortRange() } : {}),
        });
        proxy = { ...handle, token };
      }
      let policy: { dir: string; path: string } | undefined;
      let monitor: ShellMonitor = { kind: 'output' };

      try {
        const policyProxyPort = windowsShield === 'appcontainer' ? null : (proxy?.port ?? null);
        policy = writeLandstripPolicyFile(
          buildLandstripPolicy({
            resources: config.resources,
            ...(shielded && {
              network: config.network,
              filesystem: config.filesystem,
              macos:
                darwinLogTag !== undefined
                  ? { ...config.macos, logTag: darwinLogTag }
                  : config.macos,
              windows: config.windows,
              baseDirectory: directory,
              httpProxyPort: policyProxyPort,
            }),
          }),
          'opencode-landstrip-',
        );

        if (shielded) {
          // The TUI owns interactive query handling. Fall back to an in-process
          // broker when no TUI endpoint or session identity is available.
          const tuiSocket =
            process.platform === 'linux' && normalizedSessionID
              ? await new SessionMonitor(directory, normalizedSessionID).find()
              : undefined;
          if (tuiSocket) {
            monitor = { kind: 'tui', path: tuiSocket };
          } else if (process.platform !== 'win32') {
            monitor = await startMonitorServer(config.filesystem, directory);
          }
        }
        shellEventsAbort.signal.throwIfAborted();

        const wrappedCommand = launch
          ? originalCommand
          : buildWrappedCommand(
              policy.path,
              overrideShell ?? process.env.SHELL ?? '/bin/sh',
              originalCommand,
              monitor,
              shields,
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
          launch.args = [
            'run',
            ...shields.flatMap((name) => ['--shield', name]),
            '-p',
            policy.path,
            '--',
            launch.shell,
            ...shellArgv,
          ];
        }

        const state: BashSandboxState = {
          originalCommand,
          initialCommand: wrappedCommand,
          wrappedCommand,
          sessionID: normalizedSessionID,
          policy,
          shields,
          proxy,
          monitor,
          darwinLogTag,
          finishOnShellExit: standalone,
          ...(launch && {
            shell: { id: launch.id, status: 'running' },
            shellTimeout: launch.timeout,
          }),
        };
        applyBashSandbox(args, state, env);
        activeBash.set(callID, state);
        if (launch) {
          callByShellID.set(launch.id, callID);
          if (standalone) watchUntrackedShell(callID, state);
        } else {
          pendingByCommand.set(wrappedCommand, { callID, sessionID, sequence: ++commandSequence });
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

    context.permission.hook('evaluate', async (evaluation) => {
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
      const decision = evaluateToolPermissions(tool, args, config, directory);
      if (!decision) return;
      evaluation.effect = decision.status;
      evaluation.message =
        decision.status === 'deny' && decision.kind === 'domain'
          ? configStore.errorWithPaths(decision.message).message
          : decision.message;
    });

    context.tool.hook('execute.before', async (event) => {
      const config = activeConfig();

      const args = isRecord(event.input) ? event.input : {};

      if (event.tool === 'shell') {
        if (process.platform !== 'win32' && typeof args.command === 'string') {
          await prepareBashOnce(shellKey(event), event.sessionID, args, config);
        }
        return;
      }

      if (sandboxShields(config).length === 0) return;

      const decision = evaluateToolPermissions(event.tool, args, config, directory);
      if (!decision) return;
      // These host tools assert their own permission during execution.
      if (decision.status === 'ask' && ['read', 'write', 'edit', 'patch'].includes(event.tool))
        return;
      throw configStore.errorWithPaths(decision.message);
    });

    if (process.platform === 'win32') {
      if (
        'experimentalBeforeLaunch' in context.shell &&
        typeof context.shell.experimentalBeforeLaunch === 'function'
      ) {
        await context.shell.experimentalBeforeLaunch(async (launch: WindowsShellLaunch) => {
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
        });
      } else {
        // Refuse to run on older hosts rather than silently spawning unwrapped.
        await context.shell.hook('create.before', () => {
          throw new Error(
            'This Windows plugin requires the OpenCode post-authorization launch hook',
          );
        });
      }
    } else {
      context.shell.hook('create.before', async (invocation) => {
        const config = activeConfig();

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
        const state = activeBash.get(callID);
        if (!state) return;
        state.shellTimeout = invocation.timeout;
        // Standalone shells have no tool after-hook if creation fails.
        if (state.finishOnShellExit && !state.shell) watchUntrackedShell(callID, state);
      });
    }

    function trackShell(
      callID: string,
      state: BashSandboxState,
      id: string,
      exited: boolean,
    ): boolean {
      clearTimeout(state.pendingShellTimer);
      delete state.pendingShellTimer;
      if (state.shell) callByShellID.delete(state.shell.id);
      // Creation and the tool result can arrive in either order, even after exit.
      const earlyExit = exitedShells.get(id);
      const pending = pendingByCommand.get(state.initialCommand);
      const finished =
        exited ||
        (state.shell?.id === id && state.shell.status === 'exited') ||
        (earlyExit !== undefined &&
          pending !== undefined &&
          earlyExit.sequence >= pending.sequence &&
          earlyExit.expiresAt > performance.now());
      exitedShells.delete(id);
      state.shell = { id, status: finished ? 'exited' : 'running' };
      forgetPendingCommand(state, callID);
      if (!finished && !shellEventsEnded) callByShellID.set(id, callID);
      return finished;
    }

    const shellEvents = (async () => {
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
          const now = performance.now();
          const previous = exitedShells.get(id);
          if (pendingByCommand.size > 0 && (!previous || previous.expiresAt <= now)) {
            exitedShells.delete(id);
            exitedShells.set(id, {
              sequence: commandSequence,
              expiresAt: now + SHELL_CREATION_EVENT_TIMEOUT_MS,
            });
            pruneExitedShells(now);
          }
          continue;
        }
        callByShellID.delete(id);
        const state = activeBash.get(callID);
        if (!state?.shell || state.shell.id !== id) continue;
        state.shell.status = 'exited';
        if (state.finishOnShellExit) await finishOnShellExit(callID, state);
      }
    })()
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
        for (const [callID, state] of activeBash) {
          if (state.finishOnShellExit) watchUntrackedShell(callID, state);
        }
      });

    context.tool.hook('execute.after', async (event) => {
      if (event.tool !== 'shell') return;

      const callID = shellKey(event);
      const state = activeBash.get(callID);
      if (!state) return cleaningBash.get(callID);

      if (event.status === 'error') {
        await finishBash(callID, state, '', false);
        return;
      }

      const { output, content } = event.result;
      if (isRecord(output) && output.status === 'running' && typeof output.shellID === 'string') {
        if (!trackShell(callID, state, output.shellID, false)) {
          state.finishOnShellExit = true;
          if (shellEventsEnded) watchUntrackedShell(callID, state);
          return;
        }
      }
      if (state.monitor.kind === 'tui') {
        await finishBash(callID, state, '');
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
        const text: string[] = [];
        for (const part of content) {
          if (isRecord(part) && part.type === 'text' && typeof part.text === 'string') {
            text.push(part.text);
          }
        }
        outputText = text.join('\n');
      }
      await finishBash(callID, state, outputText);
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
      if (state.shields.length === 0) return;
      const { monitor } = state;
      if (monitor.kind === 'tui') return;
      const summary = monitor.kind === 'server' ? monitor.summary : new MonitorSummary();
      if (monitor.kind === 'output') {
        for (const event of monitorEvents(outputText)) {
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
        notifyOnce(
          `blocked:${blockedPath}`,
          `Sandbox blocked ${blockedOperation} to "${blockedPath}". No live TUI presenter was available, so access remains denied.`,
          'warning',
        );
      }
    }

    return async () => {
      shellEventsAbort.abort();
      // Keep failures from cleanups that settle while the event loop and hooks finish.
      const cleanups = new Set(cleaningBash.values());
      await shellEvents;
      // The hooks propagate setup errors; wait for their cleanup before returning.
      await Promise.allSettled(preparingBash.values());
      for (const cleanup of cleaningBash.values()) cleanups.add(cleanup);
      for (const callID of activeBash.keys()) cleanups.add(cleanupBash(callID));
      try {
        await Promise.all(cleanups);
      } catch (error) {
        await Promise.allSettled(cleanups);
        throw error;
      }
    };
  },
};

export { plugin };
export default plugin;
