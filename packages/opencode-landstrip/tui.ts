// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { createServer, type Socket as NetSocket } from 'node:net';
import { homedir } from 'node:os';
import path from 'node:path';

import type { Plugin as TuiPlugin } from '@opencode/plugin/tui';
import type { ResolvedTheme } from '@opencode/theme/tui';
import { RGBA } from '@opentui/core';
import { createComponent, Portal, useTerminalDimensions } from '@opentui/solid';
import { Fragment, jsx, jsxs } from '@opentui/solid/jsx-runtime';
import { createEffect, createRoot, createSignal, onCleanup, onMount } from 'solid-js';

import {
  type FilesystemDenial,
  type NetworkDenial,
  type Verdict,
  attachMonitor,
  formatMonitorEvent,
} from '@landstrip/landstrip-api/monitor';
import {
  type SandboxConfig,
  type HostReadiness,
  type LaunchInspection,
  type ShieldSelection,
  evaluateReadAccess,
  evaluateWriteAccess,
  matchesPathPattern,
  networkMode,
  probeHostReadiness,
  readGrantScopesFor,
  writeGrantScopesFor,
  sandboxPlatform,
  sandboxShieldChoices,
  sandboxShields,
} from '@landstrip/landstrip-api/shared';

import {
  InteractiveRpc,
  SandboxConfigStore,
  SessionMonitor,
  createLandstripCheck,
  normalizeOptions,
  sessionAllowancesFor,
  type SessionAllowances,
} from './shared.js';

type QueryChoice = 'once' | 'session' | 'project' | 'global' | 'deny';

interface PermissionPromptProps {
  icon: string;
  title: string;
  options: readonly { label: string; value: QueryChoice }[];
  onSelect: (value: QueryChoice) => void;
  onCancel: () => void;
  onShow: () => void;
}

const promptBorderChars = {
  topLeft: '',
  bottomLeft: '',
  vertical: '┃',
  topRight: '',
  bottomRight: '',
  horizontal: ' ',
  bottomT: '',
  topT: '',
  cross: '',
  leftT: '',
  rightT: '',
};

interface MonitorSession {
  source: string;
  root: string;
}

interface QueryContext {
  sessionID: string;
  sourceSessionID: string;
  directory: string;
}

interface FsQuery extends QueryContext {
  kind: 'fs-query';
  operation: FilesystemDenial['operation'];
  path: string;
}

interface NetworkQuery extends QueryContext {
  kind: 'net-query';
  operation: NetworkDenial['operation'];
  target: string;
}

type Query = FsQuery | NetworkQuery;

interface PromptState {
  socket: NetSocket;
  signal: AbortSignal;
  resolve: (verdict: Verdict) => void;
  notified?: boolean;
}

type QueueEntry = Query & PromptState;

function withGrants(paths: string[], grants?: ReadonlySet<string>): string[] {
  return grants?.size ? [...paths, ...grants] : paths;
}

function formatPath(input: string, base: string): string {
  const absolute = path.isAbsolute(input) ? input : path.resolve(base, input);
  const relative = path.relative(base, absolute);

  if (!relative) return '.';
  if (relative !== '..' && !relative.startsWith(`..${path.sep}`)) return relative;

  const home = homedir();
  if (absolute === home) return '~';
  if (absolute.startsWith(`${home}${path.sep}`)) return `~${absolute.slice(home.length)}`;
  return absolute;
}

function resolveThemeColors(theme: ResolvedTheme) {
  return {
    primary: theme.text.action.primary.base,
    text: theme.text.base,
    textMuted: theme.text.muted,
    backgroundPanel: theme.background.raised.base,
    backgroundMenu: theme.background.raised.high,
    backgroundElement: theme.background.action.secondary.base,
    warning: theme.text.feedback.warning.base,
    success: theme.text.feedback.success.base,
    error: theme.text.feedback.error.base,
  };
}

const tui: TuiPlugin.Definition = {
  id: 'opencode-landstrip',
  async setup(context: TuiPlugin.Context) {
    const directory = context.location?.directory ?? process.cwd();
    const ignoredOptions: string[] = [];
    const options = normalizeOptions(context.options, (field) =>
      ignoredOptions.push(`Plugin options: ${JSON.stringify(field)}`),
    );
    const configStore = new SandboxConfigStore(directory, options);
    const shieldChoices = sandboxShieldChoices(sandboxPlatform());
    const shieldsManagedByOptions = configStore.shieldsManagedByOptions;
    const installation = createLandstripCheck()();

    function reportBrokenInstallation(): boolean {
      if (installation.ok) return false;
      context.ui.toast.show({
        title: 'Broken Landstrip installation',
        message: installation.reason,
        variant: 'error',
        duration: 8000,
      });
      return true;
    }

    function LandstripPermissionPrompt(props: PermissionPromptProps) {
      const theme = resolveThemeColors(context.theme);
      const dimensions = useTerminalDimensions();
      const [selected, setSelected] = createSignal(0);
      const [expanded, setExpanded] = createSignal(false);
      onMount(props.onShow);

      function move(direction: number): void {
        setSelected((index) => (index + direction + props.options.length) % props.options.length);
      }

      function submit(): void {
        const option = props.options[selected()];
        if (option) props.onSelect(option.value);
      }

      context.keymap.layer(() => ({
        priority: 1000,
        commands: [
          { id: 'landstrip-perm-prev', bind: 'left', run: () => move(-1) },
          { id: 'landstrip-perm-next', bind: 'right', run: () => move(1) },
          { id: 'landstrip-perm-submit', bind: 'return', run: submit },
          { id: 'landstrip-perm-cancel', bind: 'escape', run: props.onCancel },
          {
            id: 'landstrip-perm-fullscreen',
            bind: 'ctrl+f',
            run: () => setExpanded((value) => !value),
          },
        ],
      }));

      const optionButtons = props.options.map((option, index) =>
        jsx('box', {
          paddingLeft: 1,
          paddingRight: 1,
          flexShrink: 0,
          get backgroundColor() {
            return selected() === index ? theme.warning : theme.backgroundMenu;
          },
          onMouseOver: () => setSelected(index),
          onMouseUp: () => {
            setSelected(index);
            props.onSelect(option.value);
          },
          children: jsx('text', {
            get fg() {
              if (selected() !== index) return theme.textMuted;
              const background = theme.warning;
              const luminance =
                0.2126 * background.r + 0.7152 * background.g + 0.0722 * background.b;
              return luminance > 0.5 ? RGBA.fromInts(0, 0, 0) : RGBA.fromInts(255, 255, 255);
            },
            children: option.label,
          }),
        }),
      );

      const children = [
        jsxs('box', {
          gap: 1,
          paddingLeft: 1,
          paddingRight: 3,
          paddingTop: 1,
          paddingBottom: 1,
          flexGrow: 1,
          children: [
            jsxs('box', {
              flexDirection: 'column',
              gap: 0,
              paddingLeft: 1,
              flexShrink: 0,
              children: [
                jsxs('box', {
                  flexDirection: 'row',
                  gap: 1,
                  flexShrink: 0,
                  children: [
                    jsx('text', { fg: theme.warning, children: '△' }),
                    jsx('text', { fg: theme.text, children: 'Permission required' }),
                  ],
                }),
                jsxs('box', {
                  flexDirection: 'row',
                  gap: 1,
                  paddingLeft: 2,
                  flexShrink: 0,
                  children: [
                    jsx('text', { fg: theme.textMuted, flexShrink: 0, children: props.icon }),
                    jsx('text', { fg: theme.text, wrapMode: 'word', children: props.title }),
                  ],
                }),
              ],
            }),
          ],
        }),
        jsxs('box', {
          get flexDirection() {
            return dimensions().width < 80 ? 'column' : 'row';
          },
          flexShrink: 0,
          gap: 1,
          paddingTop: 1,
          paddingLeft: 2,
          paddingRight: 3,
          paddingBottom: 1,
          backgroundColor: theme.backgroundElement,
          get justifyContent() {
            return dimensions().width < 80 ? 'flex-start' : 'space-between';
          },
          get alignItems() {
            return dimensions().width < 80 ? 'flex-start' : 'center';
          },
          children: [
            jsx('box', {
              flexDirection: 'row',
              gap: 1,
              flexShrink: 0,
              children: optionButtons,
            }),
            jsxs('box', {
              flexDirection: 'row',
              gap: 2,
              flexShrink: 0,
              children: [
                jsxs('text', {
                  fg: theme.text,
                  children: [
                    'ctrl+f ',
                    jsx('span', {
                      style: { fg: theme.textMuted },
                      get children() {
                        return expanded() ? 'minimize' : 'fullscreen';
                      },
                    }),
                  ],
                }),
                jsxs('text', {
                  fg: theme.text,
                  children: [
                    '⇆ ',
                    jsx('span', { style: { fg: theme.textMuted }, children: 'select' }),
                  ],
                }),
                jsxs('text', {
                  fg: theme.text,
                  children: [
                    'enter ',
                    jsx('span', { style: { fg: theme.textMuted }, children: 'confirm' }),
                  ],
                }),
              ],
            }),
          ],
        }),
      ];

      const panel = {
        border: ['left'],
        borderColor: theme.warning,
        customBorderChars: promptBorderChars,
        backgroundColor: theme.backgroundPanel,
        children,
      };
      return () => {
        if (!expanded()) {
          return jsxs('box', { ...panel, position: 'relative', maxHeight: 15 });
        }
        return Portal({
          children: jsxs('box', {
            ...panel,
            position: 'absolute',
            get top() {
              return 1 - dimensions().height;
            },
            bottom: 1,
            left: 2,
            right: 2,
          }),
        });
      };
    }

    // Keep the active prompt in arrival order when navigation hides it.
    const queue = new Set<QueueEntry>();
    const [activeEntry, setActiveEntry] = createSignal<QueueEntry>();
    const [permissionRevision, setPermissionRevision] = createSignal(0);
    const sessionAllowances = new Map<string, SessionAllowances>();

    function presentable(entry: QueueEntry, sessionID: string): boolean {
      return (
        (entry.sessionID === sessionID || entry.sourceSessionID === sessionID) &&
        !nativePermissionPending(entry)
      );
    }

    function nativePermissionPending(entry: QueueEntry): boolean {
      if ((context.data.session.permission.list(entry.sessionID)?.length ?? 0) > 0) return true;
      return (
        entry.sourceSessionID !== entry.sessionID &&
        (context.data.session.permission.list(entry.sourceSessionID)?.length ?? 0) > 0
      );
    }

    function queryDecision(entry: Query, config: SandboxConfig): Verdict | 'ask' {
      if (sandboxShields(config).length === 0) return 'allow';
      const allowances = sessionAllowances.get(entry.sourceSessionID);
      const baseDirectory = entry.directory;
      if (entry.kind === 'net-query') {
        if (allowances?.targets[entry.operation].has(entry.target)) return 'allow';
        const allowed =
          path.isAbsolute(entry.target) &&
          (config.network.allowAllUnixSockets ||
            matchesPathPattern(entry.target, config.network.allowUnixSockets, baseDirectory));
        return allowed ? 'allow' : 'ask';
      }
      const { filesystem } = config;
      return entry.operation === 'read'
        ? evaluateReadAccess(entry.path, filesystem, {
            baseDirectory,
            requireAllowMatch: true,
            allowReadOverrides: allowances?.readPaths.size ? [...allowances.readPaths] : undefined,
          })
        : evaluateWriteAccess(entry.path, filesystem, {
            baseDirectory,
            allowWriteOverrides: allowances?.writePaths.size
              ? [...allowances.writePaths]
              : undefined,
          });
    }

    function pump(fresh?: QueueEntry): void {
      const active = activeEntry();
      if (!active && !queue.size) return;
      const route = context.ui.router.current();
      const routeSessionID = route.type === 'session' ? route.sessionID : undefined;

      if (active) {
        if (promptOpen(active) && routeSessionID && presentable(active, routeSessionID)) return;
        setActiveEntry(undefined);
      }
      if (!routeSessionID) return;

      for (const next of queue) {
        if (!promptOpen(next) || !presentable(next, routeSessionID)) continue;
        // A previous prompt may have granted access while this query waited.
        if (next !== fresh) {
          try {
            const decision = queryDecision(next, configStore.forDirectory(next.directory).load());
            if (decision !== 'ask') {
              resolvePrompt(next, decision);
              continue;
            }
          } catch (error) {
            console.error('opencode-landstrip: Cannot recheck queued permission:', error);
            resolvePrompt(next, 'deny');
            continue;
          }
        }
        setActiveEntry(next);
        return;
      }
    }

    function notifyQuery(entry: QueueEntry): void {
      if (entry.notified) return;
      entry.notified = true;
      void context.attention
        .notify({
          title: `Sandbox ${entry.operation} blocked`,
          message: entry.kind === 'fs-query' ? entry.path : entry.target,
          sound: { name: 'permission' },
          notification: true,
        })
        .catch(() => undefined);
    }

    function renderSessionPrompt(props: { sessionID: string }) {
      return jsx(Fragment, {
        children: () => {
          permissionRevision();
          queueMicrotask(pump);
          const entry = activeEntry();
          if (!entry || !presentable(entry, props.sessionID)) return null;

          const filesystem = entry.kind === 'fs-query';
          const title = filesystem
            ? `${entry.operation === 'read' ? 'Read' : 'Write'} ${formatPath(entry.path, entry.directory)}`
            : `${entry.operation === 'connect' ? 'Connect' : 'Bind'} ${entry.target}`;
          const onSelect = (choice: QueryChoice) => {
            if (filesystem) resolveFsQuery(entry, choice);
            else resolveNetworkQuery(entry, choice);
          };
          return createComponent(LandstripPermissionPrompt, {
            icon: filesystem ? '→' : '%',
            title,
            options: [
              { label: 'Allow once', value: 'once' },
              { label: 'Allow for session', value: 'session' },
              ...(filesystem || path.isAbsolute(entry.target)
                ? ([
                    { label: 'Allow for project', value: 'project' },
                    { label: 'Allow globally', value: 'global' },
                  ] as const)
                : []),
              { label: 'Deny', value: 'deny' },
            ],
            onSelect,
            onCancel: () => onSelect('deny'),
            onShow: () => notifyQuery(entry),
          });
        },
      });
    }

    function resolvePrompt(entry: QueueEntry, verdict: Verdict): void {
      if (!queue.delete(entry)) return;
      entry.resolve(verdict);
      if (activeEntry() !== entry) return;
      setActiveEntry(undefined);
      queueMicrotask(pump);
    }

    function promptOpen({ socket, signal }: PromptState): boolean {
      return !signal.aborted && !socket.destroyed && !socket.readableEnded && socket.writable;
    }

    function canAnswerPrompt(entry: QueueEntry): boolean {
      const route = context.ui.router.current();
      return (
        activeEntry() === entry &&
        promptOpen(entry) &&
        route.type === 'session' &&
        presentable(entry, route.sessionID)
      );
    }

    function resolveFsQuery(entry: FsQuery & PromptState, choice: QueryChoice): void {
      if (!canAnswerPrompt(entry)) return;
      const verb = entry.operation === 'read' ? 'Read' : 'Write';
      let responseAction: Verdict = 'deny';
      let grantedUnder = '';
      try {
        if (choice !== 'deny') {
          const { directory } = entry;
          const store = configStore.forDirectory(directory);
          const { filesystem } = store.load();
          const allowances = sessionAllowances.get(entry.sourceSessionID);
          const scopes =
            entry.operation === 'read'
              ? readGrantScopesFor(
                  entry.path,
                  withGrants(filesystem.allowRead, allowances?.readPaths),
                  filesystem.denyRead,
                  directory,
                )
              : writeGrantScopesFor(
                  entry.path,
                  withGrants(filesystem.allowWrite, allowances?.writePaths),
                  filesystem.denyWrite,
                  directory,
                );
          if (choice === 'project' || choice === 'global') {
            store.persistGrant(choice, {
              filesystem:
                entry.operation === 'read' ? { allowRead: scopes } : { allowWrite: scopes },
            });
          }
          if (choice !== 'once') {
            const grants = sessionAllowancesFor(sessionAllowances, entry.sourceSessionID);
            const sessionPaths = entry.operation === 'read' ? grants.readPaths : grants.writePaths;
            for (const scope of scopes) sessionPaths.add(scope);
          }
          grantedUnder = scopes.join(', ');
          responseAction = 'allow';
        }
      } catch (error) {
        console.error('opencode-landstrip: Filesystem grant failed:', error);
      }

      resolvePrompt(entry, responseAction);
      context.ui.toast.show({
        title: 'Sandbox',
        message:
          responseAction === 'deny'
            ? `${verb} denied: ${entry.path}`
            : `${verb} allowed (${choice}) under ${grantedUnder}`,
        variant: responseAction === 'deny' ? 'warning' : 'success',
      });
    }

    function resolveNetworkQuery(entry: NetworkQuery & PromptState, choice: QueryChoice): void {
      if (!canAnswerPrompt(entry)) return;
      const action = choice === 'deny' ? 'deny' : 'allow';
      let responseAction: Verdict = action;

      try {
        if (action === 'allow') {
          if (path.isAbsolute(entry.target) && (choice === 'project' || choice === 'global')) {
            configStore.forDirectory(entry.directory).persistGrant(choice, {
              network: { allowUnixSockets: [entry.target] },
            });
          }
          if (choice !== 'once') {
            sessionAllowancesFor(sessionAllowances, entry.sourceSessionID).targets[
              entry.operation
            ].add(entry.target);
          }
        }
      } catch (error) {
        console.error('opencode-landstrip: Network grant failed:', error);
        responseAction = 'deny';
      }

      resolvePrompt(entry, responseAction);
      context.ui.toast.show({
        title: 'Sandbox',
        message:
          responseAction === 'deny'
            ? `${entry.operation} denied: ${entry.target}`
            : `${entry.operation} allowed (${choice}): ${entry.target}`,
        variant: responseAction === 'deny' ? 'warning' : 'success',
      });
    }

    const sockets = new Map<NetSocket, MonitorSession>();

    function startMonitor(sourceSessionID: string): () => void {
      const accept = (socket: NetSocket) => {
        const source = context.data.session.get(sourceSessionID);
        if (!source) {
          socket.destroy();
          return;
        }
        const routeSessionID = context.data.session.root(sourceSessionID);
        const sessionDirectory = source.location.directory || directory;
        const sessionConfig = configStore.forDirectory(sessionDirectory);
        sockets.set(socket, { source: sourceSessionID, root: routeSessionID });
        attachMonitor(socket, {
          onQuestion(trap, signal) {
            if (
              trap.kind === 'filesystem'
                ? trap.pathBytes !== undefined
                : trap.targetBytes !== undefined
            ) {
              return 'deny';
            }

            const queryContext = {
              sessionID: routeSessionID,
              sourceSessionID,
              directory: sessionDirectory,
            };
            const query: Query =
              trap.kind === 'filesystem'
                ? { ...queryContext, kind: 'fs-query', operation: trap.operation, path: trap.path }
                : {
                    ...queryContext,
                    kind: 'net-query',
                    operation: trap.operation,
                    target: trap.target,
                  };
            const decision = queryDecision(query, sessionConfig.load());
            if (decision !== 'ask') return decision;

            return new Promise<Verdict>((resolve) => {
              const cancel = () => resolvePrompt(entry, 'deny');
              const entry: QueueEntry = {
                ...query,
                socket,
                signal,
                resolve: (verdict) => {
                  signal.removeEventListener('abort', cancel);
                  resolve(verdict);
                },
              };
              signal.addEventListener('abort', cancel, { once: true });
              queue.add(entry);
              pump(entry);
            });
          },
          onReport: (report) => console.error(`opencode-landstrip: ${formatMonitorEvent(report)}`),
          onError: (error) =>
            console.error('opencode-landstrip: Monitor connection failed:', error),
          onClose: () => sockets.delete(socket),
        });
      };

      const initialRetryDelay = 250;
      let retryDelay = initialRetryDelay;
      let retryTimer: ReturnType<typeof setTimeout> | undefined;
      let server: ReturnType<typeof createServer> | undefined;

      function closeListener() {
        const listener = server;
        server = undefined;
        // Closing the listener unlinks its socket but preserves ongoing runs.
        listener?.close();
      }

      function listen() {
        retryTimer = undefined;
        const listener = createServer(accept);
        server = listener;

        const fail = (error: unknown) => {
          if (server !== listener) return;
          closeListener();
          console.error('opencode-landstrip: Monitor server failed:', error);
          retryTimer = setTimeout(listen, retryDelay).unref();
          retryDelay = Math.min(retryDelay * 2, 4_000);
        };
        listener.on('error', fail);
        listener.once('listening', () => {
          if (server === listener) retryDelay = initialRetryDelay;
        });

        try {
          listener.listen(new SessionMonitor(directory, sourceSessionID).socketPath());
        } catch (error) {
          fail(error);
        }
      }

      listen();
      return () => {
        clearTimeout(retryTimer);
        closeListener();
      };
    }

    const refreshPermissionPresentation = (): void => {
      queueMicrotask(() => {
        setPermissionRevision((revision) => revision + 1);
        pump();
      });
    };
    const unregisterPermissionAsked = context.data.on(
      'permission.asked',
      refreshPermissionPresentation,
    );
    const unregisterPermissionReplied = context.data.on(
      'permission.replied',
      refreshPermissionPresentation,
    );
    const unregisterSessionDeleted = context.data.on('session.deleted', ({ data }) => {
      sessionAllowances.delete(data.sessionID);
      for (const [socket, owner] of sockets) {
        if (owner.root === data.sessionID || owner.source === data.sessionID) socket.destroy();
      }
    });

    const [landstripOpen, setLandstripOpen] = createSignal(false);
    const [launch, setLaunch] = createSignal<LaunchInspection>();
    const [shieldChoice, setShieldChoice] = createSignal(0);
    const [confirmingEmpty, setConfirmingEmpty] = createSignal(false);
    const [sandboxRevision, setSandboxRevision] = createSignal(0);
    const [interactive, setInteractive] = createSignal<boolean>();
    const [hostReadiness, setHostReadiness] = createSignal<{
      selection: string;
      result?: HostReadiness;
    }>();
    let probe: AbortController | undefined;
    const refreshReadiness = (shields: ShieldSelection) => {
      probe?.abort();
      const controller = new AbortController();
      probe = controller;
      const selection = shields.join(' ');
      setHostReadiness({ selection });
      void probeHostReadiness(shields, { signal: controller.signal }).then((result) => {
        if (!controller.signal.aborted) setHostReadiness({ selection, result });
      });
    };
    let popLandstripMode: (() => void) | undefined;

    const closeLandstrip = () => {
      probe?.abort();
      probe = undefined;
      popLandstripMode?.();
      popLandstripMode = undefined;
      setConfirmingEmpty(false);
      setLandstripOpen(false);
      setLaunch(undefined);
    };
    const moveShieldChoice = (step: number) => {
      if (launch() || shieldsManagedByOptions) return;
      setConfirmingEmpty(false);
      setShieldChoice((index) => (index + step + shieldChoices.length) % shieldChoices.length);
    };
    const applyShields = () => {
      if (launch() || shieldsManagedByOptions) return;
      const shields = shieldChoices[shieldChoice()]!;
      if (shields.length === 0 && !confirmingEmpty()) {
        setConfirmingEmpty(true);
        return;
      }
      setConfirmingEmpty(false);
      try {
        const scope = configStore.setShields(shields);
        setSandboxRevision((revision) => revision + 1);
        refreshReadiness(shields);
        context.ui.toast.show({
          title: 'Sandbox',
          message: `Shields: ${shields.join(', ') || 'none'} (${scope} config)`,
          variant: shields.length > 0 ? 'success' : 'warning',
        });
      } catch (error) {
        context.ui.toast.show({ title: 'Sandbox', message: String(error), variant: 'error' });
      }
    };
    const cancelLandstrip = () => {
      if (confirmingEmpty()) setConfirmingEmpty(false);
      else closeLandstrip();
    };

    function LandstripPane() {
      const theme = resolveThemeColors(context.theme);
      const dimensions = useTerminalDimensions();

      context.keymap.layer(() => ({
        mode: 'modal',
        enabled: () => landstripOpen(),
        priority: 1000,
        commands: [
          { id: 'landstrip-shields-prev', bind: 'left', run: () => moveShieldChoice(-1) },
          { id: 'landstrip-shields-next', bind: 'right', run: () => moveShieldChoice(1) },
          { id: 'landstrip-shields-apply', bind: 'return', run: applyShields },
          {
            id: 'landstrip-launch',
            bind: 'tab',
            run: () => {
              if (!confirmingEmpty()) setLaunch(launch() ? undefined : configStore.inspectLaunch());
            },
          },
          {
            id: 'landstrip-refresh-host',
            bind: 'r',
            run: () => {
              if (launch()) setLaunch(configStore.inspectLaunch());
              else if (!confirmingEmpty()) refreshReadiness(sandboxShields(configStore.load()));
            },
          },
          { id: 'landstrip-cancel', bind: 'escape', run: cancelLandstrip },
        ],
      }));

      const row = (label: string, value: string) =>
        jsxs('box', {
          flexDirection: 'row',
          paddingLeft: 2,
          paddingRight: 2,
          children: [
            jsx('text', { fg: theme.textMuted, width: 22, children: label }),
            jsx('text', { fg: theme.text, flexGrow: 1, wrapMode: 'word', children: value }),
          ],
        });

      return Portal({
        get children() {
          if (!landstripOpen()) return null;
          const inspection = launch();
          sandboxRevision();
          const ignored = [...ignoredOptions];
          const config = configStore.load(ignored);
          const shields = sandboxShields(config);
          const network = networkMode(config, shields);
          const target = configStore.target();
          const snapshot = hostReadiness();
          const checked = snapshot?.selection === shields.join(' ');
          const readiness = checked ? snapshot?.result : undefined;
          const hostStatus = !checked
            ? 'Not checked'
            : !readiness
              ? 'Checking…'
              : readiness.status === 'ready'
                ? 'Ready'
                : readiness.status === 'unavailable'
                  ? 'Unavailable'
                  : 'Check failed';
          const values = (items: readonly string[]) => items.join(', ') || 'none';
          const status = shields.length > 0 ? 'Shields selected' : 'OFF';
          return jsxs('box', {
            position: 'absolute',
            zIndex: 4000,
            bottom: 0,
            left: 0,
            right: 0,
            get height() {
              return Math.min(22, Math.max(12, dimensions().height - 2));
            },
            flexDirection: 'column',
            border: ['top'],
            borderColor: theme.primary,
            backgroundColor: theme.backgroundPanel,
            children: [
              jsxs('box', {
                flexDirection: 'row',
                paddingLeft: 2,
                paddingRight: 2,
                paddingTop: 1,
                paddingBottom: 1,
                justifyContent: 'space-between',
                children: [
                  jsx('text', {
                    fg: theme.primary,
                    children: inspection ? 'Sandbox · Launch' : 'Sandbox',
                  }),
                  jsx('text', {
                    fg: shields.length > 0 ? theme.primary : theme.warning,
                    children: status,
                  }),
                ],
              }),
              ...(inspection
                ? 'error' in inspection
                  ? [row('Invalid launch', inspection.error)]
                  : inspection.rows.map(([label, value]) => row(label, value))
                : [
                    row('Host readiness', hostStatus),
                    readiness && readiness.status !== 'ready'
                      ? row('Diagnostic', readiness.reason)
                      : null,
                    ...ignored.map((field) => row('Ignored field', field)),
                    row('Shields', values(shields)),
                    shieldsManagedByOptions
                      ? null
                      : row('Select shields', values(shieldChoices[shieldChoice()]!)),
                    row(
                      'Network',
                      network === 'open'
                        ? 'Unrestricted'
                        : network === 'blocked'
                          ? 'Blocked'
                          : 'Proxied',
                    ),
                    interactive() === undefined
                      ? null
                      : row('Interactive', interactive() ? 'Yes' : 'No'),
                    row('Allowed Domains', values(config.network.allowedDomains)),
                    row('Denied Domains', values(config.network.deniedDomains)),
                    row('Allowed Reads', values(config.filesystem.allowRead)),
                    row('Denied Reads', values(config.filesystem.denyRead)),
                    row('Always Denied Reads', values(config.filesystem.denyReadAlways)),
                    row('Allowed Writes', values(config.filesystem.allowWrite)),
                    row('Denied Writes', values(config.filesystem.denyWrite)),
                    row('Always Denied Writes', values(config.filesystem.denyWriteAlways)),
                    row(
                      'Configuration Scope',
                      shieldsManagedByOptions
                        ? 'Plugin options'
                        : target.scope === 'project'
                          ? 'Project'
                          : 'Global',
                    ),
                    row('Configuration File', formatPath(target.path, directory)),
                  ]),
              jsx('box', { flexGrow: 1 }),
              jsx('text', {
                fg: confirmingEmpty() ? theme.warning : theme.textMuted,
                marginLeft: 2,
                marginRight: 2,
                marginBottom: 1,
                children: inspection
                  ? 'Tab overview · R refresh limits · Esc close'
                  : confirmingEmpty()
                    ? 'Run without shields? Landstrip still manages commands. Enter confirm · Esc cancel'
                    : shieldsManagedByOptions
                      ? 'Shields set by plugin options · Tab launch · R refresh host · Esc close'
                      : '←/→ shields · Enter apply · Tab launch · R refresh host · Esc close',
              }),
            ],
          });
        },
      });
    }

    const refreshInteractive = async () => {
      setInteractive(undefined);
      const location = context.location ?? context.data.location.default();
      try {
        const value = await context.client.rpc(InteractiveRpc).interactive({}, { location });
        setInteractive(value as boolean);
      } catch (error) {
        console.error('opencode-landstrip: Cannot read the interactive option:', error);
      }
    };

    const showLandstrip = () => {
      if (landstripOpen()) return;
      void refreshInteractive();
      const shields = sandboxShields(configStore.load());
      const current = shields.join(',');
      setShieldChoice(
        Math.max(
          0,
          shieldChoices.findIndex((choice) => choice.join(',') === current),
        ),
      );
      refreshReadiness(shields);
      setLandstripOpen(true);
      popLandstripMode = context.keymap.mode.push('modal');
    };

    context.keymap.layer(() => ({
      mode: 'global',
      commands: [
        {
          id: 'sandbox',
          title: 'Sandbox',
          description: 'Check host support, select shields, and inspect sandbox policy',
          palette: true,
          suggested: true,
          slash: { name: 'sandbox' },
          run: showLandstrip,
        },
      ],
    }));

    // Persistent status badge in the prompt area.
    const statusBadge = () => {
      sandboxRevision();
      const config = configStore.load();
      const theme = resolveThemeColors(context.theme);

      if (!installation.ok) {
        return jsx('text', { fg: theme.error, children: 'sandbox · broken installation' });
      }
      const shields = sandboxShields(config);
      if (!shields.length) {
        return jsx('text', { fg: theme.textMuted, children: 'sandbox · no shields' });
      }

      const network = networkMode(config, shields);
      return jsx('text', {
        fg: network === 'open' ? theme.warning : theme.success,
        children: `sandbox · net ${network}`,
      });
    };

    context.ui.slot({
      append: 'app',
      render: () => jsx(LandstripPane, {}),
    });
    context.ui.slot({
      append: 'home.footer.status',
      render: statusBadge,
    });
    context.ui.slot({
      append: 'prompt.footer.status',
      render: statusBadge,
    });
    context.ui.slot({
      append: 'session.composer.top',
      render: (props) => renderSessionPrompt(props),
    });

    // First-run onboarding: a single quiet pointer to the default-strict policy
    // and the inspector command.
    try {
      const [persisted, setPersisted] = context.storage.store<{ onboarded?: boolean }>(
        'opencode-landstrip',
        { initial: { onboarded: false } },
      );
      if (
        !persisted.onboarded &&
        sandboxShields(configStore.load()).length > 0 &&
        !reportBrokenInstallation()
      ) {
        void setPersisted((draft) => {
          draft.onboarded = true;
        }).catch(() => undefined);
        context.ui.toast.show({
          title: 'Sandbox active',
          message: 'Run /sandbox to inspect the policy and shields.',
          variant: 'info',
          duration: 8000,
        });
      }
    } catch (error) {
      console.error('opencode-landstrip: Onboarding failed:', error);
    }

    function watchSessions() {
      return createRoot((dispose) => {
        const listeners = new Map<string, () => void>();
        createEffect(() => {
          const route = context.ui.router.current();
          const wanted = new Set<string>();
          if (route.type === 'session') {
            wanted.add(route.sessionID);
            const root = context.data.session.root(route.sessionID);
            wanted.add(root);
            for (const id of context.data.session.family(root)) {
              if (context.data.session.status(id) === 'running') wanted.add(id);
            }
          }
          for (const [id, stop] of listeners) {
            if (wanted.has(id)) continue;
            stop();
            listeners.delete(id);
          }
          for (const id of wanted) {
            if (!listeners.has(id)) listeners.set(id, startMonitor(id));
          }
        });
        onCleanup(() => {
          for (const stop of listeners.values()) stop();
        });
        return dispose;
      });
    }

    const stopMonitor = process.platform === 'linux' ? watchSessions() : undefined;
    return () => {
      closeLandstrip();
      unregisterPermissionAsked();
      unregisterPermissionReplied();
      unregisterSessionDeleted();
      sessionAllowances.clear();
      stopMonitor?.();
      for (const socket of sockets.keys()) socket.destroy();
      for (const entry of queue) resolvePrompt(entry, 'deny');
      sockets.clear();
    };
  },
};

export { tui };
export default tui;
