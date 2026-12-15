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
import { createSignal, onMount } from 'solid-js';

import {
  type FilesystemDenial,
  type NetworkDenial,
  VarlinkDecoder,
} from '@landstrip/landstrip-api/monitor';
import {
  decisionReply,
  evaluateReadAccess,
  evaluateWriteAccess,
  isQuestion,
  matchesPathPattern,
  decodeMonitorCall,
  readGrantScopesFor,
  writeGrantScopesFor,
} from '@landstrip/landstrip-api/shared';

import {
  SandboxConfigStore,
  MonitorPortDiscovery,
  createLandstripCheck,
  decodeMonitorSessionHello,
  normalizeOptions,
  nextSandboxPermissionIndex,
  sessionAllowancesFor,
  rootSessionIDFor,
  shouldRenderSandboxPermission,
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
  pending: Set<string>;
}

interface PendingQuery {
  socket: NetSocket;
  queryId: string;
  sessionID: string;
  sourceSessionID: string;
  directory: string;
  notified?: boolean;
}

interface FsQueryEntry extends PendingQuery {
  kind: 'fs-query';
  operation: FilesystemDenial['operation'];
  path: string;
}

interface NetworkQueryEntry extends PendingQuery {
  kind: 'net-query';
  operation: NetworkDenial['operation'];
  target: string;
}

type QueueEntry = FsQueryEntry | NetworkQueryEntry;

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
    background: theme.background.base,
    backgroundPanel: theme.background.raised.base,
    backgroundMenu: theme.background.raised.high,
    backgroundElement: theme.background.action.secondary.base,
    border: theme.border.base,
    warning: theme.text.feedback.warning.base,
    warningRgba: theme.text.feedback.warning.base,
    success: theme.text.feedback.success.base,
    error: theme.text.feedback.error.base,
  };
}

const tui: TuiPlugin.Definition = {
  id: 'opencode-landstrip',
  async setup(context: TuiPlugin.Context) {
    const directory = context.location?.directory ?? process.cwd();
    const optionOverrides = normalizeOptions(context.options);
    const enabledManagedByOptions = optionOverrides.enabled !== undefined;
    const configStore = new SandboxConfigStore(directory, optionOverrides);
    const discovery = new MonitorPortDiscovery(directory);
    const checkLandstrip = createLandstripCheck();

    function reportBrokenInstallation(): boolean {
      const check = checkLandstrip();
      if (check.ok) return false;
      context.ui.toast.show({
        title: 'Broken Landstrip installation',
        message: check.reason,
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
              const background = theme.warningRgba;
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
                      children: expanded() ? 'minimize' : 'fullscreen',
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

      if (expanded()) {
        return Portal({
          children: jsxs('box', {
            top: dimensions().height * -1 + 1,
            bottom: 1,
            left: 2,
            right: 2,
            position: 'absolute',
            border: ['left'],
            borderColor: theme.warning,
            customBorderChars: promptBorderChars,
            backgroundColor: theme.backgroundPanel,
            children,
          }),
        });
      }
      return jsxs('box', {
        top: 0,
        maxHeight: 15,
        bottom: 0,
        left: 0,
        right: 0,
        position: 'relative',
        border: ['left'],
        borderColor: theme.warning,
        customBorderChars: promptBorderChars,
        backgroundColor: theme.backgroundPanel,
        children,
      });
    }

    let queue: QueueEntry[] = [];
    const [activeEntry, setActiveEntry] = createSignal<QueueEntry>();
    const [permissionRevision, setPermissionRevision] = createSignal(0);
    const sessionAllowances = new Map<string, SessionAllowances>();

    function nativePermissionPending(entry: QueueEntry): boolean {
      if ((context.data.session.permission.list(entry.sessionID)?.length ?? 0) > 0) return true;
      return (
        entry.sourceSessionID !== entry.sessionID &&
        (context.data.session.permission.list(entry.sourceSessionID)?.length ?? 0) > 0
      );
    }

    function pump(): void {
      const active = activeEntry();
      if (!active && queue.length === 0) return;
      const route = context.ui.router.current();
      const routeSessionID = route.type === 'session' ? route.sessionID : undefined;

      if (active) {
        if (active.sessionID === routeSessionID && !nativePermissionPending(active)) return;
        queue.unshift(active);
        setActiveEntry(undefined);
      }
      if (!routeSessionID) return;

      const index = nextSandboxPermissionIndex(queue, routeSessionID, nativePermissionPending);
      if (index === -1) return;
      const [next] = queue.splice(index, 1);
      setActiveEntry(next);
    }

    function enqueueEntry(entry: QueueEntry): void {
      queue.push(entry);
      pump();
    }

    function finishActive(): void {
      setActiveEntry(undefined);
      queueMicrotask(pump);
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
        get children() {
          permissionRevision();
          queueMicrotask(pump);
          const entry = activeEntry();
          const hostPromptActive = Boolean(entry && nativePermissionPending(entry));
          const showEntry = Boolean(
            entry &&
            shouldRenderSandboxPermission(entry.sessionID, props.sessionID, hostPromptActive),
          );
          if (showEntry && entry?.kind === 'fs-query') {
            const verb = entry.operation === 'read' ? 'Read' : 'Write';
            return createComponent(LandstripPermissionPrompt, {
              icon: '→',
              title: `${verb} ${formatPath(entry.path, entry.directory)}`,
              options: [
                { label: 'Allow once', value: 'once' },
                { label: 'Allow for session', value: 'session' },
                { label: 'Allow for project', value: 'project' },
                { label: 'Allow globally', value: 'global' },
                { label: 'Deny', value: 'deny' },
              ],
              onSelect: (choice) => resolveFsQuery(entry, choice),
              onCancel: () => resolveFsQuery(entry, 'deny'),
              onShow: () => notifyQuery(entry),
            });
          }
          if (showEntry && entry?.kind === 'net-query') {
            const verb = entry.operation === 'connect' ? 'Connect' : 'Bind';
            const isUnixSocket = path.isAbsolute(entry.target);
            return createComponent(LandstripPermissionPrompt, {
              icon: '%',
              title: `${verb} ${entry.target}`,
              options: isUnixSocket
                ? [
                    { label: 'Allow once', value: 'once' },
                    { label: 'Allow for session', value: 'session' },
                    { label: 'Allow for project', value: 'project' },
                    { label: 'Allow globally', value: 'global' },
                    { label: 'Deny', value: 'deny' },
                  ]
                : [
                    { label: 'Allow once', value: 'once' },
                    { label: 'Allow for session', value: 'session' },
                    { label: 'Deny', value: 'deny' },
                  ],
              onSelect: (choice) => resolveNetworkQuery(entry, choice),
              onCancel: () => resolveNetworkQuery(entry, 'deny'),
              onShow: () => notifyQuery(entry),
            });
          }
          return null;
        },
      });
    }

    function respondQuery(socket: NetSocket, queryId: string, action: 'allow' | 'deny'): void {
      sockets.get(socket)?.pending.delete(queryId);
      if (!socket.destroyed) socket.write(decisionReply(queryId, action));
    }

    function canAnswerPrompt(entry: QueueEntry): boolean {
      const route = context.ui.router.current();
      return (
        activeEntry() === entry &&
        !entry.socket.destroyed &&
        route.type === 'session' &&
        route.sessionID === entry.sessionID &&
        !nativePermissionPending(entry)
      );
    }

    function resolveFsQuery(entry: FsQueryEntry, choice: QueryChoice): void {
      if (!canAnswerPrompt(entry)) return;
      const verb = entry.operation === 'read' ? 'Read' : 'Write';
      let responseAction: 'allow' | 'deny' = 'deny';
      let grantedUnder = '';
      try {
        if (choice !== 'deny') {
          const { directory } = entry;
          const store = configStore.forDirectory(directory);
          const { filesystem } = store.load();
          const allowances = sessionAllowances.get(entry.sessionID);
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
            const grants = sessionAllowancesFor(sessionAllowances, entry.sessionID);
            const sessionPaths = entry.operation === 'read' ? grants.readPaths : grants.writePaths;
            for (const scope of scopes) sessionPaths.add(scope);
          }
          grantedUnder = scopes.join(', ');
          responseAction = 'allow';
        }
      } catch (error) {
        console.error('opencode-landstrip: Filesystem grant failed:', error);
      }

      try {
        respondQuery(entry.socket, entry.queryId, responseAction);
        context.ui.toast.show({
          title: 'Sandbox',
          message:
            responseAction === 'deny'
              ? `${verb} denied: ${entry.path}`
              : `${verb} allowed (${choice}) under ${grantedUnder}`,
          variant: responseAction === 'deny' ? 'warning' : 'success',
        });
      } finally {
        finishActive();
      }
    }

    function resolveNetworkQuery(entry: NetworkQueryEntry, choice: QueryChoice): void {
      if (!canAnswerPrompt(entry)) return;
      const action = choice === 'deny' ? 'deny' : 'allow';
      let responseAction: 'allow' | 'deny' = action;

      try {
        if (action === 'allow') {
          if (path.isAbsolute(entry.target) && (choice === 'project' || choice === 'global')) {
            configStore.forDirectory(entry.directory).persistGrant(choice, {
              network: { allowUnixSockets: [entry.target] },
            });
          }
          if (choice !== 'once') {
            sessionAllowancesFor(sessionAllowances, entry.sessionID).targets.add(entry.target);
          }
        }
      } catch (error) {
        console.error('opencode-landstrip: Network grant failed:', error);
        responseAction = 'deny';
      }

      try {
        respondQuery(entry.socket, entry.queryId, responseAction);
        context.ui.toast.show({
          title: 'Sandbox',
          message:
            responseAction === 'deny'
              ? `${entry.operation} denied: ${entry.target}`
              : `${entry.operation} allowed (${choice}): ${entry.target}`,
          variant: responseAction === 'deny' ? 'warning' : 'success',
        });
      } finally {
        finishActive();
      }
    }

    // Both Linux backends send Varlink calls through fd 3. The server plugin
    // connects it here via /dev/tcp so the TUI can answer held accesses.
    const sockets = new Map<NetSocket, MonitorSession | undefined>();

    function startMonitor(): () => void {
      let stopped = false;
      const server = createServer((socket) => {
        sockets.set(socket, undefined);
        const pending = new Set<string>();
        const decoder = new VarlinkDecoder();
        let sourceSessionID: string | undefined;
        let routeSessionID: string | undefined;
        let sessionDirectory: string | undefined;

        socket.on('data', (chunk: Buffer) => {
          try {
            for (const call of decoder.push(chunk)) {
              if (!sourceSessionID || !routeSessionID || !sessionDirectory) {
                const hello = decodeMonitorSessionHello(call);
                const sourceSession = hello ? context.data.session.get(hello.sessionID) : undefined;
                const rootSession = hello
                  ? rootSessionIDFor(hello.sessionID, (sessionID) =>
                      context.data.session.get(sessionID),
                    )
                  : undefined;
                if (!hello || !sourceSession || !rootSession) {
                  socket.destroy();
                  return;
                }
                sourceSessionID = hello.sessionID;
                routeSessionID = rootSession;
                sockets.set(socket, { source: sourceSessionID, root: routeSessionID, pending });
                sessionDirectory = sourceSession.location.directory || directory;
                continue;
              }

              const trap = decodeMonitorCall(call);
              if (!isQuestion(trap)) continue;
              if (pending.has(trap.question)) continue;
              pending.add(trap.question);

              const config = configStore.forDirectory(sessionDirectory).load();
              if (!config.enabled) {
                respondQuery(socket, trap.question, 'allow');
                continue;
              }

              const allowances = sessionAllowances.get(routeSessionID);
              if (trap.kind === 'filesystem') {
                const { filesystem } = config;
                const sessionAllowed =
                  trap.operation === 'read'
                    ? evaluateReadAccess(
                        trap.path,
                        {
                          ...filesystem,
                          allowRead: withGrants(filesystem.allowRead, allowances?.readPaths),
                        },
                        { baseDirectory: sessionDirectory, requireAllowMatch: true },
                      ) === 'allow'
                    : evaluateWriteAccess(
                        trap.path,
                        {
                          ...filesystem,
                          allowWrite: withGrants(filesystem.allowWrite, allowances?.writePaths),
                        },
                        { baseDirectory: sessionDirectory },
                      ) === 'allow';
                if (sessionAllowed) {
                  respondQuery(socket, trap.question, 'allow');
                  continue;
                }
                enqueueEntry({
                  kind: 'fs-query',
                  socket,
                  queryId: trap.question,
                  operation: trap.operation,
                  path: trap.path,
                  sessionID: routeSessionID,
                  sourceSessionID,
                  directory: sessionDirectory,
                });
              } else {
                const socketAllowed =
                  allowances?.targets.has(trap.target) ||
                  (path.isAbsolute(trap.target) &&
                    (config.network.allowAllUnixSockets ||
                      matchesPathPattern(
                        trap.target,
                        config.network.allowUnixSockets,
                        sessionDirectory,
                      )));
                if (socketAllowed) {
                  respondQuery(socket, trap.question, 'allow');
                  continue;
                }
                enqueueEntry({
                  kind: 'net-query',
                  socket,
                  queryId: trap.question,
                  operation: trap.operation,
                  target: trap.target,
                  sessionID: routeSessionID,
                  sourceSessionID,
                  directory: sessionDirectory,
                });
              }
            }
          } catch (error) {
            console.error('opencode-landstrip: invalid monitor call', error);
            socket.destroy();
          }
        });
        socket.once('end', () => {
          try {
            decoder.end();
          } catch (error) {
            console.error('opencode-landstrip: truncated monitor call', error);
            socket.destroy();
          }
        });

        const cleanup = () => {
          if (!sockets.delete(socket)) return;
          if (!socket.destroyed) socket.destroy();
          if (pending.size === 0) return;
          pending.clear();
          // Drop queued queries even when there is no session route to pump.
          const queued = queue.length;
          queue = queue.filter((entry) => entry.socket !== socket);
          if (activeEntry()?.socket === socket) finishActive();
          else if (queue.length !== queued) queueMicrotask(pump);
        };
        socket.on('error', cleanup);
        socket.once('close', cleanup);
      });

      const stop = () => {
        stopped = true;
        if (server.listening) server.close();
        try {
          discovery.remove();
        } catch (error) {
          console.error('opencode-landstrip: Monitor cleanup failed:', error);
        }
      };
      server.on('error', (error) => {
        console.error('opencode-landstrip: Monitor server failed:', error);
        stop();
      });

      server.listen(0, '127.0.0.1', () => {
        // Disposal can race the asynchronous bind.
        if (stopped) {
          server.close();
          return;
        }
        const address = server.address();
        if (address && typeof address === 'object') {
          try {
            discovery.publish(address.port);
          } catch (error) {
            console.error('opencode-landstrip: Monitor publication failed:', error);
            stop();
          }
        }
      });
      return stop;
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
        if (owner?.root === data.sessionID || owner?.source === data.sessionID) socket.destroy();
      }
    });

    const [landstripOpen, setLandstripOpen] = createSignal(false);
    const [confirmingDisable, setConfirmingDisable] = createSignal(false);
    const [sandboxRevision, setSandboxRevision] = createSignal(0);
    let popLandstripMode: (() => void) | undefined;

    const closeLandstrip = () => {
      popLandstripMode?.();
      popLandstripMode = undefined;
      setConfirmingDisable(false);
      setLandstripOpen(false);
    };
    const toggleLandstrip = () => {
      if (enabledManagedByOptions) {
        context.ui.toast.show({
          title: 'Landstrip',
          message: 'Sandbox state is managed by plugin options',
          variant: 'warning',
        });
        return;
      }

      const config = configStore.load();
      if (config.enabled && !confirmingDisable()) {
        setConfirmingDisable(true);
        return;
      }
      setConfirmingDisable(false);
      const enabled = !config.enabled;
      const scope = configStore.setEnabled(enabled);
      setSandboxRevision((revision) => revision + 1);
      if (enabled && reportBrokenInstallation()) return;
      context.ui.toast.show({
        title: 'Landstrip',
        message: `Sandbox ${enabled ? 'enabled' : 'disabled'} (${scope} config)`,
        variant: enabled ? 'success' : 'warning',
      });
    };
    const cancelLandstrip = () => {
      if (confirmingDisable()) setConfirmingDisable(false);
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
          { id: 'landstrip-toggle', bind: 'return', run: toggleLandstrip },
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
          sandboxRevision();
          const config = configStore.load();
          const target = configStore.target();
          const check = config.enabled ? checkLandstrip() : undefined;
          const broken = check?.ok === false;
          const values = (items: readonly string[]) => items.join(', ') || 'none';
          const status = enabledManagedByOptions
            ? config.enabled
              ? 'Active (plugin options)'
              : 'Disabled by plugin options'
            : config.enabled
              ? 'Active'
              : 'Disabled by configuration';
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
                  jsx('text', { fg: theme.primary, children: 'Landstrip' }),
                  jsx('text', {
                    fg: broken ? theme.error : config.enabled ? theme.success : theme.warning,
                    children: broken ? 'Broken installation' : status,
                  }),
                ],
              }),
              broken ? row('Installation error', check.reason) : null,
              row('Network', config.network.allowNetwork ? 'Unrestricted' : 'Proxied'),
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
                enabledManagedByOptions
                  ? 'Plugin options'
                  : target.scope === 'project'
                    ? 'Project'
                    : 'Global',
              ),
              row('Configuration File', formatPath(target.path, directory)),
              jsx('box', { flexGrow: 1 }),
              jsx('text', {
                fg: confirmingDisable() ? theme.error : theme.textMuted,
                marginLeft: 2,
                marginRight: 2,
                marginBottom: 1,
                children: confirmingDisable()
                  ? 'Disable the sandbox? Commands will run without OS isolation.  Enter confirm · Esc cancel'
                  : enabledManagedByOptions
                    ? 'Sandbox state is managed by plugin options · Esc close'
                    : `Enter ${config.enabled ? 'disable' : 'enable'} · Esc close`,
              }),
            ],
          });
        },
      });
    }

    const showLandstrip = () => {
      if (landstripOpen()) return;
      setLandstripOpen(true);
      popLandstripMode = context.keymap.mode.push('modal');
    };

    context.keymap.layer(() => ({
      mode: 'global',
      commands: [
        {
          id: 'landstrip',
          title: 'Landstrip',
          description: 'Manage the Landstrip sandbox',
          palette: true,
          suggested: true,
          slash: { name: 'landstrip' },
          run: showLandstrip,
        },
      ],
    }));

    // Persistent status badge in the prompt area.
    const statusBadge = () => {
      sandboxRevision();
      const config = configStore.load();
      const theme = resolveThemeColors(context.theme);

      if (!config.enabled) return jsx('text', { fg: theme.textMuted, children: 'sandbox off' });
      if (!checkLandstrip().ok) {
        return jsx('text', { fg: theme.error, children: 'sandbox · broken installation' });
      }

      const open = config.network.allowNetwork;
      return jsx('text', {
        fg: open ? theme.warning : theme.success,
        children: `sandbox · ${open ? 'net open' : 'net proxied'}`,
      });
    };

    context.ui.slot({
      append: 'app',
      render: () => jsx(LandstripPane, {}),
    });
    context.ui.slot({
      append: 'home.footer.status',
      render: () => statusBadge(),
    });
    context.ui.slot({
      append: 'prompt.footer.status',
      render: () => statusBadge(),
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
      if (!persisted.onboarded && configStore.load().enabled && !reportBrokenInstallation()) {
        void setPersisted((draft) => {
          draft.onboarded = true;
        }).catch(() => undefined);
        context.ui.toast.show({
          title: 'Sandbox active',
          message: 'Landstrip sandbox is on. Run /landstrip to inspect it.',
          variant: 'info',
          duration: 8000,
        });
      }
    } catch (error) {
      console.error('opencode-landstrip: Onboarding failed:', error);
    }

    const stopMonitor = process.platform === 'linux' ? startMonitor() : undefined;
    return () => {
      closeLandstrip();
      unregisterPermissionAsked();
      unregisterPermissionReplied();
      unregisterSessionDeleted();
      sessionAllowances.clear();
      // Deny any still-held queries so the sandboxed children don't hang, then
      // tear down the socket server and drop the discovery file.
      const active = activeEntry();
      setActiveEntry(undefined);
      if (active) respondQuery(active.socket, active.queryId, 'deny');
      for (const entry of queue) respondQuery(entry.socket, entry.queryId, 'deny');
      queue.length = 0;
      for (const socket of sockets.keys()) socket.destroy();
      sockets.clear();
      stopMonitor?.();
    };
  },
};

export { tui };
export default tui;
