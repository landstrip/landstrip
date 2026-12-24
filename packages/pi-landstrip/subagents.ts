// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import {
  closeSync,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gte, parse, valid } from 'semver';

import {
  type ExtensionAPI,
  type ExtensionContext,
  getAgentDir,
  type MessageRenderOptions,
  SessionManager,
  type Theme,
  type ToolDefinition,
} from '@earendil-works/pi-coding-agent';
import {
  Box,
  fuzzyFilter,
  matchesKey,
  Input,
  type TUI,
  type SettingItem,
  SettingsList,
  Text,
  truncateToWidth,
  visibleWidth,
  wrapTextWithAnsi,
} from '@earendil-works/pi-tui';
import {
  canonicalizeHost,
  canonicalizePath,
  type HostReadiness,
  inspectPluginLaunch,
  type LaunchInspection,
  probeHostReadiness,
  sandboxPlatform,
  sandboxShieldChoices,
} from '@landstrip/landstrip-api/shared';
import { type Static, Type } from 'typebox';
import { Check } from 'typebox/value';

import {
  encodeLandstripContext,
  type LandstripContextV3,
  LANDSTRIP_CONTEXT_ENV,
  LANDSTRIP_RUNTIME_VERSION,
  type LandstripPermissionAskDecision,
  type LandstripPermissionAsk,
  type LandstripPermissionAskRequest,
} from './api.ts';
import {
  type AgentCatalog,
  type AgentDefinition,
  agentSupportsMode,
  availableAgents,
  isPrimaryAgent,
  loadAgentCatalog,
  mergePermissionRules,
  permissionAlwaysDenied,
  permissionDecision,
  type PermissionRules,
} from './agents.ts';
import {
  canDeleteProjectAgent,
  deleteProjectAgent,
  prepareProjectAgentEditor,
} from './agent-files.ts';
import { AgentInspector } from './agent-inspector.ts';
import {
  type CommandSubagentRuntime,
  matchingTasksById,
  registerLandstripCommands,
} from './commands.ts';
import {
  clearAgentDisabledForScope,
  clearMaxSubagentsConfigForScope,
  getPiConfigPaths,
  isProjectTrusted,
  loadAgentDisabledOverrides,
  loadMaxSubagentsSettings,
  MAX_SUBAGENTS,
  setAgentDisabledForScope,
  setMaxSubagentsConfigForScope,
} from './config.ts';
import type { LandstripIntegration, LandstripRpcWorkerLaunch } from './index.ts';
import { LogSearch } from './log-search.ts';
import { type ExtensionUiRequest, type ExtensionUiResult, RpcProcess } from './rpc-process.ts';
import { resolveWorkerAuth, workerAuthHost, workerAuthResolver } from './worker-auth.ts';
import { serveWorkerAuth } from './worker-auth-channel.ts';
import { workerEnvironment } from './worker-environment.ts';
import { collectWorkerResourceReadPaths } from './worker-resources.ts';
import {
  extractLogMessageParts,
  formatExpandHint,
  isStreamStatusPlaceholder,
  parseTaskEnvelope,
  renderMarkdownLines,
  renderPlainLines,
  renderSubagentSessionLog,
  SubagentReportComponent,
  type SubagentLogEntry,
  upsertSubagentReportComponent,
} from './markdown-view.ts';
import { PermissionPanel } from './permission-panel.ts';
import { PANEL_INSET, panelRow } from './panel.ts';
import { PolicyInspector } from './policy-inspector.ts';
import {
  AsyncQueue,
  colorizeAgentText,
  formatError,
  isRecord,
  PermissionPromptCoordinator,
} from './util.ts';

const TASK_ENTRY = 'landstrip.task';
const TASK_WIDGET = 'landstrip.subagents';
const TASK_WIDGET_ROWS = 8;
const PRIMARY_AGENT_ENTRY = 'landstrip.primary-agent';
const WORKER_ENV = 'PI_LANDSTRIP_WORKER';
const CONTROL_TITLE = 'pi-landstrip:control:v1';
const MAX_DEPTH = 3;
const packageDir = dirname(fileURLToPath(import.meta.url));
const MAX_TASK_OUTPUT_BYTES = 64 * 1024;
const INSPECTOR_BODY_LINES = 16;
const AGENT_LIST_ROWS = 7;
const TASK_LIST_ROWS = 11;
/** Must match the overlayOptions maxHeight the landstrip dialog is opened with. */
const OVERLAY_HEIGHT_RATIO = 0.7;
const AGENT_TAB_CHROME_ROWS = 10;
/** Measured rows the tasks tab draws around its list. */
const TASK_TAB_CHROME_ROWS = 6;

export function dialogTabs(theme: Theme, tabs: readonly string[], active: string): string {
  return tabs
    .map((tab) =>
      tab === active
        ? theme.inverse(theme.fg('accent', theme.bold(` ${tab} `)))
        : theme.fg('muted', tab),
    )
    .join('  ');
}

export function dialogKeys(
  theme: Theme,
  hints: ReadonlyArray<readonly [key: string, description: string]>,
): string {
  const separator = theme.fg('dim', '  ·  ');
  return hints
    .map(([key, description]) => `${theme.fg('accent', key)} ${theme.fg('muted', description)}`)
    .join(separator);
}

const PI_THINKING_LEVELS = new Set(['off', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max']);
const FALLBACK_THINKING_LEVEL = 'medium';

/**
 * Parse a task `model` override of the form `provider/model[:level]`. The provider is
 * required. The suffix after the last colon is a thinking level only when it is a valid
 * level, so model IDs that contain colons (e.g. `...:free`) stay intact. `variant` is
 * undefined when no level was given.
 */
function parseTaskModelOverride(value: string): { model: string; variant?: string } {
  const trimmed = value.trim();
  if (!trimmed) throw new Error('Task model cannot be empty');
  let model = trimmed;
  let variant: string | undefined;
  const index = trimmed.lastIndexOf(':');
  if (index > 0 && PI_THINKING_LEVELS.has(trimmed.slice(index + 1))) {
    model = trimmed.slice(0, index);
    variant = trimmed.slice(index + 1);
  }
  const slash = model.indexOf('/');
  if (slash <= 0 || slash === model.length - 1) {
    throw new Error(`Task model must be "provider/model[:level]", got: ${value}`);
  }
  return variant ? { model, variant } : { model };
}

/**
 * Thinking level for a task whose model was overridden without an explicit level: the
 * per-model setting, then `defaultThinkingLevel`, then `medium` (Pi's own order).
 */
function resolveOverrideThinkingLevel(
  settings: ReturnType<ExtensionAPI['getSettings']> | undefined,
  qualifiedModel: string,
): string {
  const perModel = settings?.modelThinkingLevels?.[qualifiedModel];
  if (perModel && PI_THINKING_LEVELS.has(perModel)) return perModel;
  const fallback = settings?.defaultThinkingLevel;
  return fallback && PI_THINKING_LEVELS.has(fallback) ? fallback : FALLBACK_THINKING_LEVEL;
}

/** Reject an override before any worker starts: it must be a known model with auth. */
function assertOverrideModelUsable(ctx: ExtensionContext, model: string): void {
  const found = ctx.modelRegistry
    ?.getAll()
    .find((candidate) => `${candidate.provider}/${candidate.id}` === model);
  if (!found) throw new Error(`Model not found for task: ${model}`);
  if (!ctx.modelRegistry.hasConfiguredAuth(found)) {
    throw new Error(`No authentication configured for task model: ${model}`);
  }
}

const SANDBOX_HELP_ROWS = [
  ['Tab', 'Next tab'],
  ['Up / Down', 'Select a policy group or scroll'],
  ['/', 'Filter policy rules by type, value or origin'],
  ['Page Up / Down', 'Scroll by page'],
  ['Home / End', 'Jump to top or bottom'],
  ['← / →', 'Overview: select ordered shields'],
  ['Enter', 'Overview: apply shields. Policy: inspect group or apply filter'],
  ['Esc', 'Clear filter, go back, cancel confirmation or close'],
  ['Ctrl+C', 'Close'],
] as const;
const AGENTS_HELP_ROWS = [
  ['Tab', 'Next tab'],
  ['Up / Down', 'Select item or scroll task log (auto-pauses follow)'],
  ['/', 'Filter tasks or search logs and agent names'],
  ['n / Shift+N', 'Next or previous log match after Enter'],
  ['D', 'Inspect the selected agent without editing'],
  ['Page Up / Down', 'Page through tasks, logs or agent details'],
  ['Home / End', 'Jump to the beginning or end'],
  ['Enter', 'Activate: set primary, open log, steer, confirm'],
  ['Esc', 'Clear filter, go back or close'],
  ['Ctrl+C', 'Close'],
  ['Space', 'Toggle agent enabled or select task'],
  ['S', 'Steer selected running subagent task'],
  ['C', 'Cancel running task or execution'],
  ['R', 'Clear finished task sessions'],
  ['X', 'Delete selected agent or task sessions'],
  ['E', 'Edit project agent'],
  ['I', 'Inherit global agent state'],
  ['F', 'Toggle task log follow'],
  ['Backspace', 'Open parent task'],
] as const;

/** Sentinel settings value that clears the project override so Global applies. */
const INHERIT = 'inherit';

interface TaskListAction {
  readonly type: 'delete' | 'clear' | 'cancel';
  readonly taskIds: string[];
}
type PiThinkingLevel = Parameters<ExtensionAPI['setThinkingLevel']>[0];

interface PiPackage {
  readonly cliEntry: string;
  readonly version: readonly [number, number, number];
}

const MIN_SUPPORTED_PI_VERSION = '0.82.0';
let cachedPiPackage: PiPackage | undefined;
let piPackageResolved = false;

export function isSupportedPiVersion(version: readonly number[]): boolean {
  if (version.length !== 3 || !version.every((part) => Number.isInteger(part) && part >= 0)) {
    return false;
  }
  const parsed = valid(version.join('.'));
  return parsed !== null && gte(parsed, MIN_SUPPORTED_PI_VERSION);
}

// Resolve the Pi package used by this extension import. Reading its
// `package.json` instead of spawning `pi --version` avoids reporting the Node
// version when Pi runs as an embedded or extension host.
function findPiPackage(entry: string): PiPackage | undefined {
  let dir = dirname(realpathSync(entry));
  for (;;) {
    const pkgPath = join(dir, 'package.json');
    if (existsSync(pkgPath)) {
      const pkg = readPiPackage(pkgPath);
      if (pkg) return pkg;
    }
    const parent = dirname(dir);
    if (parent === dir) return undefined;
    dir = parent;
  }
}

export function resolvePiPackage(): PiPackage | undefined {
  if (piPackageResolved) return cachedPiPackage;
  piPackageResolved = true;

  const argvEntry = process.argv[1];
  if (argvEntry) {
    try {
      const pkg = findPiPackage(argvEntry);
      if (pkg) return pkg;
    } catch {
      // Fall through when the process entry is not a filesystem path.
    }
  }

  try {
    return findPiPackage(fileURLToPath(import.meta.resolve('@earendil-works/pi-coding-agent')));
  } catch {
    return undefined;
  }
}

function readPiPackage(pkgPath: string): PiPackage | undefined {
  try {
    const value: unknown = JSON.parse(readFileSync(pkgPath, 'utf8'));
    if (
      !isRecord(value) ||
      value.name !== '@earendil-works/pi-coding-agent' ||
      typeof value.version !== 'string'
    ) {
      return undefined;
    }
    const version = parse(value.version);
    // Process-backed workers historically require a release, not a prerelease.
    if (!version || version.prerelease.length > 0) return undefined;
    const binFile =
      typeof value.bin === 'string'
        ? value.bin
        : isRecord(value.bin) && typeof value.bin.pi === 'string'
          ? value.bin.pi
          : undefined;
    if (!binFile) return undefined;
    const cliEntry = join(dirname(pkgPath), binFile);
    if (!existsSync(cliEntry)) return undefined;
    cachedPiPackage = { cliEntry, version: [version.major, version.minor, version.patch] };
    return cachedPiPackage;
  } catch {
    return undefined;
  }
}

/**
 * Scroll window that keeps `selected` visible and reports what is hidden, so a
 * truncated list never looks complete.
 */
function listWindow<T>(
  items: readonly T[],
  selected: number,
  rows: number,
): { shown: readonly T[]; start: number; status: string | undefined } {
  const start = Math.max(0, Math.min(selected - Math.floor(rows / 2), items.length - rows));
  const shown = items.slice(start, start + rows);
  return {
    shown,
    start,
    status:
      items.length > rows ? `${start + 1}–${start + shown.length} of ${items.length}` : undefined,
  };
}

/** Per-frame drawing context handed to each tab renderer. */
interface TabFrame {
  contentWidth: number;
  paneHeight?: number;
  tabs: string;
  pane: (lines: string[]) => string[];
  pad: (value: string, cellWidth: number) => string;
}

const taskParameters = Type.Object({
  description: Type.String({ description: 'Short task label (3-5 words)' }),
  prompt: Type.String({ description: 'Full instructions for the subagent' }),
  subagent_type: Type.String({ description: 'Subagent name' }),
  model: Type.Optional(
    Type.String({
      description:
        'NEVER set this unless the user explicitly asks for a particular model or thinking level; by default the subagent uses the model configured for it. Format: "provider/model[:level]" (level: off, minimal, low, medium, high, xhigh, max). Without a level, the entry for the model in modelThinkingLevels, then defaultThinkingLevel (from Pi settings) is used. Cannot be combined with task_id.',
    }),
  ),
  task_id: Type.Optional(Type.String({ description: 'Task ID to resume' })),
  command: Type.Optional(Type.String({ description: 'Originating command, if any' })),
  background: Type.Optional(
    Type.Boolean({
      description:
        'Return immediately and run in background; completion automatically triggers a follow-up turn',
    }),
  ),
  include_context: Type.Optional(
    Type.Boolean({
      description: 'Seed the subagent prompt with a bounded summary of recent parent conversation',
    }),
  ),
  worktree: Type.Optional(
    Type.Boolean({
      description:
        'Run the subagent in an isolated git worktree detached at HEAD so parallel tasks do not conflict in the parent checkout; cannot be combined with task_id',
    }),
  ),
});

const BACKGROUND_LAUNCH_GUIDANCE = [
  'Terminal notification: enabled.',
  'Automatic follow-up turn: enabled.',
  'Next action: do not poll or sleep to wait; continue only independent useful work, otherwise end this turn and wait for the completion notification.',
].join('\n');

const taskStateSchema = Type.Union([
  Type.Literal('queued'),
  Type.Literal('running'),
  Type.Literal('completed'),
  Type.Literal('error'),
  Type.Literal('cancelled'),
  Type.Literal('interrupted'),
]);

export const TasksToolSchema = Type.Object({
  action: Type.Union(
    [Type.Literal('list'), Type.Literal('inspect'), Type.Literal('steer'), Type.Literal('cancel')],
    {
      description:
        'Task management action: "list" to view task sessions, "inspect" for point-in-time status/output, "steer" to guide a running subagent, or "cancel" to stop an active task',
    },
  ),
  task_id: Type.Optional(
    Type.String({
      description: 'Task ID or unique prefix (required for "inspect", "steer", and "cancel")',
    }),
  ),
  mode: Type.Optional(
    Type.Union([Type.Literal('all'), Type.Literal('background'), Type.Literal('foreground')], {
      description: 'Filter "list" by execution mode: "all", "background", or "foreground"',
    }),
  ),
  state: Type.Optional({
    ...taskStateSchema,
    description: 'Filter "list" by task state',
  }),
  lines: Type.Optional(
    Type.Integer({
      minimum: 1,
      maximum: 500,
      description: 'Maximum transcript lines for "inspect" (default 100; 64 KiB limit)',
    }),
  ),
  offset: Type.Optional(
    Type.Integer({
      minimum: 0,
      description: 'Zero-based starting transcript line for "inspect" (omit for the last lines)',
    }),
  ),
  message: Type.Optional(
    Type.String({
      description: 'Steering message to send to a running subagent (required for "steer")',
    }),
  ),
});
export type TasksToolInput = Static<typeof TasksToolSchema>;
type TaskInput = Static<typeof taskParameters>;
type TaskState = Static<typeof taskStateSchema>;
interface TaskCompletion {
  status: 'completed' | 'error' | 'cancelled';
  text: string;
}

const taskUsageSchema = Type.Object({
  input: Type.Number({ minimum: 0 }),
  output: Type.Number({ minimum: 0 }),
  cacheRead: Type.Number({ minimum: 0 }),
  cacheWrite: Type.Number({ minimum: 0 }),
  cost: Type.Number({ minimum: 0 }),
  turns: Type.Integer({ minimum: 0 }),
});
type TaskUsage = Static<typeof taskUsageSchema>;

const taskProgressFields = {
  state: taskStateSchema,
  parentTaskId: Type.Optional(Type.String()),
  background: Type.Optional(Type.Boolean()),
  currentTool: Type.Optional(Type.String()),
  toolCalls: Type.Optional(Type.Integer({ minimum: 0 })),
  retryAttempt: Type.Optional(Type.Integer({ minimum: 0 })),
  usage: Type.Optional(taskUsageSchema),
  startedAt: Type.Optional(Type.Number()),
  finishedAt: Type.Optional(Type.Number()),
  output: Type.Optional(Type.String()),
  error: Type.Optional(Type.String()),
  outputFile: Type.Optional(Type.String()),
  errorFile: Type.Optional(Type.String()),
};

const baseTaskSchema = Type.Object({
  ...taskProgressFields,
  version: Type.Optional(Type.Literal(1)),
  id: Type.String({ minLength: 1 }),
  parentSessionId: Type.String(),
  parentSessionFile: Type.Optional(Type.String()),
  depth: Type.Integer({ minimum: 0 }),
  description: Type.String(),
  delivered: Type.Optional(Type.Boolean()),
  deleted: Type.Optional(Type.Boolean()),
  cwd: Type.Optional(Type.String()),
  sessionDir: Type.Optional(Type.String()),
  sessionFile: Type.Optional(Type.String()),
});
export type BaseTaskRecord = Static<typeof baseTaskSchema>;

const subagentTaskSchema = Type.Object({
  ...baseTaskSchema.properties,
  // Older subagent entries predate command tasks and have no kind.
  kind: Type.Optional(Type.Literal('subagent')),
  agent: Type.String(),
  modelOverride: Type.Optional(
    Type.Object({ model: Type.String(), variant: Type.Optional(Type.String()) }),
  ),
  worktreePath: Type.Optional(Type.String()),
  worktreeRepoRoot: Type.Optional(Type.String()),
});
export type SubagentTaskRecord = Static<typeof subagentTaskSchema>;

const commandTaskSchema = Type.Object({
  ...baseTaskSchema.properties,
  kind: Type.Literal('command'),
  agent: Type.Literal('bash'),
  command: Type.String(),
  exitCode: Type.Optional(Type.Union([Type.Integer(), Type.Null()])),
  cwd: Type.String(),
  outputFile: Type.String(),
  sandboxPolicy: Type.Optional(Type.String()),
});
export type CommandTaskRecord = Static<typeof commandTaskSchema>;

const taskRecordSchema = Type.Union([subagentTaskSchema, commandTaskSchema]);
export type TaskRecord = Static<typeof taskRecordSchema>;

interface SubagentResult {
  readonly task: SubagentTaskRecord;
  readonly state: 'queued' | 'running' | 'completed';
  readonly text: string;
}

export interface SubagentTaskView {
  readonly id: string;
  readonly parentTaskId?: string;
  readonly agent: string;
  readonly description: string;
  readonly state: TaskState;
  readonly kind?: 'subagent' | 'command';
  readonly command?: string;
  readonly exitCode?: number | null;
}

const taskDetailsSchema = Type.Object({
  taskId: Type.String(),
  ...taskProgressFields,
  agent: Type.String(),
  kind: Type.Optional(Type.Union([Type.Literal('subagent'), Type.Literal('command')])),
  mode: Type.Optional(Type.Union([Type.Literal('background'), Type.Literal('foreground')])),
  command: Type.Optional(Type.String()),
  description: Type.Optional(Type.String()),
  exitCode: commandTaskSchema.properties.exitCode,
  depth: Type.Optional(Type.Integer({ minimum: 0 })),
  worktreePath: Type.Optional(Type.String()),
});
export type TaskDetails = Static<typeof taskDetailsSchema>;

function taskDetails(task: TaskRecord, state: TaskState = task.state): TaskDetails {
  return {
    taskId: task.id,
    state,
    agent: task.agent,
    kind: task.kind ?? 'subagent',
    mode: task.background ? 'background' : 'foreground',
    command: task.kind === 'command' ? task.command : undefined,
    description: task.description,
    background: Boolean(task.background),
    currentTool: task.currentTool,
    toolCalls: task.toolCalls,
    retryAttempt: task.retryAttempt,
    usage: task.usage ? { ...task.usage } : undefined,
    startedAt: task.startedAt,
    finishedAt: task.finishedAt,
    output: task.output,
    error: task.error,
    outputFile: task.outputFile,
    errorFile: task.errorFile,
    exitCode: task.kind === 'command' ? task.exitCode : undefined,
    parentTaskId: task.parentTaskId,
    depth: task.depth,
    worktreePath: task.kind !== 'command' ? task.worktreePath : undefined,
  };
}

function createTaskGitWorktree(
  baseCwd: string,
  sessionDir: string,
): { worktreePath: string; repoRoot: string } {
  let repoRoot: string;
  try {
    repoRoot = canonicalizePath(
      execFileSync('git', ['rev-parse', '--show-toplevel'], {
        cwd: baseCwd,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      }).trim(),
      baseCwd,
    );
    execFileSync('git', ['rev-parse', '--verify', 'HEAD'], {
      cwd: repoRoot,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    throw new Error('worktree: true requires a Git repository with an existing HEAD commit');
  }

  const requestedPath = join(sessionDir, 'worktree');
  try {
    execFileSync('git', ['worktree', 'add', '--detach', requestedPath, 'HEAD'], {
      cwd: repoRoot,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (error) {
    throw new Error(`Failed to create subagent git worktree: ${formatError(error)}`);
  }

  return {
    worktreePath: canonicalizePath(requestedPath, repoRoot),
    repoRoot,
  };
}

function resolveWorktreeGitDirs(
  worktreePath: string,
): { gitDir: string; gitCommonDir: string } | undefined {
  try {
    const rawGitDir = execFileSync('git', ['rev-parse', '--git-dir'], {
      cwd: worktreePath,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    const rawCommonDir = execFileSync('git', ['rev-parse', '--git-common-dir'], {
      cwd: worktreePath,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    return {
      gitDir: canonicalizePath(resolve(worktreePath, rawGitDir), worktreePath),
      gitCommonDir: canonicalizePath(resolve(worktreePath, rawCommonDir), worktreePath),
    };
  } catch {
    return undefined;
  }
}

function summarizeTaskWorktree(worktreePath: string): string | undefined {
  if (!existsSync(worktreePath)) return undefined;
  try {
    const head = execFileSync('git', ['rev-parse', '--short', 'HEAD'], {
      cwd: worktreePath,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    const status = execFileSync('git', ['status', '--porcelain'], {
      cwd: worktreePath,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const changed = status
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean).length;
    const stateLabel =
      changed === 0 ? 'clean' : `${changed} changed path${changed === 1 ? '' : 's'}`;
    return `Worktree: ${worktreePath} (HEAD ${head}, ${stateLabel})`;
  } catch {
    return `Worktree: ${worktreePath}`;
  }
}

function removeTaskGitWorktree(task: SubagentTaskRecord): void {
  if (!task.worktreePath) return;
  const repoRoot = task.worktreeRepoRoot ?? dirname(task.worktreePath);
  if (!existsSync(task.worktreePath)) return;
  execFileSync('git', ['worktree', 'remove', '--force', task.worktreePath], {
    cwd: repoRoot,
    stdio: 'pipe',
  });
}

function taskDuration(details: Pick<TaskDetails, 'startedAt' | 'finishedAt'>): string | undefined {
  if (details.startedAt === undefined) return undefined;
  const end = details.finishedAt ?? Date.now();
  const seconds = Math.max(0, end - details.startedAt) / 1000;
  return seconds < 10 ? `${seconds.toFixed(1)}s` : `${Math.round(seconds)}s`;
}

function usageNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

function taskUsageFromMessage(message: unknown): TaskUsage | undefined {
  if (!isRecord(message) || message.role !== 'assistant' || !isRecord(message.usage))
    return undefined;
  const usage = message.usage;
  if (
    !usageNumber(usage.input) ||
    !usageNumber(usage.output) ||
    !usageNumber(usage.cacheRead) ||
    !usageNumber(usage.cacheWrite) ||
    !isRecord(usage.cost) ||
    !usageNumber(usage.cost.total)
  ) {
    return undefined;
  }
  return {
    input: usage.input,
    output: usage.output,
    cacheRead: usage.cacheRead,
    cacheWrite: usage.cacheWrite,
    cost: usage.cost.total,
    turns: 1,
  };
}

function addTaskUsage(current: TaskUsage | undefined, added: TaskUsage): TaskUsage {
  return {
    input: (current?.input ?? 0) + added.input,
    output: (current?.output ?? 0) + added.output,
    cacheRead: (current?.cacheRead ?? 0) + added.cacheRead,
    cacheWrite: (current?.cacheWrite ?? 0) + added.cacheWrite,
    cost: (current?.cost ?? 0) + added.cost,
    turns: (current?.turns ?? 0) + added.turns,
  };
}

function formatTokens(count: number): string {
  if (count < 1_000) return String(count);
  if (count < 10_000) return `${(count / 1_000).toFixed(1)}k`;
  if (count < 1_000_000) return `${Math.round(count / 1_000)}k`;
  if (count < 10_000_000) return `${(count / 1_000_000).toFixed(1)}M`;
  return `${Math.round(count / 1_000_000)}M`;
}

function formatTaskUsage(usage: TaskUsage | undefined): string | undefined {
  if (!usage) return undefined;
  const parts: string[] = [];
  if (usage.turns) parts.push(`${usage.turns} turn${usage.turns === 1 ? '' : 's'}`);
  if (usage.input) parts.push(`in:${formatTokens(usage.input)}`);
  if (usage.output) parts.push(`out:${formatTokens(usage.output)}`);
  if (usage.cacheRead) parts.push(`R${formatTokens(usage.cacheRead)}`);
  if (usage.cacheWrite) parts.push(`W${formatTokens(usage.cacheWrite)}`);
  if (usage.cost) parts.push(`$${usage.cost.toFixed(4)}`);
  return parts.length > 0 ? parts.join(' ') : undefined;
}

function appendTaskMetrics(
  lines: string[],
  theme: Theme,
  details: Pick<TaskDetails, 'toolCalls' | 'startedAt' | 'finishedAt' | 'usage'>,
): void {
  const metrics: string[] = [];
  if (details.toolCalls !== undefined) {
    metrics.push(`${details.toolCalls} tool call${details.toolCalls === 1 ? '' : 's'}`);
  }
  const duration = taskDuration(details);
  if (duration) metrics.push(duration);
  const usage = formatTaskUsage(details.usage);
  if (usage) metrics.push(usage);
  if (metrics.length) lines.push(theme.fg('dim', metrics.join(' · ')));
}

function formatTaskUsageSummary(usage: TaskUsage | undefined): string | undefined {
  if (!usage) return undefined;
  const parts: string[] = [];
  const tokens = usage.input + usage.output;
  if (tokens) parts.push(`${formatTokens(tokens)} tok`);
  if (usage.cost) parts.push(`$${usage.cost.toFixed(4)}`);
  return parts.length > 0 ? parts.join(' ') : undefined;
}

function isActive({ state }: Pick<TaskRecord, 'state'>): boolean {
  return state === 'running' || state === 'queued';
}

function activeTaskRecords(
  tasks: ReadonlyMap<string, TaskRecord>,
  active: readonly TaskRecord[],
): readonly TaskRecord[] {
  const visible = new Set<TaskRecord>();
  for (const task of active) {
    let current: TaskRecord | undefined = task;
    while (current && !visible.has(current)) {
      visible.add(current);
      current = current.parentTaskId ? tasks.get(current.parentTaskId) : undefined;
    }
  }
  if (visible.size === active.length) return active;
  const ordered: TaskRecord[] = [];
  for (const task of tasks.values()) {
    if (visible.has(task)) ordered.push(task);
  }
  return ordered;
}

function taskProgress(task: TaskRecord): string[] {
  if (task.state === 'queued') return ['waiting for slot'];
  if (task.state !== 'running') return [];

  const progress: string[] = [];
  if (task.kind === 'command') {
    const duration = taskDuration(task);
    if (duration) progress.push(duration);
    return progress;
  }
  if (task.currentTool) progress.push(`→ ${task.currentTool}`);
  if (task.toolCalls !== undefined) {
    progress.push(`${task.toolCalls} call${task.toolCalls === 1 ? '' : 's'}`);
  }
  const usage = formatTaskUsageSummary(task.usage);
  if (usage) progress.push(usage);
  const duration = taskDuration(task);
  if (duration) progress.push(duration);
  if (task.retryAttempt) progress.push(`retry ${task.retryAttempt}`);
  return progress;
}

function workerDialogTitle(task: TaskRecord, title?: string): string {
  const actor = task.kind === 'command' || task.agent === 'bash' ? '$ bash' : `@${task.agent}`;
  const label = `${actor} · ${task.description} · ${task.id.slice(0, 8)}`;
  return title === undefined ? label : `${label}\n${title}`;
}

function messageContentText(message: unknown): string {
  if (!isRecord(message)) return '';
  const content = message.content;
  if (typeof content === 'string') return content;
  if (!Array.isArray(content)) return '';
  const lines: string[] = [];
  for (const part of content) {
    if (!isRecord(part)) continue;
    if (part.type === 'text' && typeof part.text === 'string' && part.text) lines.push(part.text);
    if (part.type === 'toolCall' && typeof part.name === 'string') lines.push(`→ ${part.name}`);
  }
  return lines.join('\n');
}

function* transcriptContentFragments(content: unknown, tail: boolean): Generator<string> {
  if (typeof content === 'string') {
    if (content) yield content;
    return;
  }
  if (!Array.isArray(content)) return;

  let hasPreviousPart = false;
  for (let i = 0; i < content.length; i++) {
    const part: unknown = content[tail ? content.length - i - 1 : i];
    if (!isRecord(part) || (part.type !== 'text' && part.type !== 'toolCall')) continue;
    const toolCall = part.type === 'toolCall';
    const value = toolCall ? part.name : part.text;
    if (typeof value !== 'string' || (!toolCall && value === '')) continue;

    if (hasPreviousPart) yield '\n';
    if (toolCall && !tail) yield '→ ';
    yield value;
    if (toolCall && tail) yield '→ ';
    hasPreviousPart = true;
  }
}

function* transcriptMessageFragments(
  message: Record<string, unknown>,
  role: string,
  tail: boolean,
): Generator<string> {
  const content = transcriptContentFragments(message.content, tail);
  const first = content.next();
  if (first.done) return;
  const toolName =
    role === 'toolResult' && typeof message.toolName === 'string' ? message.toolName : undefined;
  if (!tail) {
    if (toolName !== undefined) yield 'tool:';
    yield toolName ?? role;
    yield ': ';
  }
  yield first.value;
  yield* content;
  if (tail) {
    yield ': ';
    yield toolName ?? role;
    if (toolName !== undefined) yield 'tool:';
  }
}
interface TranscriptPage {
  lines: number;
  offset?: number;
}

function* sessionTranscriptFragments(
  entries: ReturnType<SessionManager['buildContextEntries']>,
  tail: boolean,
): Generator<string> {
  let hasMessage = false;
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[tail ? entries.length - i - 1 : i]!;
    if (entry.type !== 'message') continue;
    const message = entry.message as unknown;
    if (!isRecord(message) || typeof message.role !== 'string') continue;
    const fragments = transcriptMessageFragments(message, message.role, tail);
    const first = fragments.next();
    if (first.done) continue;
    if (hasMessage) yield '\n';
    hasMessage = true;
    yield first.value;
    yield* fragments;
  }
}

function transcriptPage(fragments: Iterable<string>, page: TranscriptPage): string | undefined {
  const tail = page.offset === undefined;
  let skip = page.offset ?? 0;
  let lines = page.lines;
  let remaining = MAX_TASK_OUTPUT_BYTES;
  let first = true;
  let separator = false;
  const parts: string[] = [];
  const result = () => (tail ? parts.reverse() : parts).join('');
  for (const fragment of fragments) {
    if (fragment.length === 0) continue;
    let cursor = tail ? fragment.length : 0;
    // A final newline terminates the last row without adding an empty one.
    if (tail && first && fragment.endsWith('\n')) cursor--;
    first = false;
    while (tail ? cursor > 0 : cursor < fragment.length) {
      const newline = tail
        ? fragment.lastIndexOf('\n', cursor - 1)
        : fragment.indexOf('\n', cursor);
      if (skip === 0) {
        if (separator) {
          if (remaining < 4) return result();
          parts.push('\n');
          remaining--;
          separator = false;
        }
        const start = tail ? newline + 1 : cursor;
        const end = tail ? cursor : newline === -1 ? fragment.length : newline;
        // Bound the slice before measuring bytes, even for an oversized line.
        const part = tail
          ? fragment.slice(Math.max(start, end - remaining - 1), end)
          : fragment.slice(start, Math.min(end, start + remaining + 1));
        const bytes = Buffer.byteLength(part);
        if (bytes > remaining) {
          const marker = remaining >= 3 ? '…' : '';
          const clipped = utf8Slice(part, remaining - Buffer.byteLength(marker), tail);
          parts.push(tail ? marker + clipped : clipped + marker);
          return result();
        }
        if (part) parts.push(part);
        remaining -= bytes;
      }
      if (newline === -1) break;
      cursor = tail ? newline : newline + 1;
      if (skip > 0) skip--;
      else if (--lines === 0) return result();
      else separator = true;
    }
  }
  return first ? undefined : result();
}

function limitTranscriptPage(text: string, marker = '', tail = false): string {
  const remaining = MAX_TASK_OUTPUT_BYTES - Buffer.byteLength(marker);
  if (remaining < 0) return utf8Slice(marker, MAX_TASK_OUTPUT_BYTES, tail);
  const content = Buffer.byteLength(text) > remaining ? utf8Slice(text, remaining, tail) : text;
  return tail ? marker + content : content + marker;
}

function commandTranscriptPage(path: string, page: TranscriptPage): string {
  const fd = openSync(path, 'r');
  try {
    const { size } = fstatSync(fd);
    if (!size) return 'Command running... (no output yet)';
    const limit = MAX_TASK_OUTPUT_BYTES;
    if (page.offset === undefined) {
      const start = Math.max(0, size - limit);
      const buffer = readRange(fd, start, size - start);
      // Locate the viewport in bytes. Decode only the rows we will display.
      // A final newline terminates the last line; it is not an extra empty row.
      const end = buffer.at(-1) === 0x0a ? buffer.length - 1 : buffer.length;
      let offset = end;
      for (let line = 0; line < page.lines; line++) {
        offset = offset > 0 ? buffer.lastIndexOf(0x0a, offset - 1) : -1;
        if (offset < 0) break;
      }
      const text = buffer.toString('utf8', offset + 1, end);
      if (start && offset < 0) {
        const marker = `[Earlier output omitted: ${path}] `;
        return limitTranscriptPage(text.replace(/^\uFFFD+/, ''), marker, true);
      }
      return limitTranscriptPage(text, '', true);
    }
    // Scan for the requested line in bytes, without decoding the skipped prefix.
    let start = 0;
    let skip = page.offset;
    const scratch = Buffer.allocUnsafe(Math.min(size, limit));
    if (skip) {
      while (skip && start < size) {
        const count = readSync(fd, scratch, 0, Math.min(scratch.length, size - start), start);
        if (!count) break;
        const buffer = scratch.subarray(0, count);
        let index = 0;
        while (skip) {
          const newline = buffer.indexOf(0x0a, index);
          if (newline < 0) break;
          index = newline + 1;
          skip--;
        }
        start += skip ? count : index;
      }
      if (skip) return '';
    }
    const length = Math.min(size - start, limit);
    const buffer = readRange(fd, start, length, scratch);
    let end = -1;
    for (let line = 0; line < page.lines; line++) {
      end = buffer.indexOf(0x0a, end + 1);
      if (end < 0) break;
    }
    if (end >= 0) return limitTranscriptPage(buffer.toString('utf8', 0, end));
    const text = buffer.toString('utf8');
    return start + length < size
      ? limitTranscriptPage(text.replace(/\uFFFD$/, ''), ` [Further output omitted: ${path}]`)
      : limitTranscriptPage(text);
  } finally {
    closeSync(fd);
  }
}

function taskTranscript(task: TaskRecord, page?: TranscriptPage): string {
  const fallbackText = (text: string) => (page ? (transcriptPage([text], page) ?? '') : text);
  if (task.kind === 'command') {
    if (task.outputFile) {
      try {
        if (page) return commandTranscriptPage(task.outputFile, page);
        const content = readFileSync(task.outputFile, 'utf8');
        return content.trim() ? content : 'Command running... (no output yet)';
      } catch {}
    }
    const fallback = task.error ?? task.output ?? 'Command output is not available yet.';
    return fallbackText(fallback);
  }

  if (!task.sessionFile || !existsSync(task.sessionFile)) {
    const fallback = task.error ?? task.output ?? 'Child session is not available yet.';
    return fallbackText(fallback);
  }
  try {
    const session = SessionManager.open(task.sessionFile, task.sessionDir);
    const entries = session.buildContextEntries();
    if (page) {
      return (
        transcriptPage(sessionTranscriptFragments(entries, page.offset === undefined), page) ??
        'Child session has no messages yet.'
      );
    }

    const lines: string[] = [];
    for (const entry of entries) {
      if (entry.type !== 'message') continue;
      const message = entry.message as unknown;
      if (!isRecord(message) || typeof message.role !== 'string') continue;

      const content = messageContentText(message);
      if (!content) continue;
      const role =
        message.role === 'toolResult' && typeof message.toolName === 'string'
          ? `tool:${message.toolName}`
          : message.role;
      lines.push(`${role}: ${content}`);
    }
    return lines.length ? lines.join('\n') : 'Child session has no messages yet.';
  } catch (error) {
    const message = `Could not read child session: ${formatError(error)}`;
    return page ? limitTranscriptPage(message) : message;
  }
}

function taskLogCacheKey(task: TaskRecord): string {
  let fileStamp = '';
  const filePath = task.kind === 'command' ? task.outputFile : task.sessionFile;
  if (filePath) {
    try {
      const st = lstatSync(filePath);
      fileStamp = `${st.mtimeMs}:${st.size}`;
    } catch {}
  }
  return [
    task.id,
    task.state,
    task.toolCalls ?? 0,
    task.finishedAt ?? 0,
    fileStamp,
    (task.output ?? '').length,
    (task.error ?? '').length,
  ].join(':');
}

function renderFormattedTaskLog(
  task: TaskRecord,
  contentWidth: number,
  theme: Theme,
  tailRows?: number,
): string[] {
  if (task.kind === 'command') {
    if (task.outputFile) {
      try {
        // Follow mode only needs the viewport. Keep full history available for scrolling and search.
        const content =
          tailRows === undefined
            ? readFileSync(task.outputFile, 'utf8')
            : commandTranscriptPage(task.outputFile, { lines: tailRows });
        if (content.trim() !== '') {
          return renderPlainLines(content, contentWidth, theme, 'toolOutput');
        }
        return [theme.fg('muted', 'Command running... (no output yet)')];
      } catch {}
    }
    if (task.error) return renderPlainLines(task.error, contentWidth, theme, 'error');
    if (task.output) return renderPlainLines(task.output, contentWidth, theme, 'toolOutput');
    return [theme.fg('muted', 'Command output is not available yet.')];
  }

  if (!task.sessionFile || !existsSync(task.sessionFile)) {
    if (task.error) return renderPlainLines(task.error, contentWidth, theme, 'error');
    if (task.output) return renderMarkdownLines(task.output, contentWidth, theme, 'toolOutput');
    return [theme.fg('muted', 'Child session is not available yet.')];
  }

  try {
    const session = SessionManager.open(task.sessionFile, task.sessionDir);
    const entries: SubagentLogEntry[] = [];
    const history = session.buildContextEntries();
    // Each message contributes at least a header and a separator between messages.
    // In follow mode, walk backwards only until the viewport is covered.
    for (let i = 0; i < history.length; i++) {
      const entry = history[tailRows === undefined ? i : history.length - 1 - i]!;
      if (entry.type !== 'message') continue;
      const message = entry.message as unknown;
      if (!isRecord(message) || typeof message.role !== 'string') continue;
      const parts = extractLogMessageParts(message);
      if (parts.length === 0) continue;
      entries.push({
        role: message.role,
        toolName: typeof message.toolName === 'string' ? message.toolName : undefined,
        parts,
      });
      if (tailRows !== undefined && 2 * entries.length - 1 >= tailRows) break;
    }
    if (entries.length === 0) {
      return [theme.fg('muted', 'Child session has no messages yet.')];
    }
    if (tailRows !== undefined) entries.reverse();
    const lines = renderSubagentSessionLog(entries, contentWidth, theme, `@${task.agent}`);
    return tailRows !== undefined && lines.length > tailRows ? lines.slice(-tailRows) : lines;
  } catch (error) {
    return renderPlainLines(
      `Could not read child session: ${formatError(error)}`,
      contentWidth,
      theme,
      'error',
    );
  }
}

interface TaskRun {
  readonly controller: AbortController;
  readonly result: Promise<string>;
}

type WorkerInput = { readonly type: 'steer' | 'follow_up'; readonly message: string };

// Only starting and running workers accept input. Teardown keeps just the run.
type ActiveWorker =
  | { phase: 'starting'; pending: WorkerInput[] }
  | { phase: 'running'; rpc: RpcProcess };

type TaskLease =
  | { phase: 'held'; release: () => void }
  | { phase: 'suspended' | 'resuming'; children: number };

const workerConfigSchema = Type.Object({
  rules: Type.Array(
    Type.Object({
      permission: Type.String(),
      pattern: Type.String(),
      action: Type.Union([Type.Literal('allow'), Type.Literal('ask'), Type.Literal('deny')]),
    }),
  ),
  taskEnabled: Type.Boolean(),
  steps: Type.Optional(Type.Integer({ minimum: 1 })),
});
type WorkerConfig = Omit<Static<typeof workerConfigSchema>, 'rules'> & {
  readonly rules: PermissionRules;
};

type ControlRequest =
  | { readonly type: 'task'; readonly input: TaskInput }
  | {
      readonly type: 'permission';
      readonly permission: string;
      readonly resources: readonly string[];
      readonly toolName: string;
      readonly toolInput: Record<string, unknown>;
    };

type ControlResponse =
  | { readonly ok: true; readonly value?: string; readonly task?: TaskDetails }
  | { readonly ok: false; readonly error: string };

interface WorkerHandle {
  readonly rpc: RpcProcess;
  dispose(): Promise<void>;
}

type CatalogLoader = typeof loadAgentCatalog;
type WorkerFactory = (
  task: SubagentTaskRecord,
  agent: AgentDefinition,
  rules: PermissionRules,
  ctx: ExtensionContext,
  signal: AbortSignal,
  onRequest: (request: ExtensionUiRequest) => Promise<ExtensionUiResult>,
) => Promise<WorkerHandle>;

function endpointHost(baseUrl: string | undefined): string | undefined {
  if (!baseUrl) return undefined;
  try {
    return canonicalizeHost(new URL(baseUrl).hostname) ?? undefined;
  } catch {
    return undefined;
  }
}

/**
 * Hosts pi's OAuth flows refresh access tokens against, keyed by provider id.
 * These differ from the model base URL, so a worker refreshing an expiring
 * token mid-task would otherwise prompt or, without a UI, fail.
 */
const OAUTH_REFRESH_HOSTS: Readonly<Record<string, string>> = {
  anthropic: 'platform.claude.com',
  'github-copilot': 'api.github.com',
  'kimi-coding': 'auth.kimi.com',
  'openai-codex': 'auth.openai.com',
  xai: 'auth.x.ai',
};

function modelEndpoint(
  ctx: ExtensionContext,
  selectedModel: string,
):
  | {
      provider: string;
      model: string;
      domains: string[];
      selected: NonNullable<ExtensionContext['model']>;
    }
  | { error: 'Model not found' | 'Ambiguous model' } {
  const models = ctx.modelRegistry?.getAll() ?? [];
  const qualified = models.find((model) => `${model.provider}/${model.id}` === selectedModel);
  // An unqualified model name is only trusted when it matches exactly one entry.
  const byId = models.filter((model) => model.id === selectedModel);
  const registered = qualified ?? (byId.length === 1 ? byId[0] : undefined);
  const activeName = ctx.model ? `${ctx.model.provider}/${ctx.model.id}` : undefined;
  const active =
    selectedModel === activeName || (byId.length === 0 && selectedModel === ctx.model?.id)
      ? ctx.model
      : undefined;
  const model = registered ?? active;
  if (!model) return { error: byId.length > 1 ? 'Ambiguous model' : 'Model not found' };
  const domains: string[] = [];
  const endpoint = {
    provider: model.provider,
    model: `${model.provider}/${model.id}`,
    domains,
    selected: structuredClone(model),
  };
  const host = endpointHost(model.baseUrl);
  if (!host) return endpoint;
  domains.push(host);
  const refreshHost = OAUTH_REFRESH_HOSTS[endpoint.provider];
  if (refreshHost && ctx.modelRegistry?.isUsingOAuth(model)) domains.push(refreshHost);
  return endpoint;
}

/** Model API domains the worker may reach without a permission prompt. */
export function modelEndpointDomains(ctx: ExtensionContext, selectedModel: string): string[] {
  const endpoint = modelEndpoint(ctx, selectedModel);
  return 'error' in endpoint ? [] : endpoint.domains;
}

async function workerEndpoint(
  ctx: ExtensionContext,
  selectedModel: string,
  agentName: string,
  signal: AbortSignal,
) {
  if (signal.aborted) throw new Error('Task cancelled');
  const endpoint = modelEndpoint(ctx, selectedModel);
  if ('error' in endpoint) {
    throw new Error(`${endpoint.error} for subagent ${agentName}: ${selectedModel}`);
  }
  const { provider, domains, selected } = endpoint;
  const auth = await resolveWorkerAuth(ctx.modelRegistry, provider, signal, selected);
  const host = workerAuthHost(auth?.auth.baseUrl);
  const granted = [...new Set(host ? [...domains, host] : domains)];
  return {
    ...endpoint,
    domains: granted,
    resolveAuth: auth ? workerAuthResolver(ctx.modelRegistry, selected, granted) : undefined,
  };
}

function agentBootstrapPaths(agentDir: string, privateAuth: boolean): string[] {
  // The directory itself must be readable: the worker enumerates it during
  // startup, and the default denyRead roots (/home, /Users) would otherwise
  // block it.
  const entries = [
    'settings.json',
    'landstrip.json',
    'models.json',
    ...(privateAuth ? [] : ['auth.json']),
    'trust.json',
    'AGENTS.md',
    'SYSTEM.md',
    'APPEND_SYSTEM.md',
    'extensions',
    'skills',
    'prompts',
    'themes',
    'tools',
    'bin',
    'npm',
    'git',
  ];
  return [agentDir, ...entries.map((entry) => join(agentDir, entry))];
}

class Semaphore {
  private active = 0;
  private readonly waiters = new Set<() => void>();
  private readonly resumptions = new Set<() => void>();

  constructor(private limit: number) {}

  setLimit(limit: number): void {
    this.limit = limit;
    this.drain();
  }

  private drain(): void {
    // Disabling new tasks must still let a suspended parent finish.
    while (this.active < Math.max(1, this.limit) && this.resumptions.size) {
      this.resumptions.values().next().value?.();
    }
    while (this.active < this.limit && this.waiters.size) {
      this.waiters.values().next().value?.();
    }
  }

  async acquire(signal: AbortSignal, mode: 'start' | 'resume' = 'start'): Promise<() => void> {
    if (signal.aborted) throw new Error('Task cancelled');
    const resume = mode === 'resume';
    if (this.active < (resume ? Math.max(1, this.limit) : this.limit)) {
      this.active += 1;
      return this.releaseOnce();
    }
    const queue = resume ? this.resumptions : this.waiters;
    await new Promise<void>((resolve, reject) => {
      const abort = () => {
        queue.delete(start);
        reject(new Error('Task cancelled'));
      };
      const start = () => {
        queue.delete(start);
        signal.removeEventListener('abort', abort);
        this.active += 1;
        resolve();
      };
      queue.add(start);
      signal.addEventListener('abort', abort, { once: true });
    });
    return this.releaseOnce();
  }

  private releaseOnce(): () => void {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.active -= 1;
      this.drain();
    };
  }
}

type PermissionAskDetails = Omit<LandstripPermissionAskRequest, 'permissions' | 'signal'>;

type PermissionAskResolver = (
  request: LandstripPermissionAskRequest,
) => Promise<LandstripPermissionAskDecision>;

class PermissionBroker {
  private readonly grants = new Set<string>();
  private resetController = new AbortController();

  constructor(
    private readonly prompts: PermissionPromptCoordinator,
    private readonly resolveAsk: PermissionAskResolver = async () => ({ decision: 'abstain' }),
  ) {}

  async ask(
    ctx: ExtensionContext,
    task: string,
    permission: string,
    resource: string,
    signal?: AbortSignal,
    details?: PermissionAskDetails,
  ): Promise<void> {
    await this.askMany(ctx, task, [{ permission, resource }], signal, details);
  }

  async askMany(
    ctx: ExtensionContext,
    task: string,
    requests: readonly LandstripPermissionAsk[],
    signal?: AbortSignal,
    details?: PermissionAskDetails,
  ): Promise<void> {
    const pending = new Map<string, (typeof requests)[number]>();
    for (const request of requests) {
      const key = `${request.permission}\u0000${request.resource}`;
      if (!this.grants.has(key)) pending.set(key, request);
    }
    if (!pending.size) return;
    // Other prompts may have granted access while this request was waiting.
    const refresh = () => {
      for (const key of pending.keys()) {
        if (this.grants.has(key)) pending.delete(key);
      }
      return pending.values().next().value;
    };

    const combined = signal
      ? AbortSignal.any([signal, this.resetController.signal])
      : this.resetController.signal;
    if (details) {
      let decision: LandstripPermissionAskDecision = { decision: 'abstain' };
      try {
        decision = await this.resolveWithSignal(
          { ...details, permissions: [...pending.values()], signal: combined },
          combined,
        );
      } catch (error) {
        if (combined.aborted) throw new Error('Permission request cancelled');
        console.error(`pi-landstrip: permission ask provider failed: ${formatError(error)}`);
      }
      if (combined.aborted) throw new Error('Permission request cancelled');
      const request = refresh();
      if (!request || decision.decision === 'allow') return;
      if (decision.decision === 'deny') {
        throw new Error(
          decision.reason ?? `Permission denied: ${request.permission} ${request.resource}`,
        );
      }
    }

    if (!ctx.hasUI) {
      const request = pending.values().next().value!;
      throw new Error(`Permission required: ${request.permission} ${request.resource}`);
    }
    await this.prompts.resolve(
      () => (refresh() ? undefined : true),
      async (promptSignal) => {
        const requested = [...pending.values()];
        const choice = await new PermissionPanel({
          title: 'Agent permission',
          label: task,
          requests: requested,
          once: 'call',
          limit: 'session',
        }).ask(ctx, promptSignal);
        if (promptSignal.aborted) throw new Error('Permission request cancelled');
        if (choice === 'session') {
          for (const key of pending.keys()) this.grants.add(key);
        }
        if (choice !== 'once' && choice !== 'session') {
          const request = requested[0]!;
          throw new Error(`Permission denied: ${request.permission} ${request.resource}`);
        }
        return true;
      },
      combined,
    );
  }

  reset(): void {
    const controller = this.resetController;
    this.resetController = new AbortController();
    this.grants.clear();
    controller.abort();
  }

  private async resolveWithSignal(
    request: LandstripPermissionAskRequest,
    signal: AbortSignal,
  ): Promise<LandstripPermissionAskDecision> {
    if (signal.aborted) throw new Error('Permission request cancelled');
    let abort: (() => void) | undefined;
    try {
      const cancelled = new Promise<never>((_resolve, reject) => {
        abort = () => reject(new Error('Permission request cancelled'));
        signal.addEventListener('abort', abort, { once: true });
      });
      const decision = Promise.resolve().then(() => {
        if (signal.aborted) throw new Error('Permission request cancelled');
        return this.resolveAsk(request);
      });
      return await Promise.race([cancelled, decision]);
    } finally {
      if (abort) signal.removeEventListener('abort', abort);
    }
  }
}

export function renderTaskResult(id: string, state: TaskState, value: string): string {
  const tag =
    state === 'error' || state === 'cancelled' || state === 'interrupted'
      ? 'task_error'
      : 'task_result';
  return `<task id="${id}" state="${state}">\n<${tag}>\n${value}\n</${tag}>\n</task>`;
}

function utf8Slice(value: string, maxBytes: number, fromEnd: boolean): string {
  if (maxBytes <= 0) return '';
  if (!fromEnd) {
    // Buffer.write never emits a partial UTF-8 character.
    const bytes = Buffer.allocUnsafe(Math.min(maxBytes, value.length * 3));
    const written = bytes.write(value, 'utf8');
    return bytes.toString('utf8', 0, written);
  }
  // At most maxBytes UTF-16 code units can fit. Decode a fresh string so a
  // short preview cannot keep the full artifact alive through a sliced string.
  const bytes = Buffer.from(value.slice(-maxBytes));
  let start = Math.max(0, bytes.length - maxBytes);
  while (start < bytes.length && (bytes[start]! & 0xc0) === 0x80) start++;
  return bytes.toString('utf8', start);
}

export function boundTaskOutput(
  value: string,
  artifactPath: string,
  maxBytes = MAX_TASK_OUTPUT_BYTES,
): string {
  if (Buffer.byteLength(value) <= maxBytes) return value;
  writeFileSync(artifactPath, value, 'utf8');
  return taskOutputPreview(value, value, artifactPath, maxBytes);
}

function taskOutputPreview(
  head: string,
  tail: string,
  artifactPath: string,
  maxBytes: number,
): string {
  const marker = `\n\n[Task output truncated; full output: ${artifactPath}]\n\n`;
  const contentBytes = maxBytes - Buffer.byteLength(marker);
  if (contentBytes <= 0) return utf8Slice(marker, maxBytes, false);
  const headBytes = Math.ceil(contentBytes / 2);
  const tailBytes = Math.floor(contentBytes / 2);
  return `${utf8Slice(head, headBytes, false)}${marker}${utf8Slice(tail, tailBytes, true)}`;
}

function readRange(fd: number, position: number, size: number, scratch?: Buffer): Buffer {
  const buffer = scratch ? scratch.subarray(0, size) : Buffer.allocUnsafe(size);
  let offset = 0;
  while (offset < size) {
    const count = readSync(fd, buffer, offset, size - offset, position + offset);
    if (!count) throw new Error('Unexpected end of task file');
    offset += count;
  }
  return buffer;
}

// The command already wrote its artifact. Read only the ends for delivery.
function commandOutputPreview(fd: number, path: string): string {
  const { size } = fstatSync(fd);
  const limit = MAX_TASK_OUTPUT_BYTES;
  const buffer = readRange(fd, 0, Math.min(size, limit));
  const head = buffer.toString('utf8');
  if (size <= limit && Buffer.byteLength(head) <= limit) return head.trim();
  const tail = size <= limit ? head : readRange(fd, size - limit, limit, buffer).toString('utf8');
  return taskOutputPreview(head.trimStart(), tail.trimEnd(), path, limit);
}

function taskTreeLines<T extends SubagentTaskView>(
  tasks: readonly T[],
): { task: T; prefix: string }[] {
  const taskIds = new Set<string>();
  for (const task of tasks) taskIds.add(task.id);
  const children = new Map<string, T[]>();
  const roots: T[] = [];

  for (const task of tasks) {
    if (!task.parentTaskId || !taskIds.has(task.parentTaskId)) {
      roots.push(task);
      continue;
    }
    const siblings = children.get(task.parentTaskId);
    if (siblings) siblings.push(task);
    else children.set(task.parentTaskId, [task]);
  }

  const lines: { task: T; prefix: string }[] = [];
  const visit = (task: T, prefix: string, connector: string): void => {
    lines.push({ task, prefix: prefix + connector });
    const descendants = children.get(task.id);
    if (!descendants) return;
    for (const [index, child] of descendants.entries()) {
      const last = index === descendants.length - 1;
      visit(child, `${prefix}${connector === '├─ ' ? '│  ' : '   '}`, last ? '└─ ' : '├─ ');
    }
  };

  for (const [index, root] of roots.entries()) {
    visit(root, '', index === roots.length - 1 ? '└─ ' : '├─ ');
  }
  return lines;
}

export function renderTaskTree(tasks: readonly SubagentTaskView[]): string {
  return taskTreeLines(tasks)
    .map(
      ({ task, prefix }) =>
        `${prefix}${task.state.padEnd(11)} @${task.agent}  ${task.description}  ${task.id.slice(0, 8)}`,
    )
    .join('\n');
}

function taskState(theme: Theme, state: TaskState): string {
  switch (state) {
    case 'completed':
      return `${theme.fg('success', '●')} ${theme.fg('success', 'completed')}`;
    case 'running':
      return `${theme.fg('accent', '●')} ${theme.fg('accent', 'running')}`;
    case 'queued':
      return `${theme.fg('warning', '○')} ${theme.fg('warning', 'queued')}`;
    case 'cancelled':
      return `${theme.fg('muted', '●')} ${theme.fg('muted', 'cancelled')}`;
    case 'interrupted':
      return `${theme.fg('warning', '●')} ${theme.fg('warning', 'interrupted')}`;
    case 'error':
      return `${theme.fg('error', '●')} ${theme.fg('error', 'error')}`;
  }
}

function permissionName(tool: string): string {
  if (tool === 'write' || tool === 'apply_patch') return 'edit';
  if (tool === 'find') return 'glob';
  if (tool === 'ls') return 'list';
  return tool;
}

function permittedToolNames(tools: readonly string[], rules: PermissionRules): string[] {
  return tools.filter((tool) => !permissionAlwaysDenied(rules, permissionName(tool)));
}

function enforcePermittedTools(pi: ExtensionAPI, rules: PermissionRules): void {
  const active = pi.getActiveTools();
  const permitted = permittedToolNames(active, rules);
  if (permitted.join('\0') !== active.join('\0')) pi.setActiveTools(permitted);
}

function permissionPath(path: string, cwd: string, projectRoot: string): string {
  // Tool paths are literal: resolve first so '~' and '$HOME' are not expanded.
  const absolutePath = canonicalizePath(resolve(cwd, path), cwd);
  const projectPath = relative(projectRoot, absolutePath);
  if (
    projectPath &&
    !isAbsolute(projectPath) &&
    !projectPath.startsWith(`..${sep}`) &&
    projectPath !== '..'
  ) {
    return projectPath.replaceAll(sep, '/');
  }
  return absolutePath.replaceAll(sep, '/');
}

function permissionResources(tool: string, input: Record<string, unknown>, cwd: string): string[] {
  if (tool === 'bash' && typeof input.command === 'string') return [input.command];
  if (tool === 'task' && typeof input.subagent_type === 'string') return [input.subagent_type];
  if ((tool === 'grep' || tool === 'find') && typeof input.pattern === 'string') {
    return [input.pattern];
  }
  if (tool !== 'apply_patch' || typeof input.patchText !== 'string') {
    return typeof input.path === 'string'
      ? [permissionPath(input.path, cwd, canonicalizePath('.', cwd))]
      : ['*'];
  }
  const projectRoot = canonicalizePath('.', cwd);
  const paths = new Set<string>();
  for (const header of [
    /^\*\*\* (?:Add|Update|Delete) File: (.+)$/gm,
    /^\*\*\* Move to: (.+)$/gm,
  ]) {
    for (const match of input.patchText.matchAll(header)) {
      paths.add(permissionPath(match[1].trim(), cwd, projectRoot));
    }
  }
  return paths.size ? [...paths] : ['*'];
}

function toolPermissions(
  rules: PermissionRules,
  permission: string,
  resources: readonly string[],
): { denied: true; resource: string } | { denied: false; requests: LandstripPermissionAsk[] } {
  const requests: LandstripPermissionAsk[] = [];
  for (const resource of resources) {
    const decision = permissionDecision(rules, permission, resource);
    if (decision === 'deny') return { denied: true, resource };
    if (decision === 'ask') requests.push({ permission, resource });
  }
  return { denied: false, requests };
}

function filesystemToolAccesses(
  tool: string,
  paths: readonly string[],
): { accesses: Array<{ operation: 'read' | 'write'; path: string }>; valid: boolean } | undefined {
  if (!['read', 'write', 'edit', 'apply_patch'].includes(tool)) return undefined;
  return {
    accesses: paths
      .filter((path) => path !== '*')
      .map((path) => ({
        operation: tool === 'read' ? 'read' : 'write',
        path,
      })),
    valid: paths.length > 0 && paths.every((path) => path !== '*'),
  };
}

function parseWorkerConfig(): WorkerConfig | undefined {
  const encoded = process.env[WORKER_ENV];
  if (!encoded) return undefined;
  try {
    const value: unknown = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    if (!Check(workerConfigSchema, value)) throw new Error('invalid shape');
    return value;
  } catch (error) {
    throw new Error(`Invalid ${WORKER_ENV}: ${formatError(error)}`);
  }
}

function parseControlResponse(value: string | undefined): Extract<ControlResponse, { ok: true }> {
  if (value === undefined) throw new Error('Supervisor cancelled the request');
  const response: unknown = JSON.parse(value);
  if (!isRecord(response) || typeof response.ok !== 'boolean') {
    throw new Error('Invalid supervisor response');
  }
  if (!response.ok) {
    throw new Error(typeof response.error === 'string' ? response.error : 'Request failed');
  }
  if (response.value !== undefined && typeof response.value !== 'string') {
    throw new Error('Invalid supervisor response value');
  }
  if (response.task !== undefined && !Check(taskDetailsSchema, response.task)) {
    throw new Error('Invalid supervisor task response');
  }
  return { ok: true, value: response.value, task: response.task };
}

/** Register the constrained half of this extension inside an RPC worker. */
export function registerSubagentWorker(pi: ExtensionAPI, config: WorkerConfig): void {
  pi.on('session_start', () => {
    delete process.env[WORKER_ENV];
    enforcePermittedTools(pi, config.rules);
  });
  pi.on('before_agent_start', () => {
    enforcePermittedTools(pi, config.rules);
  });
  pi.on('tool_call', async (event, ctx) => {
    // Nested task requests are validated by the root scheduler after transport.
    if (event.toolName === 'task') return;
    const permission = permissionName(event.toolName);
    const input = isRecord(event.input) ? event.input : {};
    const resources = permissionResources(event.toolName, input, ctx.cwd);
    const access = toolPermissions(config.rules, permission, resources);
    if (access.denied) {
      return { block: true, reason: `Permission denied: ${permission} ${access.resource}` };
    }
    if (!access.requests.length) return;
    // Send the tool input once, even for a patch touching many paths.
    const value = await ctx.ui.input(
      CONTROL_TITLE,
      JSON.stringify({
        type: 'permission',
        permission,
        resources: access.requests.map(({ resource }) => resource),
        toolName: event.toolName,
        toolInput: input,
      } satisfies ControlRequest),
      { signal: ctx.signal },
    );
    try {
      parseControlResponse(value);
    } catch (error) {
      return { block: true, reason: formatError(error) };
    }
  });

  if (config.taskEnabled) {
    pi.registerTool({
      name: 'task',
      label: 'Task',
      description: 'Delegate a task to a Pi subagent process.',
      promptSnippet: 'Delegate a task to a sandboxed Pi subagent process',
      promptGuidelines: [
        'After launching a task with background: true, continue only independent work that does not wait on the subagent; otherwise end the current turn and wait for the automatic completion follow-up turn. Do not poll tasks to wait.',
      ],
      parameters: taskParameters,
      executionMode: 'parallel',
      async execute(_id, input, signal, _onUpdate, ctx) {
        const value = await ctx.ui.input(
          CONTROL_TITLE,
          JSON.stringify({ type: 'task', input } satisfies ControlRequest),
          { signal },
        );
        const response = parseControlResponse(value);
        const text = response.value ?? '';
        return {
          content: [{ type: 'text', text }],
          details: response.task ?? {
            taskId: input.task_id ?? '',
            state: input.background ? 'queued' : 'completed',
            agent: input.subagent_type,
          },
        };
      },
    });
  }

  if (config.steps) {
    const maxTurns = config.steps;
    let turns = 0;
    pi.on('turn_end', (_event, ctx) => {
      turns += 1;
      if (turns >= maxTurns) ctx.abort();
    });
  }
}

export function workerConfigFromEnvironment(): WorkerConfig | undefined {
  return parseWorkerConfig();
}

export class SubagentRuntime implements CommandSubagentRuntime {
  private readonly semaphore = new Semaphore(1);
  private readonly broker: PermissionBroker;
  private readonly tasks = new Map<string, TaskRecord>();
  private readonly workers = new Map<string, ActiveWorker>();
  private readonly deleting = new Set<string>();
  private readonly cleanupFailures = new WeakMap<TaskRecord, Error>();
  private readonly runs = new Map<string, TaskRun>();
  private readonly leases = new Map<string, TaskLease>();
  private readonly foregroundClaims = new Map<string, number>();
  private readonly workerUiQueue = new AsyncQueue();
  private primaryAgent: AgentDefinition | undefined;
  private primaryRules: PermissionRules | undefined;
  private primaryConfigurationError = false;
  private sandboxStatus: string | undefined;
  private maxSubagents = 0;
  private primaryAgentSwitching = false;
  private shuttingDown = false;
  private activeSessionId: string | undefined;
  private readonly taskUpdateListeners = new Set<() => void>();
  private readonly recentCompletions = new Map<string, TaskCompletion>();

  constructor(
    private readonly pi: ExtensionAPI,
    private readonly integration: LandstripIntegration,
    private readonly createWorker: WorkerFactory = (...args) => this.defaultWorker(...args),
    private readonly loadCatalog: CatalogLoader = loadAgentCatalog,
    permissionPrompts = new PermissionPromptCoordinator(),
  ) {
    this.broker = new PermissionBroker(permissionPrompts, (request) => {
      const resolveAsk = this.integration.resolvePermissionAsk;
      return typeof resolveAsk === 'function'
        ? resolveAsk.call(this.integration, request)
        : Promise.resolve({ decision: 'abstain' });
    });
  }

  getTasks(): TaskRecord[] {
    return [...this.tasks.values()];
  }

  primaryAgentName(): string | undefined {
    return this.primaryAgent?.name;
  }

  updateAgentStatus(ctx: ExtensionContext, sandboxStatus = this.sandboxStatus): void {
    if (!ctx.hasUI) return;
    this.sandboxStatus = sandboxStatus;
    const agent = this.primaryAgent;
    let label = 'LDSP';
    if (agent) {
      label = colorizeAgentText(agent.color, `@${agent.name}`);
    } else if (this.primaryConfigurationError) {
      label = '@invalid';
    }
    ctx.ui.setStatus('landstrip-agent', sandboxStatus ? `${label}:${sandboxStatus}` : label);
  }

  onTaskUpdate(listener: () => void): () => void {
    this.taskUpdateListeners.add(listener);
    return () => this.taskUpdateListeners.delete(listener);
  }

  notifyTaskUpdate(): void {
    for (const listener of this.taskUpdateListeners) {
      try {
        listener();
      } catch {}
    }
  }

  register(): void {
    this.pi.registerTool(this.createTaskTool());
    this.pi.registerTool(this.createTasksTool());
    registerLandstripCommands(this.pi, this, this.integration);
    this.pi.registerMessageRenderer?.('landstrip.task.result', (message, options, theme) =>
      this.renderTaskResultMessage(message, options, theme),
    );
    this.pi.registerShortcut('ctrl+shift+a', {
      description: 'Cycle to the next primary agent',
      handler: async (ctx) => this.cyclePrimaryAgent(ctx),
    });
    this.pi.registerShortcut('ctrl+shift+t', {
      description: 'Open the Tasks tab in /agents',
      handler: async (ctx) => this.openLandstrip('tasks', ctx, 'agents'),
    });
    this.pi.on('session_start', async (_event, ctx) => {
      this.activeSessionId = undefined;
      this.sandboxStatus = undefined;
      await this.dispose();
      this.shuttingDown = false;
      this.activeSessionId = ctx.sessionManager.getSessionId();
      this.broker.reset();
      this.restore(ctx);
      await this.restorePrimaryAgent(ctx);
      const activeTools = this.pi.getActiveTools();
      const withoutTask = activeTools.filter((tool) => tool !== 'task');
      const nextTools = this.maxSubagents > 0 ? [...withoutTask, 'task'] : withoutTask;
      if (nextTools.join('\0') !== activeTools.join('\0')) this.pi.setActiveTools(nextTools);
    });
    this.pi.on('turn_start', async (_event, ctx) => {
      this.recentCompletions.clear();
      this.updateTaskWidget(ctx);
    });
    this.pi.on('session_before_switch', async (_event, ctx) => {
      this.activeSessionId = undefined;
      if (ctx.hasUI) ctx.ui.setWidget(TASK_WIDGET, undefined);
      await this.dispose();
    });
    this.pi.on('session_shutdown', async (_event, ctx) => {
      this.activeSessionId = undefined;
      if (ctx.hasUI) ctx.ui.setWidget(TASK_WIDGET, undefined);
      await this.dispose();
    });
    this.pi.on('before_agent_start', (event) => {
      if (!this.primaryAgent?.prompt) return;
      return { systemPrompt: `${event.systemPrompt}\n\n${this.primaryAgent.prompt}` };
    });
    this.pi.on('tool_call', async (event, ctx) => {
      if (this.primaryConfigurationError) {
        return { block: true, reason: 'Invalid primary agent configuration' };
      }
      if (event.toolName === 'task') return;

      const input = isRecord(event.input) ? event.input : {};
      const permission = permissionName(event.toolName);
      const resources = permissionResources(event.toolName, input, ctx.cwd);
      let requests: LandstripPermissionAsk[] = [];
      if (this.primaryAgent && this.primaryRules) {
        const access = toolPermissions(this.primaryRules, permission, resources);
        if (access.denied) {
          return {
            block: true,
            reason: `Permission denied by @${this.primaryAgent.name}: ${permission} ${access.resource}`,
          };
        }
        requests = access.requests;
      }

      const filesystem = filesystemToolAccesses(event.toolName, resources);
      if (filesystem && typeof this.integration.authorizeFilesystemToolAccess === 'function') {
        if (!filesystem.valid) {
          return { block: true, reason: `Filesystem path unavailable for ${event.toolName}` };
        }
        try {
          const authorization = await this.integration.authorizeFilesystemToolAccess(
            ctx,
            filesystem.accesses,
            {
              signal: ctx.signal,
              authorizationNote:
                requests.length > 0 && this.primaryAgent
                  ? `Approval also authorizes @${this.primaryAgent.name} tool dispatch for this call.`
                  : undefined,
            },
          );
          if (!authorization.allowed) {
            return { block: true, reason: authorization.reason ?? 'Filesystem access denied' };
          }
          if (authorization.prompted) return;
        } catch (error) {
          return { block: true, reason: `Filesystem policy error: ${formatError(error)}` };
        }
      }

      if (requests.length > 0 && this.primaryAgent) {
        try {
          await this.broker.askMany(ctx, `@${this.primaryAgent.name}`, requests, ctx.signal, {
            context: this.permissionContext(ctx),
            toolName: event.toolName,
            input,
          });
        } catch (error) {
          return { block: true, reason: formatError(error) };
        }
      }
    });
  }

  getAgentCatalog(ctx: ExtensionContext): AgentCatalog {
    return this.loadCatalog(ctx.cwd, getAgentDir(), isProjectTrusted(ctx));
  }

  getPrimaryAgent(): AgentDefinition | undefined {
    return this.primaryAgent;
  }

  getMaxSubagents(): number {
    return this.maxSubagents;
  }

  setMaxSubagents(maxSubagents: number): void {
    if (!Number.isInteger(maxSubagents) || maxSubagents < 0 || maxSubagents > MAX_SUBAGENTS) {
      throw new Error(`maxSubagents must be an integer from 0 to ${MAX_SUBAGENTS}`);
    }
    this.maxSubagents = maxSubagents;
    this.semaphore.setLimit(maxSubagents);
    if (maxSubagents === 0) {
      // Background starts can wait for re-enabling, but a foreground caller
      // would be blocked indefinitely, including a parent without a slot.
      for (const id of this.foregroundClaims.keys()) {
        if (this.tasks.get(id)?.state === 'queued') this.runs.get(id)?.controller.abort();
      }
    }
    const activeTools = this.pi.getActiveTools();
    const withoutTask = activeTools.filter((tool) => tool !== 'task');
    const nextTools = maxSubagents > 0 ? [...withoutTask, 'task'] : withoutTask;
    if (nextTools.join('\0') !== activeTools.join('\0')) this.pi.setActiveTools(nextTools);
  }

  async openLandstrip(
    args: string,
    ctx: ExtensionContext,
    viewScope: 'sandbox' | 'agents',
  ): Promise<void> {
    if (ctx.mode !== 'tui') {
      ctx.ui.notify('Agent management is available in TUI mode', 'warning');
      return;
    }

    const projectTrusted = isProjectTrusted(ctx);
    let tasks = [...this.tasks.values()];
    const requested = args.trim();
    const agentDialog =
      viewScope === 'agents' && (requested === 'primary' || requested === 'subagent')
        ? requested
        : undefined;
    const title = agentDialog
      ? { primary: 'Primary Agents', subagent: 'Subagents' }[agentDialog]
      : viewScope === 'sandbox'
        ? 'Sandbox'
        : 'Agents';
    let catalog = this.getAgentCatalog(ctx);
    for (const diagnostic of catalog.diagnostics) ctx.ui.notify(diagnostic, 'warning');
    let agents = [...catalog.agents.values()]
      .filter((agent) => !agent.hidden)
      .sort((left, right) => left.name.localeCompare(right.name));
    let disabledOverrides = loadAgentDisabledOverrides(ctx.cwd, projectTrusted);
    // canDeleteProjectAgent reads the project config, so the answer is cached per
    // agent reload rather than recomputed for every frame the hint row is drawn.
    const deletableAgents = new Set<string>();
    const refreshDeletableAgents = (): void => {
      deletableAgents.clear();
      if (!projectTrusted) return;
      for (const agent of agents) {
        if (canDeleteProjectAgent(ctx.cwd, agent)) deletableAgents.add(agent.name);
      }
    };
    refreshDeletableAgents();
    let overview = this.integration.sandboxCallbacks?.overview?.(ctx.cwd, projectTrusted);
    let maxSubagentsSettings = loadMaxSubagentsSettings(ctx.cwd, projectTrusted);
    let settingsList: SettingsList | undefined;
    let saving = false;
    let confirmingEmptyShields = false;
    const shieldChoices = sandboxShieldChoices(sandboxPlatform());
    const activeShields = overview?.shields.join(' ');
    let shieldChoice = Math.max(
      0,
      shieldChoices.findIndex((choice) => choice.join(' ') === activeShields),
    );

    type LandstripTab =
      | 'overview'
      | 'policy'
      | 'settings'
      | 'primary'
      | 'subagent'
      | 'tasks'
      | 'log'
      | 'help';
    const TAB_ORDER: readonly LandstripTab[] =
      viewScope === 'sandbox'
        ? ['overview', 'policy', 'help']
        : ['tasks', 'log', 'subagent', 'primary', 'settings', 'help'];
    const TAB_LABELS: Record<LandstripTab, string> = {
      overview: 'Overview',
      policy: 'Policy',
      settings: 'Settings',
      primary: 'Primary',
      subagent: 'Subagent',
      tasks: 'Tasks',
      log: 'Log',
      help: 'Help',
    };

    let tab: LandstripTab = viewScope === 'sandbox' ? 'overview' : 'tasks';
    let selectedTask = 0;
    let follow = false;

    if (agentDialog) {
      tab = agentDialog;
    } else if (requested === 'settings') {
      tab = 'settings';
    } else if (viewScope === 'sandbox' && (requested === 'overview' || requested === 'status')) {
      tab = 'overview';
    } else if (viewScope === 'sandbox' && requested === 'policy') {
      tab = 'policy';
    } else if (requested === 'tasks') {
      tab = 'tasks';
    } else if (requested === 'help') {
      tab = 'help';
    } else if (requested === 'log' || requested === 'logs') {
      tab = 'log';
      follow = true;
    } else if (requested) {
      const matched = matchingTasksById(tasks, requested);
      if (matched.length === 0) {
        ctx.ui.notify(`Unknown task session: ${requested}`, 'error');
        return;
      }
      if (matched.length > 1) {
        ctx.ui.notify(`Task ID prefix ${requested} matches ${matched.length} tasks`, 'error');
        return;
      }
      selectedTask = tasks.findIndex((task) => task.id === matched[0]!.id);
      tab = 'log';
      follow = true;
    }

    let agentFilter = '';
    let filteringAgents = false;
    const agentsForTab = (): AgentDefinition[] => {
      const listed = agents.filter((agent) =>
        tab === 'subagent' ? agentSupportsMode(agent, 'subagent') : isPrimaryAgent(agent),
      );
      if (!agentFilter) return listed;
      return fuzzyFilter(listed, agentFilter, (agent) => agent.name);
    };
    const setAgentFilter = (value: string): void => {
      // The match set changes under the cursor, so keep the selection in range and
      // pinned to the same agent when that agent survives the new query.
      const selectedName = agentsForTab()[selectedAgent]?.name;
      agentFilter = value;
      const listed = agentsForTab();
      const next = selectedName ? listed.findIndex((agent) => agent.name === selectedName) : 0;
      selectedAgent = Math.max(0, Math.min(next < 0 ? 0 : next, listed.length - 1));
    };
    let selectedAgent = Math.max(
      0,
      agentsForTab().findIndex((agent) => agent.name === this.primaryAgent?.name),
    );
    let confirmingDeleteAgent: string | undefined;
    let pendingTaskAction: TaskListAction | undefined;
    const selectedTaskIds = new Set<string>();
    const taskFilter = new Input({ prompt: '/ ' });
    let taskRows = TASK_LIST_ROWS;
    let scroll = 0;
    let scrollFromEnd: number | undefined;
    let lastMaxScroll = 0;
    let logPageSize = INSPECTOR_BODY_LINES;
    let logSearch: LogSearch | undefined;
    const clearLogSearch = (): void => {
      if (!logSearch) return;
      follow = logSearch.previousFollow;
      scroll = logSearch.previousScroll;
      logSearch = undefined;
    };
    let steering: Input | undefined;
    let logTaskId = tasks[selectedTask]?.id;
    const openLog = (): void => {
      tab = 'log';
      logTaskId = tasks[selectedTask]?.id;
      follow = true;
      scroll = 0;
    };
    const reloadAgents = (): void => {
      const selectedName = agentsForTab()[selectedAgent]?.name;
      catalog = this.getAgentCatalog(ctx);
      agents = [...catalog.agents.values()]
        .filter((agent) => !agent.hidden)
        .sort((left, right) => left.name.localeCompare(right.name));
      disabledOverrides = loadAgentDisabledOverrides(ctx.cwd, projectTrusted);
      refreshDeletableAgents();
      const listedAgents = agentsForTab();
      const nextSelected = selectedName
        ? listedAgents.findIndex((agent) => agent.name === selectedName)
        : selectedAgent;
      selectedAgent = Math.max(
        0,
        Math.min(nextSelected < 0 ? 0 : nextSelected, listedAgents.length - 1),
      );
    };
    const refreshTasks = (): void => {
      const selectedId = tasks[selectedTask]?.id;
      tasks = [...this.tasks.values()];
      const query = taskFilter.getValue().trim().toLowerCase();
      if (query) {
        tasks = tasks.filter((task) => {
          const tag = task.kind === 'command' ? '$ bash' : `@${task.agent}`;
          return [task.description, tag, task.state, task.id].some((field) =>
            field.toLowerCase().includes(query),
          );
        });
      }
      if (selectedTaskIds.size > 0) {
        const visible = query ? new Set(tasks.map((task) => task.id)) : this.tasks;
        for (const taskId of selectedTaskIds) {
          if (!visible.has(taskId)) selectedTaskIds.delete(taskId);
        }
      }
      const nextSelected = selectedId
        ? tasks.findIndex((task) => task.id === selectedId)
        : selectedTask;
      selectedTask = Math.max(0, Math.min(nextSelected < 0 ? 0 : nextSelected, tasks.length - 1));
    };
    const taskTargets = (): TaskRecord[] => {
      if (selectedTaskIds.size > 0) return tasks.filter((task) => selectedTaskIds.has(task.id));
      const task = tasks[selectedTask];
      return task ? [task] : [];
    };
    const canCancel = (ids: readonly string[]): boolean => {
      if (!taskFilter.getValue()) return true;
      const visible = new Set(tasks);
      if (this.cancellationTargets(ids).every((task) => visible.has(task))) return true;
      ctx.ui.notify('Cancellation would affect a hidden task. Clear the filter first.', 'warning');
      return false;
    };
    const refreshAgentRuntime = async (name: string): Promise<void> => {
      reloadAgents();
      if (this.primaryAgent?.name === name) {
        await this.restorePrimaryAgent(ctx);
      } else {
        this.pi.registerTool(this.createTaskTool(undefined, this.primaryRules, ctx));
      }
    };

    const buildSettingsList = (
      tui: TUI,
      theme: Theme,
      done: (result: void) => void,
    ): SettingsList => {
      if (settingsList) return settingsList;
      // Only the project scope is editable here, so an unset project value shows the
      // effective global one, matching what the runtime actually uses.
      const settingValue = (
        project: string | number | undefined,
        global: string | number,
      ): string => (project === undefined ? `${global} (global)` : String(project));

      const syncSettingsList = (): void => {
        settingsList?.updateValue(
          'maxSubagents',
          settingValue(maxSubagentsSettings.project, maxSubagentsSettings.global),
        );
      };

      const saveSetting = (_id: string, value: string): void => {
        if (!projectTrusted) {
          ctx.ui.notify('Project settings require a trusted project', 'warning');
          syncSettingsList();
          return;
        }
        let save: Promise<void>;
        let notifyMessage: string;
        if (value === INHERIT || value === '') {
          save = clearMaxSubagentsConfigForScope(ctx.cwd, 'project');
          notifyMessage = 'Project maxSubagents inherits global setting';
        } else {
          const parsed = Number(value);
          if (
            !/^\d+$/.test(value) ||
            !Number.isSafeInteger(parsed) ||
            parsed < 0 ||
            parsed > MAX_SUBAGENTS
          ) {
            ctx.ui.notify(`Enter a whole number between 0 and ${MAX_SUBAGENTS}`, 'error');
            syncSettingsList();
            return;
          }
          save = setMaxSubagentsConfigForScope(ctx.cwd, parsed, 'project');
          notifyMessage = `Project maxSubagents = ${parsed}`;
        }

        saving = true;
        tui.requestRender();
        void save
          .then(() => {
            maxSubagentsSettings = loadMaxSubagentsSettings(ctx.cwd, projectTrusted);
            this.setMaxSubagents(maxSubagentsSettings.project ?? maxSubagentsSettings.global);
            ctx.ui.notify(notifyMessage, 'info');
          })
          .catch((error: unknown) =>
            ctx.ui.notify(`Could not save setting: ${formatError(error)}`, 'error'),
          )
          .finally(() => {
            saving = false;
            syncSettingsList();
            tui.requestRender();
          });
      };

      const items: SettingItem[] = [
        {
          id: 'maxSubagents',
          label: 'Maximum Subagents',
          currentValue: settingValue(maxSubagentsSettings.project, maxSubagentsSettings.global),
          description: 'Concurrent subagent tasks. Enter to edit, empty to inherit global setting.',
          submenu: (_currentValue, doneEditing) => {
            const input = new Input();
            input.focused = true;
            // Typed rather than setValue() so the cursor lands after the prefill.
            if (maxSubagentsSettings.project !== undefined) {
              for (const char of String(maxSubagentsSettings.project)) input.handleInput(char);
            }
            input.onSubmit = (value) => doneEditing(value.trim() || INHERIT);
            input.onEscape = () => doneEditing(undefined);
            return input;
          },
        },
      ];
      settingsList = new SettingsList(
        items,
        INSPECTOR_BODY_LINES,
        {
          label: (text, selected) => theme.fg(selected ? 'accent' : 'text', text),
          value: (text, selected) => theme.fg(selected ? 'accent' : 'dim', text),
          description: (text) => theme.fg('dim', text),
          cursor: theme.fg('accent', '› '),
          hint: (text) => theme.fg('dim', text),
        },
        saveSetting,
        () => done(undefined),
      );
      return settingsList;
    };

    return ctx.ui.custom<void>(
      (tui, theme, _keybindings, done) => {
        taskFilter.onSubmit = (value) => {
          taskFilter.setValue(value.trim());
          taskFilter.focused = false;
        };
        taskFilter.onEscape = () => {
          taskFilter.setValue('');
          taskFilter.focused = false;
        };
        const unsubscribe = this.onTaskUpdate(() => {
          refreshTasks();
          tui.requestRender();
        });
        const finish = (): void => done(undefined);
        let probe: AbortController | undefined;
        let readiness: HostReadiness | undefined;
        let launch: LaunchInspection | undefined;
        let disposed = false;
        const refreshReadiness = (): void => {
          if (disposed || !overview) return;
          const { globalPath, projectPath } = getPiConfigPaths(ctx.cwd, 'launch.json');
          launch = inspectPluginLaunch(globalPath, projectTrusted ? projectPath : undefined);
          probe?.abort();
          const controller = new AbortController();
          probe = controller;
          readiness = undefined;
          void probeHostReadiness(overview.shields, { signal: controller.signal }).then(
            (result) => {
              if (controller.signal.aborted) return;
              readiness = result;
              tui.requestRender();
            },
          );
        };
        if (tab === 'overview') refreshReadiness();
        const runSaving = (errorPrefix: string, action: () => Promise<void>): void => {
          saving = true;
          void action()
            .catch((error: unknown) =>
              ctx.ui.notify(`${errorPrefix}: ${formatError(error)}`, 'error'),
            )
            .finally(() => {
              saving = false;
              tui.requestRender();
            });
        };
        const startSteering = (task: TaskRecord): void => {
          const input = new Input();
          input.focused = true;
          input.onEscape = () => {
            steering = undefined;
            tui.requestRender();
          };
          input.onSubmit = (value) => {
            const message = value.trim();
            if (!message) {
              ctx.ui.notify('Steering message must not be empty', 'warning');
              return;
            }
            steering = undefined;
            void this.steerTask(task, message)
              .then(() => ctx.ui.notify(`Steered task ${task.id.slice(0, 8)}`, 'info'))
              .catch((error: unknown) =>
                ctx.ui.notify(`Could not steer task: ${formatError(error)}`, 'error'),
              )
              .finally(() => tui.requestRender());
            tui.requestRender();
          };
          steering = input;
        };
        let agentInspector: AgentInspector | undefined;
        const renderAgentsTab = (frame: TabFrame): string[] => {
          const { tabs, pane, contentWidth, pad, paneHeight } = frame;
          const header = agentDialog ? [] : [tabs];
          if (agentInspector) {
            const height =
              paneHeight === undefined ? INSPECTOR_BODY_LINES : paneHeight - 1 - header.length;
            return pane([...header, ...agentInspector.render(contentWidth, height)]);
          }
          const listedAgents = agentsForTab();
          const diagnostics = catalog.diagnostics.length;
          const chromeRows = AGENT_TAB_CHROME_ROWS - (agentDialog ? 1 : 0);
          const agentRows =
            paneHeight === undefined
              ? AGENT_LIST_ROWS
              : Math.max(1, paneHeight - chromeRows - (diagnostics ? 1 : 0));
          const { shown, start, status } = listWindow(listedAgents, selectedAgent, agentRows);
          let nameWidth = 5;
          for (const agent of listedAgents) {
            nameWidth = Math.max(
              nameWidth,
              visibleWidth(`@${PermissionPanel.display(agent.name)}`),
            );
            if (nameWidth >= 20) {
              nameWidth = 20;
              break;
            }
          }
          const modelWidth = Math.max(10, Math.min(24, Math.floor((contentWidth - 2) / 3)));
          const enabledWidth = 13;
          const runtimeWidth = Math.max(
            12,
            contentWidth - 2 - nameWidth - 1 - modelWidth - 1 - enabledWidth - 1,
          );
          const activity = new Map<string, { running: number; queued: number }>();
          for (const { agent, state } of this.tasks.values()) {
            if (state !== 'running' && state !== 'queued') continue;
            const counts = activity.get(agent) ?? { running: 0, queued: 0 };
            counts[state]++;
            activity.set(agent, counts);
          }
          const runtimeFor = (agent: AgentDefinition): string => {
            const parts: string[] = [];
            if (agent.name === this.primaryAgent?.name) parts.push('★ primary');
            const counts = activity.get(agent.name);
            if (counts?.running) parts.push(`${counts.running} running`);
            if (counts?.queued) parts.push(`${counts.queued} queued`);
            const rules = catalog.permissions.length + agent.permissions.length;
            parts.push(rules > 0 ? `${rules} rules` : 'ask by default');
            return parts.join(' · ');
          };
          const lines = header;
          if (filteringAgents || agentFilter) {
            lines.push(
              `${theme.fg('accent', 'Filter')} ${agentFilter}${
                filteringAgents ? theme.fg('accent', '\u2588') : ''
              }`,
            );
          } else lines.push('');
          lines.push(
            theme.fg(
              'dim',
              `  ${pad('Agent', nameWidth)} ${pad('Model', modelWidth)} ${pad(
                'Enabled',
                enabledWidth,
              )} ${pad('Runtime', runtimeWidth)}`,
            ),
          );
          for (const [offset, agent] of shown.entries()) {
            const index = start + offset;
            const selected = index === selectedAgent;
            const cursor = selected ? theme.fg('accent', '›') : ' ';
            const disabled = agent.disabled;
            const deleting = confirmingDeleteAgent === agent.name;
            const inherited = !disabledOverrides.project.has(agent.name);
            const enabled = inherited
              ? `inherited ${disabled ? 'off' : 'on'}`
              : disabled
                ? 'disabled'
                : 'enabled';
            const color = deleting ? 'error' : disabled ? 'muted' : 'text';
            const plainName = pad(`@${PermissionPanel.display(agent.name)}`, nameWidth);
            const name = deleting
              ? theme.fg('error', plainName)
              : disabled
                ? theme.fg('muted', plainName)
                : colorizeAgentText(agent.color, plainName, theme.fg.bind(theme));
            const runtime = runtimeFor(agent);
            const line = `${cursor} ${name} ${theme.fg(
              color,
              pad(PermissionPanel.display(agent.model ?? 'current model'), modelWidth),
            )} ${theme.fg(
              deleting ? 'error' : disabled ? 'warning' : color,
              pad(enabled, enabledWidth),
            )} ${theme.fg(disabled ? 'muted' : 'dim', pad(runtime, runtimeWidth))}`;
            const row = agent.name === this.primaryAgent?.name ? theme.bold(line) : line;
            lines.push(selected ? theme.bg('userMessageBg', row) : row);
          }
          if (listedAgents.length === 0) {
            const role = tab === 'primary' ? 'primary agents' : 'subagents';
            lines.push(
              theme.fg(
                'muted',
                agentFilter ? `  No ${role} match ${agentFilter}` : `  No ${role} configured.`,
              ),
            );
          }
          if (status) lines.push(theme.fg('dim', `  ${status}`));

          const agent = listedAgents[selectedAgent];
          if (agent) {
            lines.push(
              '',
              theme.fg(
                agent.disabled ? 'muted' : 'text',
                PermissionPanel.display(agent.description ?? 'No description'),
              ),
            );
            const summary: string[] = [
              agent.source === 'local' ? 'project' : agent.source,
              agent.mode,
            ];
            if (agent.variant) summary.push(`variant ${PermissionPanel.display(agent.variant)}`);
            if (agent.steps) summary.push(`${agent.steps} worker turns`);
            if (
              Object.keys(agent.providerOptions).length ||
              (agent.variant && !PI_THINKING_LEVELS.has(agent.variant))
            ) {
              summary.push(theme.fg('warning', 'Unsupported options'));
            }
            lines.push(theme.fg('dim', summary.join(' · ')));
          }
          if (diagnostics) lines.push(theme.fg('error', `Catalog diagnostics: ${diagnostics}`));
          if (confirmingDeleteAgent) {
            lines.push(
              theme.fg(
                'error',
                `Delete @${PermissionPanel.display(confirmingDeleteAgent)}? This removes its project file.`,
              ),
              dialogKeys(theme, [
                ['Enter', 'confirm'],
                ['Esc', 'cancel'],
              ]),
            );
          } else if (saving) {
            lines.push('', theme.fg('dim', 'Saving…'));
          } else if (filteringAgents) {
            lines.push(
              dialogKeys(theme, [
                ['Enter', 'apply'],
                ['Esc', 'clear filter'],
              ]),
            );
          } else {
            const keys: Array<[string, string]> = [];
            if (agent || diagnostics) keys.push(['D', agent ? 'details' : 'diagnostics']);
            if (tab === 'primary' && agent && !agent.disabled && isPrimaryAgent(agent))
              keys.push(['Enter', 'set primary']);
            keys.push(['/', 'filter'], ['Esc', agentFilter ? 'clear filter' : 'close']);
            lines.push(dialogKeys(theme, keys));
            if (agent && projectTrusted) {
              lines.push(
                dialogKeys(theme, [
                  ['Space', 'toggle enabled'],
                  ['E', 'edit'],
                  ...(deletableAgents.has(agent.name)
                    ? ([['X', 'delete']] as const)
                    : ([] as const)),
                  ...(disabledOverrides.project.has(agent.name)
                    ? ([['I', 'inherit global']] as const)
                    : ([] as const)),
                ]),
              );
            }
          }
          return pane(lines);
        };
        const handleAgentsInput = (data: string): void => {
          if (agentInspector) {
            if (matchesKey(data, 'escape')) agentInspector = undefined;
            else agentInspector.handleInput(data);
            tui.requestRender();
            return;
          }
          if (filteringAgents) {
            // While typing a query the letter keys spell it out instead of running
            // the actions they are bound to, so only these four keys are special.
            if (matchesKey(data, 'escape')) {
              filteringAgents = false;
              setAgentFilter('');
            } else if (matchesKey(data, 'return')) {
              filteringAgents = false;
            } else if (matchesKey(data, 'backspace')) {
              setAgentFilter(agentFilter.slice(0, -1));
            } else if (data >= ' ' && data <= '~') {
              setAgentFilter(agentFilter + data);
            }
            tui.requestRender();
            return;
          }
          const listedAgents = agentsForTab();
          const agent = listedAgents[selectedAgent];
          if (
            (matchesKey(data, 'd') || matchesKey(data, 'shift+d')) &&
            (agent || catalog.diagnostics.length)
          ) {
            const model = ctx.model ? `${ctx.model.provider}/${ctx.model.id}` : 'current model';
            agentInspector = new AgentInspector(theme, agent, catalog, model, PI_THINKING_LEVELS);
            tui.requestRender();
            return;
          }
          if (data === '/') {
            filteringAgents = true;
            tui.requestRender();
            return;
          }
          if (matchesKey(data, 'escape')) {
            if (agentFilter) {
              setAgentFilter('');
              tui.requestRender();
              return;
            }
            done(undefined);
            return;
          }
          if (matchesKey(data, 'up')) selectedAgent = Math.max(0, selectedAgent - 1);
          else if (matchesKey(data, 'down') && listedAgents.length > 0) {
            selectedAgent = Math.min(listedAgents.length - 1, selectedAgent + 1);
          } else if (data.toLowerCase() === 'x' && agent && !saving) {
            if (!projectTrusted || !canDeleteProjectAgent(ctx.cwd, agent)) {
              ctx.ui.notify('Only project agent files can be deleted here', 'warning');
              return;
            }
            confirmingDeleteAgent = agent.name;
            tui.requestRender();
            return;
          } else if (data.toLowerCase() === 'e' && agent && !saving) {
            if (!projectTrusted) {
              ctx.ui.notify('Agent editing requires a trusted project', 'warning');
              return;
            }
            runSaving('Could not edit agent', async () => {
              const document = prepareProjectAgentEditor(ctx.cwd, agent);
              const edited = await ctx.ui.editor(document.title, document.content);
              if (edited === undefined) return;
              await document.save(edited);
              await refreshAgentRuntime(agent.name);
              ctx.ui.notify(`Updated project agent ${agent.name}`, 'info');
            });
            return;
          } else if (data === ' ' && agent && !saving) {
            if (!projectTrusted) {
              ctx.ui.notify('Project settings require a trusted project', 'warning');
              return;
            }
            const disabled = !agent.disabled;
            runSaving('Could not update agent', async () => {
              await setAgentDisabledForScope(ctx.cwd, agent.name, disabled, 'project');
              await refreshAgentRuntime(agent.name);
              ctx.ui.notify(
                `${agent.name} ${disabled ? 'disabled' : 'enabled'} in project settings`,
                'info',
              );
            });
            return;
          } else if (data.toLowerCase() === 'i' && agent && !saving) {
            if (!projectTrusted) {
              ctx.ui.notify('Project settings require a trusted project', 'warning');
              return;
            }
            if (!disabledOverrides.project.has(agent.name)) return;
            runSaving('Could not update agent', async () => {
              await clearAgentDisabledForScope(ctx.cwd, agent.name, 'project');
              await refreshAgentRuntime(agent.name);
              ctx.ui.notify(`${agent.name} now inherits its global state`, 'info');
            });
            return;
          } else if (
            tab === 'primary' &&
            matchesKey(data, 'return') &&
            agent &&
            !agent.disabled &&
            isPrimaryAgent(agent)
          ) {
            void this.selectPrimaryAgent(agent.name, ctx)
              .then(() => tui.requestRender())
              .catch((error: unknown) =>
                ctx.ui.notify(`Could not select primary agent: ${formatError(error)}`, 'error'),
              );
            return;
          } else if (tab === 'primary' && matchesKey(data, 'return') && agent) {
            ctx.ui.notify(
              agent.disabled
                ? 'Enable this agent before setting it as primary'
                : 'This agent cannot be used as the primary agent',
              'warning',
            );
            return;
          } else return;
          tui.requestRender();
          return;
        };
        const renderSandboxTab = (frame: TabFrame, buildBody: () => string[]): string[] => {
          const { tabs, pane, paneHeight } = frame;
          const lines = [tabs, ''];
          if (!overview) {
            lines.push(theme.fg('muted', '  Sandbox settings are unavailable.'));
            lines.push('', dialogKeys(theme, [['Esc', 'close']]));
            return pane(lines);
          }
          const body = buildBody();
          const footerLines = (saving ? 2 : 0) + 1 + (confirmingEmptyShields ? 2 : 1);
          const availableContentRows =
            paneHeight === undefined ? undefined : Math.max(1, paneHeight - 3 - footerLines);
          const scrollable =
            availableContentRows !== undefined && body.length > availableContentRows;
          const footer: string[] = [];
          if (saving) footer.push('', theme.fg('dim', 'Saving…'));
          footer.push('');
          if (confirmingEmptyShields) {
            footer.push(
              theme.fg('warning', 'Run without shields? Landstrip still manages commands.'),
              dialogKeys(theme, [
                ['Enter', 'confirm'],
                ['Esc', 'cancel'],
              ]),
            );
          } else {
            footer.push(
              dialogKeys(theme, [
                ...(scrollable ? ([['↑ / ↓', 'scroll']] as const) : ([] as const)),
                ['Tab', 'next tab'],
                ['← / →', 'select shields'],
                ['Enter', `apply in ${overview.changeScope}`],
                ['R', 'refresh host and launch'],
                ['Esc', 'close'],
              ]),
            );
          }
          if (!scrollable) {
            scroll = 0;
            return pane([...lines, ...body, ...footer]);
          }
          const bodyRows = Math.max(1, availableContentRows - 1);
          const maxScroll = Math.max(0, body.length - bodyRows);
          scroll = Math.min(scroll, maxScroll);
          const shown = body.slice(scroll, scroll + bodyRows);
          return pane([
            ...lines,
            ...shown,
            theme.fg('dim', `${scroll + 1}–${scroll + shown.length} of ${body.length}`),
            ...footer,
          ]);
        };
        const item = (label: string, value: string): string =>
          `  ${theme.fg('dim', label.padEnd(20))} ${value}`;
        const shellReadLabel = (current: NonNullable<typeof overview>): string =>
          current.shields.length === 0
            ? 'Unrestricted'
            : current.shields[0] === 'appcontainer' || current.shields[0] === 'restricted-user'
              ? 'Policy (required)'
              : current.shellReadMode === 'host'
                ? 'Host-aligned'
                : 'Policy';
        let policy: PolicyInspector | undefined;
        const policyInspector = () => {
          if (!overview) return undefined;
          policy ??= new PolicyInspector(overview, shellReadLabel(overview));
          return policy;
        };
        let cachedTaskLog: { key: string; lines: string[] } | undefined;
        const renderTab: Record<LandstripTab, (frame: TabFrame) => string[]> = {
          overview: (frame) =>
            renderSandboxTab(frame, () => {
              if (!overview) return [];
              const { contentWidth } = frame;
              const status: { color: 'success' | 'warning'; label: string } = !overview.running
                ? { color: 'warning', label: 'Unavailable' }
                : overview.shields.length === 0
                  ? { color: 'warning', label: 'OFF' }
                  : { color: 'success', label: 'Shields selected' };
              const changePath =
                overview.changeScope === 'project' ? overview.paths.project : overview.paths.global;
              const valueWidth = Math.max(10, contentWidth - 23);
              const body = [
                `${theme.fg(status.color, '●')} ${theme.fg('text', status.label)}`,
                item('Shields', overview.shields.join(', ') || 'none'),
                item('Select shields', shieldChoices[shieldChoice]!.join(', ') || 'none'),
                item(
                  'Host readiness',
                  !readiness
                    ? 'Checking…'
                    : readiness.status === 'ready'
                      ? theme.fg('success', 'Ready')
                      : theme.fg(
                          'warning',
                          readiness.status === 'unavailable' ? 'Unavailable' : 'Check failed',
                        ),
                ),
                ...(readiness && readiness.status !== 'ready'
                  ? wrapTextWithAnsi(readiness.reason, Math.max(1, contentWidth - 2)).map(
                      (line) => `  ${line}`,
                    )
                  : []),
                item(
                  'Runtime',
                  overview.running
                    ? theme.fg('success', 'Running')
                    : theme.fg('dim', 'Not running'),
                ),
                item(
                  'Tasks',
                  `${tasks.filter((t) => t.state === 'running').length} running · ${tasks.length} total`,
                ),
                '',
                theme.fg('accent', 'Protection'),
                item('Network', overview.networkMode),
                item('Shell reads', shellReadLabel(overview)),
                item(
                  'Read rules',
                  `${overview.config.filesystem.denyRead.length + overview.config.filesystem.denyReadAlways.length + overview.config.filesystem.allowRead.length} · ${overview.readRuleScope}`,
                ),
                item(
                  'Write rules',
                  String(
                    overview.config.filesystem.allowWrite.length +
                      overview.config.filesystem.denyWrite.length +
                      overview.config.filesystem.denyWriteAlways.length,
                  ),
                ),
                item('Session grants', String(overview.sessionGrantCount)),
                '',
                theme.fg('accent', 'Launch'),
                ...(launch && 'error' in launch
                  ? wrapTextWithAnsi(
                      `Invalid launch: ${launch.error}`,
                      Math.max(1, contentWidth - 2),
                    ).map((line) => `  ${theme.fg('warning', line)}`)
                  : (launch?.rows.map(([label, value]) => item(label, value)) ?? [])),
                '',
                theme.fg('accent', 'Configuration'),
                item('Change scope', overview.changeScope === 'project' ? 'Project' : 'Global'),
                item('Change file', truncateToWidth(changePath, valueWidth)),
                item('Project file', truncateToWidth(overview.paths.project, valueWidth)),
                item('Global file', truncateToWidth(overview.paths.global, valueWidth)),
                item('Landstrip binary', truncateToWidth(readiness?.binary ?? '—', valueWidth)),
              ];
              if (overview.shields[0] === 'appcontainer') {
                body.push(item('AppContainer mode', overview.config.windows.appContainerMode));
              }
              return body;
            }),
          policy: ({ tabs, pane, contentWidth, paneHeight }) => {
            const inspector = policyInspector();
            if (!inspector) return pane([tabs, '', 'Sandbox settings are unavailable.']);
            const height = paneHeight === undefined ? INSPECTOR_BODY_LINES : paneHeight - 2;
            return pane([tabs, ...inspector.render(theme, contentWidth, height)]);
          },
          settings: (frame) => {
            const { tabs, pane, contentWidth } = frame;
            const lines = [tabs, '', ...buildSettingsList(tui, theme, done).render(contentWidth)];
            if (saving) lines.push('', theme.fg('dim', 'Saving…'));
            return pane(lines);
          },
          primary: renderAgentsTab,
          subagent: renderAgentsTab,
          tasks: (frame) => {
            const { tabs, pane, contentWidth, paneHeight } = frame;
            const filtering = taskFilter.focused || !!taskFilter.getValue();
            let running = 0;
            let queued = 0;
            for (const { state } of tasks) {
              if (state === 'running') running++;
              else if (state === 'queued') queued++;
            }
            const finished = tasks.length - running - queued;
            const summary = filtering
              ? `${tasks.length} of ${this.tasks.size}`
              : `${running} running · ${queued} queued · ${finished} finished`;
            const selection = selectedTaskIds.size ? ` · ${selectedTaskIds.size} selected` : '';
            const listLines = [theme.fg('dim', summary + selection)];
            if (taskFilter.focused) listLines.push(...taskFilter.render(Math.max(4, contentWidth)));
            else if (filtering) listLines.push(theme.fg('accent', `/ ${taskFilter.getValue()}`));
            taskRows =
              paneHeight === undefined
                ? TASK_LIST_ROWS
                : Math.max(1, paneHeight - TASK_TAB_CHROME_ROWS - (filtering ? 1 : 0));
            if (!tasks.length) {
              listLines.push(
                filtering ? 'No matching tasks.' : 'No task sessions in this session.',
              );
            } else {
              const { shown, start, status } = listWindow(tasks, selectedTask, taskRows);
              for (const [offset, task] of shown.entries()) {
                const index = start + offset;
                const cursor = index === selectedTask ? theme.fg('accent', '›') : ' ';
                const selected = selectedTaskIds.has(task.id) ? theme.fg('accent', '✓') : ' ';
                const indent = '  '.repeat(Math.max(0, task.depth - 1));
                const tag = task.kind === 'command' ? '$ bash' : `@${task.agent}`;
                const modeBadge = theme.fg(
                  task.background ? 'accent' : 'muted',
                  task.background ? '[bg]' : '[fg]',
                );
                const progress = taskProgress(task);
                const progressSuffix =
                  progress.length > 0 ? ` ${theme.fg('dim', `· ${progress.join(' · ')}`)}` : '';
                const row = `${cursor} ${selected} ${indent}${taskState(theme, task.state)} ${modeBadge} ${theme.fg('accent', tag)} ${theme.fg('text', task.description)}${progressSuffix} ${theme.fg('dim', task.id.slice(0, 8))}`;
                listLines.push(index === selectedTask ? theme.bg('userMessageBg', row) : row);
              }
              if (status) {
                const navigation = '  ·  PgUp / PgDn page  ·  Home / End jump';
                const showKeys =
                  !taskFilter.focused &&
                  !pendingTaskAction &&
                  status.length + navigation.length <= contentWidth;
                listLines.push(theme.fg('dim', showKeys ? status + navigation : status));
              }
            }
            if (pendingTaskAction) {
              const count = pendingTaskAction.taskIds.length;
              const actionLabel = pendingTaskAction.type === 'cancel' ? 'Cancel' : 'Delete';
              const label =
                count === 1
                  ? `${actionLabel} ${pendingTaskAction.taskIds[0]?.slice(0, 8) ?? 'task'}?`
                  : `${actionLabel} ${count} tasks?`;
              listLines.push(
                `${theme.fg('warning', label)} ${dialogKeys(theme, [
                  ['Enter', 'confirm'],
                  ['Esc', 'cancel'],
                ])}`,
              );
            } else if (taskFilter.focused) {
              listLines.push(
                dialogKeys(theme, [
                  ['Enter', 'apply'],
                  ['Esc', 'clear filter'],
                ]),
              );
            } else {
              const task = tasks[selectedTask];
              const keys: Array<[string, string]> = [['/', 'filter']];
              if (task) keys.push(['Enter', 'inspect'], ['Space', 'select']);
              keys.push(['Esc', filtering ? 'clear filter' : 'close']);
              listLines.push(dialogKeys(theme, keys));
              if (task) {
                const actions: Array<[string, string]> = [];
                if (isActive(task) && task.kind !== 'command') actions.push(['S', 'steer']);
                if (taskTargets().some(isActive)) actions.push(['C', 'cancel']);
                if (finished) actions.push(['R', 'clear finished']);
                actions.push(['X', 'delete']);
                listLines.push(dialogKeys(theme, actions));
              }
            }
            return pane([tabs, ...listLines]);
          },
          log: (frame) => {
            const { tabs, pane, contentWidth, paneHeight } = frame;
            const task = logTaskId ? this.tasks.get(logTaskId) : undefined;
            if (!task) {
              cachedTaskLog = undefined;
              logSearch = undefined;
              return pane([tabs, '', 'No task selected. Esc returns to Tasks.']);
            }
            const search = logSearch;
            const usage = formatTaskUsage(task.usage);
            const baseChrome = 7 + (usage ? 1 : 0);
            const rawBodyLines =
              paneHeight === undefined
                ? INSPECTOR_BODY_LINES
                : Math.max(1, paneHeight - baseChrome);
            const tailRows = follow && !search ? rawBodyLines + 2 : undefined;
            const transcriptKey = taskLogCacheKey(task);
            const logKey = `${transcriptKey}:${contentWidth}:${tailRows ?? 'all'}`;
            // Release old history before loading a new transcript or search index.
            if (search || cachedTaskLog?.key !== logKey) cachedTaskLog = undefined;
            let transcript: readonly string[];
            if (search) {
              transcript = search.update(transcriptKey, contentWidth, () => taskTranscript(task));
            } else {
              cachedTaskLog ??= {
                key: logKey,
                lines: renderFormattedTaskLog(task, contentWidth, theme, tailRows),
              };
              transcript = cachedTaskLog.lines;
            }
            const bodyLines =
              paneHeight !== undefined && transcript.length > rawBodyLines
                ? Math.max(1, rawBodyLines - 1)
                : rawBodyLines;
            const maxScroll = Math.max(0, transcript.length - bodyLines);
            lastMaxScroll = maxScroll;
            logPageSize = bodyLines;
            if (scrollFromEnd !== undefined) {
              scroll = Math.max(0, maxScroll - scrollFromEnd);
              scrollFromEnd = undefined;
            }
            if (search) scroll = search.position(scroll, bodyLines);
            scroll = follow ? maxScroll : Math.min(scroll, maxScroll);
            const shown = transcript.slice(scroll, scroll + bodyLines);
            if (search) {
              for (let i = 0; i < shown.length; i++) shown[i] = search.highlight(theme, scroll + i);
            }
            const duration = taskDuration(task);
            const metrics = [
              task.id,
              task.background ? 'background' : 'foreground',
              task.toolCalls === undefined
                ? undefined
                : `${task.toolCalls} tool call${task.toolCalls === 1 ? '' : 's'}`,
              duration,
            ].filter(Boolean);
            const followLabel = search ? 'paused' : follow ? 'on' : 'off';
            const tag = task.kind === 'command' ? '$ bash' : `@${task.agent}`;
            const modeBadge = theme.fg(
              task.background ? 'accent' : 'muted',
              task.background ? '[bg]' : '[fg]',
            );
            const lines = [
              tabs,
              '',
              `${theme.fg('accent', theme.bold(tag))} ${modeBadge} ${theme.fg('text', task.description)}`,
              `${taskState(theme, task.state)} ${theme.fg(follow ? 'accent' : 'muted', `Follow: ${followLabel}`)} · ${theme.fg('dim', metrics.join(' · '))}`,
              ...(usage ? [theme.fg('dim', usage)] : []),
              search ? search.prompt(theme, contentWidth) : '',
              ...shown,
            ];
            const headerAndBodyTarget = (usage ? 6 : 5) + bodyLines;
            while (lines.length < headerAndBodyTarget) lines.push('');
            if (transcript.length > bodyLines) {
              lines.push(
                theme.fg(
                  'dim',
                  tailRows
                    ? 'Latest output · ↑ scroll back'
                    : `${scroll + 1}–${scroll + shown.length} of ${transcript.length}`,
                ),
              );
            }
            if (steering) {
              const input =
                steering.render(Math.max(2, contentWidth - visibleWidth('Steer ')))[0] ?? '';
              lines.push(`${theme.fg('accent', 'Steer')} ${input.replace(/^>/, '›')}`);
            } else if (search) {
              lines.push(
                dialogKeys(
                  theme,
                  search.input.focused
                    ? [
                        ['Enter', 'apply'],
                        ['Esc', 'clear'],
                      ]
                    : [
                        ['n', 'next'],
                        ['Shift+N', 'previous'],
                        ['/', 'edit'],
                        ['Esc', 'clear'],
                      ],
                ),
              );
            } else {
              const keys: Array<[string, string]> = [['/', 'search']];
              if (isActive(task)) {
                if (task.kind !== 'command') keys.push(['Enter', 'steer']);
                keys.push(['C', 'cancel']);
              }
              keys.push(['F', 'follow'], ['Esc', 'tasks']);
              lines.push(dialogKeys(theme, keys));
            }
            return pane(lines.map((line) => truncateToWidth(line, contentWidth)));
          },
          help: (frame) => {
            const { tabs, pane, contentWidth, pad } = frame;
            const helpRows = viewScope === 'sandbox' ? SANDBOX_HELP_ROWS : AGENTS_HELP_ROWS;
            const shortcutWidth = Math.max(
              visibleWidth('Shortcut'),
              ...helpRows.map(([shortcut]) => visibleWidth(shortcut)),
            );
            const descriptionWidth = Math.max(1, contentWidth - shortcutWidth - 4);
            const lines = [
              tabs,
              '',
              theme.fg('dim', `  ${pad('Shortcut', shortcutWidth)}  Description`),
              ...helpRows.map(
                ([shortcut, description]) =>
                  `  ${theme.fg('accent', pad(shortcut, shortcutWidth))}  ${theme.fg(
                    'text',
                    truncateToWidth(description, descriptionWidth),
                  )}`,
              ),
            ];
            return pane(lines);
          },
        };
        const handleSandboxTabInput = (data: string): void => {
          if (saving) return;
          if (confirmingEmptyShields) {
            if (matchesKey(data, 'escape')) {
              confirmingEmptyShields = false;
              tui.requestRender();
              return;
            }
            if (!matchesKey(data, 'return')) return;
          }
          if (matchesKey(data, 'escape')) {
            finish();
            return;
          }
          if (data.toLowerCase() === 'r') {
            refreshReadiness();
            tui.requestRender();
            return;
          }
          if (matchesKey(data, 'left') || matchesKey(data, 'right')) {
            const step = matchesKey(data, 'left') ? -1 : 1;
            shieldChoice = (shieldChoice + step + shieldChoices.length) % shieldChoices.length;
            tui.requestRender();
            return;
          }
          if (matchesKey(data, 'up')) {
            scroll = Math.max(0, scroll - 1);
            tui.requestRender();
            return;
          }
          if (matchesKey(data, 'down')) {
            scroll += 1;
            tui.requestRender();
            return;
          }
          if (matchesKey(data, 'pageUp')) {
            scroll = Math.max(0, scroll - INSPECTOR_BODY_LINES);
            tui.requestRender();
            return;
          }
          if (matchesKey(data, 'pageDown')) {
            scroll += INSPECTOR_BODY_LINES;
            tui.requestRender();
            return;
          }
          if (matchesKey(data, 'home')) {
            scroll = 0;
            tui.requestRender();
            return;
          }
          if (matchesKey(data, 'end')) {
            scroll = Number.MAX_SAFE_INTEGER;
            tui.requestRender();
            return;
          }
          if (!matchesKey(data, 'return')) return;
          const callbacks = this.integration.sandboxCallbacks;
          const current = overview;
          if (!callbacks || !current) {
            ctx.ui.notify('Sandbox settings are unavailable', 'warning');
            return;
          }
          const shields = shieldChoices[shieldChoice]!;
          if (shields.length === 0 && !confirmingEmptyShields) {
            confirmingEmptyShields = true;
            tui.requestRender();
            return;
          }
          confirmingEmptyShields = false;
          saving = true;
          tui.requestRender();
          void callbacks
            .setShields(ctx, shields, current.changeScope)
            .then(() => {
              overview = callbacks.overview(ctx.cwd, projectTrusted);
              policy = undefined;
              refreshReadiness();
              ctx.ui.notify(
                `Shields: ${shields.join(', ') || 'none'} (${current.changeScope} config)`,
                'info',
              );
            })
            .catch((error: unknown) =>
              ctx.ui.notify(`Could not update config: ${formatError(error)}`, 'error'),
            )
            .finally(() => {
              saving = false;
              tui.requestRender();
            });
        };
        const handleTabInput: Record<LandstripTab, (data: string) => void> = {
          overview: handleSandboxTabInput,
          policy: (data) => {
            const inspector = policyInspector();
            if (inspector) inspector.handleInput(data, finish);
            else if (matchesKey(data, 'escape')) finish();
            tui.requestRender();
          },
          settings: (data) => {
            // Refuse activation up front so an untrusted project never opens an editor
            // whose result would only be rejected on save.
            if (!projectTrusted && (matchesKey(data, 'return') || data === ' ')) {
              ctx.ui.notify('Project settings require a trusted project', 'warning');
              return;
            }
            buildSettingsList(tui, theme, done).handleInput(data);
            tui.requestRender();
            return;
          },
          primary: handleAgentsInput,
          subagent: handleAgentsInput,
          tasks: (data) => {
            if (pendingTaskAction) {
              if (matchesKey(data, 'return')) {
                const action = pendingTaskAction;
                pendingTaskAction = undefined;
                refreshTasks();
                const eligible =
                  action.type === 'clear' ? tasks.filter((task) => !isActive(task)) : tasks;
                const matching = new Set(eligible.map((task) => task.id));
                if (action.taskIds.some((id) => !matching.has(id))) {
                  ctx.ui.notify(
                    'Task list changed. Review the matching tasks and try again.',
                    'warning',
                  );
                  tui.requestRender();
                  return;
                }
                if (action.type === 'cancel') {
                  if (!canCancel(action.taskIds)) {
                    tui.requestRender();
                    return;
                  }
                  void this.cancelTasks(action.taskIds, ctx).then((cancelled) => {
                    if (cancelled > 0) {
                      ctx.ui.notify(
                        `Cancelled ${cancelled} task${cancelled === 1 ? '' : 's'}`,
                        'info',
                      );
                    }
                    refreshTasks();
                    tui.requestRender();
                  });
                  return;
                }
                void this.deleteTasks(action.taskIds, ctx)
                  .then((deleted) => {
                    for (const taskId of action.taskIds) selectedTaskIds.delete(taskId);
                    refreshTasks();
                    if (deleted > 0) {
                      ctx.ui.notify(
                        `Deleted ${deleted} task session${deleted === 1 ? '' : 's'}`,
                        'info',
                      );
                    }
                    tui.requestRender();
                  })
                  .catch((error) => ctx.ui.notify(formatError(error), 'error'));
                return;
              }
              if (matchesKey(data, 'escape')) {
                pendingTaskAction = undefined;
                tui.requestRender();
              }
              return;
            }
            if (taskFilter.focused) {
              taskFilter.handleInput(data);
              refreshTasks();
            } else if (data === '/') {
              taskFilter.focused = true;
            } else if (matchesKey(data, 'escape')) {
              if (!taskFilter.getValue()) return finish();
              taskFilter.setValue('');
              refreshTasks();
            } else if (matchesKey(data, 'home')) selectedTask = 0;
            else if (matchesKey(data, 'end')) selectedTask = Math.max(0, tasks.length - 1);
            else if (matchesKey(data, 'up') || matchesKey(data, 'pageUp')) {
              selectedTask = Math.max(0, selectedTask - (matchesKey(data, 'up') ? 1 : taskRows));
            } else if (tasks.length && (matchesKey(data, 'down') || matchesKey(data, 'pageDown'))) {
              selectedTask = Math.min(
                tasks.length - 1,
                selectedTask + (matchesKey(data, 'down') ? 1 : taskRows),
              );
            } else if (data === ' ') {
              const task = tasks[selectedTask];
              if (!task) return;
              if (!selectedTaskIds.delete(task.id)) selectedTaskIds.add(task.id);
            } else if (data.toLowerCase() === 'c') {
              const cancellable = taskTargets().filter(isActive);
              if (cancellable.length === 0) {
                ctx.ui.notify('No running or queued tasks selected to cancel', 'warning');
                return;
              }
              const taskIds = cancellable.map((task) => task.id);
              if (!canCancel(taskIds)) return;
              pendingTaskAction = { type: 'cancel', taskIds };
            } else if (data.toLowerCase() === 's') {
              const task = tasks[selectedTask];
              if (!task || !isActive(task) || task.kind === 'command') {
                ctx.ui.notify('Select a running or queued subagent to steer', 'warning');
                return;
              }
              openLog();
              startSteering(task);
            } else if (data.toLowerCase() === 'r') {
              const finished = tasks.filter((task) => !isActive(task));
              if (finished.length === 0) {
                ctx.ui.notify('No finished tasks to clear', 'warning');
                return;
              }
              pendingTaskAction = {
                type: 'clear',
                taskIds: finished.map((task) => task.id),
              };
            } else if (data.toLowerCase() === 'x') {
              const targets = taskTargets();
              if (targets.length === 0) return;
              pendingTaskAction = {
                type: 'delete',
                taskIds: targets.map((task) => task.id),
              };
            } else if (matchesKey(data, 'return') && tasks.length > 0) {
              openLog();
            } else return;
            tui.requestRender();
            return;
          },
          log: (data) => {
            const task = logTaskId ? this.tasks.get(logTaskId) : undefined;
            if (logSearch?.input.focused) {
              logSearch.input.handleInput(data);
            } else if (logSearch && matchesKey(data, 'escape')) {
              clearLogSearch();
            } else if (matchesKey(data, 'escape')) {
              tab = 'tasks';
              follow = false;
              scroll = 0;
            } else if (!task) return;
            else if (matchesKey(data, '/')) {
              logSearch ??= new LogSearch(follow, scroll, clearLogSearch);
              logSearch.input.focused = true;
              follow = false;
            } else if (logSearch && matchesKey(data, 'n')) {
              logSearch.move(1);
            } else if (logSearch && matchesKey(data, 'shift+n')) {
              logSearch.move(-1);
            } else if (data.toLowerCase() === 'c' && isActive(task)) {
              refreshTasks();
              if (!canCancel([task.id])) return;
              void this.cancelTasks([task.id], ctx).then((count) => {
                if (count > 0) {
                  ctx.ui.notify(`Cancelled task ${task.id.slice(0, 8)}`, 'info');
                }
                refreshTasks();
                tui.requestRender();
              });
              return;
            } else if (matchesKey(data, 'return') && isActive(task) && task.kind !== 'command') {
              startSteering(task);
            } else if (data.toLowerCase() === 'f') {
              follow = !!logSearch || !follow;
              if (!follow) scrollFromEnd = 0;
              logSearch = undefined;
            } else if (matchesKey(data, 'up') || matchesKey(data, 'pageUp')) {
              const step = matchesKey(data, 'up') ? 1 : logPageSize;
              if (follow) scrollFromEnd = step;
              else scroll = Math.max(0, scroll - step);
              follow = false;
            } else if (matchesKey(data, 'down') || matchesKey(data, 'pageDown')) {
              if (!follow) {
                scroll += matchesKey(data, 'down') ? 1 : logPageSize;
                if (!logSearch && scroll >= lastMaxScroll) follow = true;
              }
            } else if (matchesKey(data, 'home')) {
              follow = false;
              scroll = 0;
            } else if (matchesKey(data, 'end')) {
              follow = !logSearch;
              scroll = Number.MAX_SAFE_INTEGER;
            } else if (matchesKey(data, 'backspace')) {
              logSearch = undefined;
              if (task.parentTaskId && this.tasks.has(task.parentTaskId)) {
                logTaskId = task.parentTaskId;
                const parentIndex = tasks.findIndex((candidate) => candidate.id === logTaskId);
                if (parentIndex >= 0) selectedTask = parentIndex;
                follow = true;
              } else {
                tab = 'tasks';
                follow = false;
              }
              scroll = 0;
            } else return;
            tui.requestRender();
          },
          help: (data) => {
            if (matchesKey(data, 'escape')) finish();
            return;
          },
        };
        return {
          render: (width: number) => {
            const contentWidth = Math.max(1, width - PANEL_INSET);
            const terminalRows = (tui as Partial<TUI>).terminal?.rows;
            const paneHeight = terminalRows
              ? Math.max(1, Math.floor(terminalRows * OVERLAY_HEIGHT_RATIO))
              : undefined;
            const pane = (lines: string[]) => {
              const label = theme.bold(title);
              const brand = theme.fg('muted', 'Landstrip');
              const gap = contentWidth - visibleWidth(label) - visibleWidth(brand);
              const heading = gap > 1 ? label + ' '.repeat(gap) + brand : label;
              const rows = [panelRow(theme, width, heading, true, 'accent')];
              for (const line of lines) {
                if (rows.length === paneHeight) break;
                rows.push(panelRow(theme, width, line, false, 'accent'));
              }
              return rows;
            };
            const pad = (value: string, cellWidth: number): string => {
              const clipped = truncateToWidth(value, cellWidth);
              return `${clipped}${' '.repeat(Math.max(0, cellWidth - visibleWidth(clipped)))}`;
            };
            refreshTasks();
            if (tab !== 'log') cachedTaskLog = undefined;
            const tabs = agentDialog
              ? ''
              : dialogTabs(
                  theme,
                  TAB_ORDER.map((key) => TAB_LABELS[key]),
                  TAB_LABELS[tab],
                );
            return renderTab[tab]({ contentWidth, paneHeight, tabs, pane, pad });
          },
          handleInput: (data: string) => {
            if (saving) return;
            if (confirmingDeleteAgent !== undefined) {
              if (matchesKey(data, 'escape')) {
                confirmingDeleteAgent = undefined;
                tui.requestRender();
                return;
              }
              if (matchesKey(data, 'return')) {
                const name = confirmingDeleteAgent;
                const agent = agents.find((candidate) => candidate.name === name);
                confirmingDeleteAgent = undefined;
                if (!agent) {
                  tui.requestRender();
                  return;
                }
                runSaving('Could not delete agent', async () => {
                  const deleted = await deleteProjectAgent(ctx.cwd, agent);
                  if (!deleted) return;
                  await refreshAgentRuntime(name);
                  ctx.ui.notify(`Deleted project agent ${name}`, 'info');
                });
                return;
              }
              return;
            }
            if (steering) {
              steering.handleInput(data);
              tui.requestRender();
              return;
            }
            if (matchesKey(data, 'tab')) {
              if (agentDialog) return;
              const selectedName =
                tab === 'primary' || tab === 'subagent'
                  ? agentsForTab()[selectedAgent]?.name
                  : undefined;
              const nextIndex = (TAB_ORDER.indexOf(tab) + 1) % TAB_ORDER.length;
              tab = TAB_ORDER[nextIndex]!;
              if (tab === 'overview') refreshReadiness();
              if (tab === 'primary' || tab === 'subagent') {
                const listedAgents = agentsForTab();
                const preferredName =
                  selectedName ?? (tab === 'primary' ? this.primaryAgent?.name : undefined);
                const nextSelected = preferredName
                  ? listedAgents.findIndex((agent) => agent.name === preferredName)
                  : 0;
                selectedAgent = Math.max(
                  0,
                  Math.min(nextSelected < 0 ? 0 : nextSelected, listedAgents.length - 1),
                );
              }
              agentInspector = undefined;
              filteringAgents = false;
              taskFilter.focused = false;
              logSearch = undefined;
              if (tab === 'log') openLog();
              else {
                follow = false;
                scroll = 0;
              }
              confirmingDeleteAgent = undefined;
              pendingTaskAction = undefined;
              confirmingEmptyShields = false;
              settingsList = undefined;
              steering = undefined;
              reloadAgents();
              tui.requestRender();
              return;
            }

            handleTabInput[tab](data);
          },
          invalidate() {
            cachedTaskLog = undefined;
          },
          dispose() {
            disposed = true;
            probe?.abort();
            unsubscribe();
          },
        };
      },
      {
        overlay: true,
        overlayOptions: { anchor: 'center', width: 112, maxHeight: '70%' },
      },
    );
  }

  async selectPrimaryAgent(name: string, ctx: ExtensionContext): Promise<boolean> {
    const catalog = this.getAgentCatalog(ctx);
    for (const diagnostic of catalog.diagnostics) ctx.ui.notify(diagnostic, 'warning');
    if (catalog.diagnostics.length > 0) return false;
    const agent = availableAgents(catalog).find(
      (candidate) => candidate.name === name && isPrimaryAgent(candidate),
    );
    if (!agent) {
      ctx.ui.notify(`Unknown primary agent: ${name}`, 'error');
      return false;
    }
    return this.activatePrimaryAgent(agent, catalog, ctx, true);
  }

  private async cyclePrimaryAgent(ctx: ExtensionContext): Promise<void> {
    if (!ctx.isIdle()) {
      ctx.ui.notify('Cannot switch primary agents while an agent run is active', 'warning');
      return;
    }
    if (this.primaryAgentSwitching) {
      ctx.ui.notify('Primary agent selection is already in progress', 'warning');
      return;
    }

    const catalog = this.getAgentCatalog(ctx);
    for (const diagnostic of catalog.diagnostics) ctx.ui.notify(diagnostic, 'warning');
    if (catalog.diagnostics.length > 0) return;

    const agents = availableAgents(catalog).filter(isPrimaryAgent);
    if (agents.length === 0) {
      ctx.ui.notify('No primary agents are available', 'warning');
      return;
    }
    if (agents.length === 1 && agents[0]?.name === this.primaryAgent?.name) {
      ctx.ui.notify(`Only one primary agent is available: ${agents[0].name}`, 'info');
      return;
    }

    const currentIndex = agents.findIndex((agent) => agent.name === this.primaryAgent?.name);
    const nextAgent = agents[(currentIndex + 1) % agents.length]!;
    this.primaryAgentSwitching = true;
    try {
      await this.activatePrimaryAgent(nextAgent, catalog, ctx, true);
    } finally {
      this.primaryAgentSwitching = false;
    }
  }

  createTasksTool(
    boundCtx?: ExtensionContext,
  ): ToolDefinition<
    typeof TasksToolSchema,
    TaskDetails | { count?: number; taskId?: string; cancelled?: boolean }
  > {
    return {
      name: 'tasks',
      label: 'Tasks',
      description:
        'Inspect, list, steer, and cancel background tasks and subagents managed by Landstrip. Point-in-time management only, not a waiting primitive; background tasks automatically notify and trigger a follow-up turn when done.',
      promptSnippet:
        'Inspect, list, steer, or cancel background tasks and subagents without polling',
      promptGuidelines: [
        'Use tasks for point-in-time inspection, steering, or cancellation, not as a waiting primitive.',
        'Do not poll tasks with list or inspect while waiting for a background task to finish; completion automatically triggers a follow-up turn.',
      ],
      parameters: TasksToolSchema,
      executionMode: 'parallel',
      renderCall: (input, theme) => {
        const action = input.action ?? 'list';
        const target = input.task_id ? ` ${input.task_id.slice(0, 8)}` : '';
        return new Text(
          `${theme.fg('toolTitle', theme.bold('Tasks'))} ${theme.fg('accent', action)}${theme.fg('dim', target)}`,
          0,
          0,
        );
      },
      execute: async (_toolCallId, input, _signal, _onUpdate, callCtx) => {
        const ctx = boundCtx ?? callCtx;
        if (!ctx) throw new Error('Task context is unavailable');
        const action = input.action;
        const resolveSingleTask = (actionName: string): TaskRecord => {
          if (!input.task_id) throw new Error(`task_id is required for ${actionName} action`);
          const exact = this.tasks.get(input.task_id);
          if (exact) return exact;
          const matched = matchingTasksById(this.tasks.values(), input.task_id);
          const [task] = matched;
          if (!task) throw new Error(`No task found matching prefix "${input.task_id}"`);
          if (matched.length > 1)
            throw new Error(`Task ID prefix "${input.task_id}" matches ${matched.length} tasks`);
          return task;
        };
        const formatInspectResult = (task: TaskRecord) => {
          const details = taskDetails(task);
          const outputText = taskTranscript(task, {
            lines: Math.max(1, Math.min(500, input.lines ?? 100)),
            offset: input.offset,
          });
          const modeLabel = details.background ? 'background' : 'foreground';
          const activeGuidance =
            details.background && isActive(details)
              ? '\nNext action: task is still active; do not poll inspect in a loop—end this turn and wait for the automatic completion follow-up turn.'
              : '';
          const worktreeLine =
            task.kind !== 'command' && task.worktreePath ? `\nWorktree: ${task.worktreePath}` : '';
          const header =
            task.kind === 'command'
              ? `$ bash ${task.command}\nMode: ${modeLabel}\nCWD: ${task.cwd}\nState: ${details.state}\nDuration: ${taskDuration(details) ?? 'unknown'}\nExit code: ${details.exitCode ?? 'none'}${activeGuidance}`
              : `@${task.agent}: ${task.description}\nMode: ${modeLabel}${worktreeLine}\nState: ${details.state}\nDuration: ${taskDuration(details) ?? 'unknown'}\nTool calls: ${task.toolCalls ?? 0}${activeGuidance}`;
          return {
            content: [
              { type: 'text' as const, text: `${header}\n\nRecent Output:\n${outputText}` },
            ],
            details,
          };
        };
        if (action === 'list') {
          const modeFilter = input.mode ?? 'all';
          const list = [];
          for (const task of this.tasks.values()) {
            if (modeFilter === 'background' && !task.background) continue;
            if (modeFilter === 'foreground' && task.background) continue;
            if (input.state && task.state !== input.state) continue;
            list.push({
              id: task.id,
              kind: task.kind ?? 'subagent',
              mode: task.background ? 'background' : 'foreground',
              background: Boolean(task.background),
              agent: task.agent,
              state: task.state,
              command: task.kind === 'command' ? task.command : undefined,
              description: task.description,
              toolCalls: task.toolCalls ?? 0,
              duration: taskDuration(task),
              exitCode: task.kind === 'command' ? task.exitCode : undefined,
            });
          }
          return {
            content: [{ type: 'text', text: JSON.stringify(list, null, 2) }],
            details: { count: list.length },
          };
        }
        if (action === 'inspect') {
          const task = resolveSingleTask('inspect');
          return formatInspectResult(task);
        }
        if (action === 'steer') {
          const task = resolveSingleTask('steer');
          const message = input.message?.trim();
          if (!message) throw new Error('message is required for steer action');
          if (task.kind === 'command') throw new Error('Cannot steer a shell command task');
          if (!isActive(task)) {
            throw new Error(`Task ${task.id.slice(0, 8)} is no longer active (${task.state})`);
          }
          await this.steerTask(task, message, `Task ${task.id.slice(0, 8)} is no longer active`);
          return {
            content: [
              {
                type: 'text',
                text: `Steered task ${task.id.slice(0, 8)} (@${task.agent})`,
              },
            ],
            details: taskDetails(task),
          };
        }
        if (action === 'cancel') {
          const task = resolveSingleTask('cancel');
          const count = await this.cancelTasks([task.id], ctx);
          return {
            content: [
              {
                type: 'text',
                text: count
                  ? `Cancelled ${count} task${count === 1 ? '' : 's'} in ${task.id.slice(0, 8)}'s task tree`
                  : `No active tasks to cancel for ${task.id.slice(0, 8)}`,
              },
            ],
            details: { taskId: task.id, cancelled: count > 0 },
          };
        }
        throw new Error(`Unknown action: ${action}`);
      },
      renderResult: (result, options, theme, context) => {
        const expanded = context?.expanded ?? options?.expanded ?? false;
        const text =
          result.content.find(
            (item): item is { type: 'text'; text: string } => item.type === 'text',
          )?.text ?? '';
        const details = result.details;
        if (details && 'state' in details && 'taskId' in details) {
          const marker = '\n\nRecent Output:\n';
          const markerIndex = text.indexOf(marker);
          const modeBadge = theme.fg(
            details.background ? 'accent' : 'muted',
            details.background ? '[bg]' : '[fg]',
          );
          const tag = details.kind === 'command' ? '$ bash' : `@${details.agent}`;
          const desc = details.description
            ? `${theme.fg('muted', ' — ')}${theme.fg('text', details.description)}`
            : '';
          const headerLines = [
            `${taskState(theme, details.state)} ${modeBadge} ${theme.fg('accent', theme.bold(tag))}${desc}`,
          ];
          appendTaskMetrics(headerLines, theme, details);

          if (markerIndex !== -1) {
            const recentOutput = text.slice(markerIndex + marker.length);
            const bodyKind =
              details.kind === 'command'
                ? details.state === 'error'
                  ? 'error'
                  : 'plain'
                : details.state === 'error' && !recentOutput.includes('\n')
                  ? 'error'
                  : 'markdown';
            return upsertSubagentReportComponent(context?.lastComponent, {
              headerLines,
              body: recentOutput,
              bodyKind,
              expanded,
              previewLines: 5,
              expandHint: formatExpandHint(context),
              footerLines: [theme.fg('dim', `↳ /agents ${details.taskId.slice(0, 8)} to inspect`)],
              theme,
            });
          }
          return new Text(text || headerLines.join('\n'), 0, 0);
        }
        if (details && 'count' in details && typeof details.count === 'number') {
          const summary = theme.fg(
            'dim',
            `↳ ${details.count} task${details.count === 1 ? '' : 's'}`,
          );
          if (!expanded || details.count === 0) return new Text(summary, 0, 0);
          return upsertSubagentReportComponent(context?.lastComponent, {
            headerLines: [summary],
            body: text,
            bodyKind: 'plain',
            expanded: true,
            theme,
          });
        }
        return new Text(theme.fg('toolOutput', text), 0, 0);
      },
    };
  }

  private async steerTask(
    task: TaskRecord,
    message: string,
    inactiveMessage = 'Task is no longer active',
  ): Promise<void> {
    const worker = this.workers.get(task.id);
    const run = this.runs.get(task.id);
    if (!worker || !run || run.controller.signal.aborted) throw new Error(inactiveMessage);
    if (worker.phase === 'running') await worker.rpc.steer(message);
    else worker.pending.push({ type: 'steer', message });
  }

  async runBackgroundShellTask(
    params: { command: string; timeout?: number; background?: boolean; name?: string },
    ctx: ExtensionContext,
  ): Promise<{
    content: Array<{ type: 'text'; text: string }>;
    details: { taskId: string; state: 'running'; description: string; outputFile: string };
  }> {
    if (this.shuttingDown) throw new Error('Task runtime is shutting down');
    const { runSandboxedCommand } = this.integration;
    if (!runSandboxedCommand) throw new Error('Background shell integration is unavailable');
    const taskId = randomUUID();
    const sessionId = this.activeSessionId ?? ctx.sessionManager.getSessionId();
    const sessionDir = join(getAgentDir(), 'sessions', 'pi-landstrip', sessionId, taskId);
    mkdirSync(sessionDir, { recursive: true });
    const outputFile = join(sessionDir, 'output.txt');

    const label = params.name?.trim() || truncateToWidth(params.command.trim(), 60);

    const task: CommandTaskRecord = {
      version: 1,
      id: taskId,
      kind: 'command',
      agent: 'bash',
      command: params.command,
      description: label,
      cwd: ctx.cwd,
      parentSessionId: sessionId,
      parentSessionFile: ctx.sessionManager.getSessionFile(),
      depth: 1,
      state: 'running',
      startedAt: Date.now(),
      sessionDir,
      outputFile,
      background: true,
    };

    this.tasks.set(taskId, task);
    this.persist(task);
    this.notifyTaskUpdate();
    this.updateTaskWidget(ctx);

    const controller = new AbortController();
    // Register the run before the command integration can call back into the runtime.
    const runPromise = Promise.resolve().then(async () => {
      let writeError: Error | undefined;
      try {
        controller.signal.throwIfAborted();
        const fd = openSync(outputFile, 'wx+', 0o600);
        try {
          const writeOutput = (chunk: Buffer | string) => {
            if (writeError) return;
            try {
              writeFileSync(fd, chunk);
            } catch (error) {
              writeError = new Error(`Cannot write task output: ${formatError(error)}`, {
                cause: error,
              });
              controller.abort();
              return;
            }
            this.notifyTaskUpdate();
          };
          const result = await runSandboxedCommand.call(
            this.integration,
            params.command,
            ctx.cwd,
            {
              timeout: params.timeout,
              signal: controller.signal,
              promptOnBlock: ctx.hasUI,
              permissionPromptLabel: workerDialogTitle(task),
              onMonitorMessages: (messages) => writeOutput(`${messages}\n`),
              onData: writeOutput,
            },
            ctx,
          );
          if (writeError) throw writeError;
          task.exitCode = result.exitCode;
          if (task.state !== 'cancelled') {
            task.state = result.exitCode === 0 ? 'completed' : 'error';
            if (result.exitCode !== 0) {
              task.error = `Process exited with code ${result.exitCode}`;
            }
          }
          if (!this.shuttingDown && !task.delivered && task.state !== 'cancelled') {
            task.output = commandOutputPreview(fd, outputFile);
          }
        } finally {
          closeSync(fd);
        }
      } catch (err: unknown) {
        if (task.state !== 'cancelled') {
          task.state = 'error';
          task.error = formatError(writeError ?? err);
        }
      }
      task.finishedAt = Date.now();
      if (this.deleting.has(taskId)) return '';
      this.persist(task);

      const durationSec = taskDuration(task) ?? '';
      const status =
        task.state === 'cancelled' || task.state === 'completed' ? task.state : 'error';
      const exitMsg =
        status === 'error' && task.exitCode ? `failed (exit ${task.exitCode})` : status;
      this.recordCompletion(taskId, {
        status,
        text: `$ bash ${task.description} ${exitMsg} (${durationSec})`,
      });

      if (!this.shuttingDown && !task.delivered && task.state !== 'cancelled') {
        const commandOutput = task.output || task.error || '';
        const deliveryText = `Background command ${task.state === 'completed' ? 'completed' : 'failed'}: ${task.description}\n\n${renderTaskResult(task.id, task.state, commandOutput)}`;
        const delivered = await this.deliverBackground(task, deliveryText);
        if (delivered) {
          task.delivered = true;
          this.persist(task);
        }
        if (task.state === 'error') {
          ctx.ui.notify(`Background command failed: ${task.description}`, 'error');
        }
      }

      return '';
    });
    this.runs.set(taskId, { controller, result: runPromise });
    void runPromise
      .finally(() => {
        this.runs.delete(taskId);
        this.notifyTaskUpdate();
        this.updateTaskWidget(ctx);
      })
      .catch((error) => ctx.ui.notify(`Background command failed: ${formatError(error)}`, 'error'));

    return {
      content: [
        {
          type: 'text',
          text: [
            'Command launched in background.',
            `Task ID: ${taskId}`,
            `Output file: ${outputFile}`,
            BACKGROUND_LAUNCH_GUIDANCE,
            'Use /agents tasks to view live progress or cancel.',
          ].join('\n'),
        },
      ],
      details: {
        taskId,
        state: 'running',
        description: label,
        outputFile,
      },
    };
  }
  private createTaskTool(
    parentTask?: TaskRecord,
    callerRules?: PermissionRules,
    boundCtx?: ExtensionContext,
  ): ToolDefinition<typeof taskParameters, TaskDetails> {
    const cwd = boundCtx?.cwd ?? process.cwd();
    const catalog = this.loadCatalog(
      cwd,
      getAgentDir(),
      boundCtx ? isProjectTrusted(boundCtx) : false,
    );
    const agents = [...catalog.agents.values()].filter(
      (agent) =>
        !agent.disabled &&
        agentSupportsMode(agent, 'subagent') &&
        permissionDecision(callerRules ?? catalog.permissions, 'task', agent.name) !== 'deny',
    );
    const descriptions = agents
      .map((agent) => `${agent.name}: ${agent.description ?? 'No description'}`)
      .join('\n');
    return {
      name: 'task',
      label: 'Task',
      description:
        'Delegate a task to a Pi subagent process.' +
        (descriptions ? `\n\nAvailable subagents:\n${descriptions}` : ''),
      promptSnippet: 'Delegate a task to a sandboxed Pi subagent process',
      promptGuidelines: [
        'After launching a task with background: true, continue only independent work that does not wait on the subagent; otherwise end the current turn and wait for the automatic completion follow-up turn. Do not poll tasks to wait.',
      ],
      parameters: taskParameters,
      executionMode: 'parallel',
      renderCall: (input, theme) => {
        const mode = theme.fg(
          input.background ? 'accent' : 'muted',
          input.background ? ' [bg]' : ' [fg]',
        );
        const description = input.description?.trim() || '...';
        const agent = input.subagent_type?.trim() || '...';
        const title = theme.fg('toolTitle', theme.bold('Agent'));
        return new Text(
          `${title}${mode}${theme.fg('muted', ' — ')}${theme.fg('text', description)}\n` +
            theme.fg('dim', `  @${agent}`),
          0,
          0,
        );
      },
      execute: async (_toolCallId, input, signal, onUpdate, callCtx) => {
        const result = await this.execute(
          input,
          boundCtx ?? callCtx,
          signal,
          parentTask,
          callerRules,
          !input.background && onUpdate
            ? (text, task) =>
                onUpdate({ content: [{ type: 'text', text }], details: taskDetails(task) })
            : undefined,
        );
        return {
          content: [{ type: 'text', text: result.text }],
          details: taskDetails(result.task, result.state),
        };
      },
      renderResult: (result, options, theme, context) => {
        const expanded = context?.expanded ?? options?.expanded ?? false;
        const isPartial = context?.isPartial ?? options?.isPartial ?? false;
        const details = result.details;
        const fallback =
          result.content.find(
            (item): item is { type: 'text'; text: string } => item.type === 'text',
          )?.text ?? '(no output)';
        if (!details) {
          const parsed = parseTaskEnvelope(fallback);
          return upsertSubagentReportComponent(context?.lastComponent, {
            body: parsed ? parsed.body : fallback,
            bodyKind: parsed?.isError ? 'error' : parsed?.isCommand ? 'plain' : 'markdown',
            expanded,
            previewLines: 3,
            expandHint: formatExpandHint(context),
            theme,
          });
        }

        const modeBadge = theme.fg(
          details.background ? 'accent' : 'muted',
          details.background ? '[bg]' : '[fg]',
        );
        let statusLine = `${taskState(theme, details.state)} ${modeBadge}`;
        if (details.currentTool) statusLine += theme.fg('muted', `  → ${details.currentTool}`);
        if (details.retryAttempt)
          statusLine += theme.fg('warning', `  retry ${details.retryAttempt}`);
        const headerLines = [statusLine];

        appendTaskMetrics(headerLines, theme, details);

        let body = '';
        let bodyKind: 'markdown' | 'plain' | 'error' =
          details.kind === 'command' ? 'plain' : 'markdown';
        if (details.error) {
          body = details.error;
          bodyKind = 'error';
        } else if (details.output) {
          body = details.output;
        } else if (isPartial && fallback && !isStreamStatusPlaceholder(fallback)) {
          body = fallback;
        }

        return upsertSubagentReportComponent(context?.lastComponent, {
          headerLines,
          body,
          bodyKind,
          expanded,
          previewLines: 3,
          expandHint: formatExpandHint(context),
          footerLines: [theme.fg('dim', `↳ /agents ${details.taskId.slice(0, 8)} to inspect`)],
          theme,
        });
      },
    };
  }

  private async execute(
    input: TaskInput,
    ctx: ExtensionContext,
    signal: AbortSignal | undefined,
    parentTask: TaskRecord | undefined,
    callerRules: PermissionRules | undefined,
    update?: (text: string, task: SubagentTaskRecord) => void,
  ): Promise<SubagentResult> {
    if (!input.prompt.trim()) throw new Error('Task prompt cannot be empty');
    const catalog = this.loadCatalog(ctx.cwd, getAgentDir(), isProjectTrusted(ctx));
    for (const diagnostic of catalog.diagnostics) ctx.ui.notify(diagnostic, 'warning');
    if (catalog.diagnostics.length > 0) {
      throw new Error(`Invalid agent configuration:\n${catalog.diagnostics.join('\n')}`);
    }
    if (catalog.maxSubagents === 0) throw new Error('Subagents are disabled by maxSubagents: 0');
    const baseAgent = catalog.agents.get(input.subagent_type);
    if (!baseAgent || baseAgent.disabled || baseAgent.mode === 'primary')
      throw new Error(`Unknown subagent: ${input.subagent_type}`);
    if (input.model !== undefined && input.task_id) {
      throw new Error('Cannot change the model when resuming a task (model with task_id)');
    }
    if (input.worktree !== undefined && input.task_id) {
      throw new Error(
        'Cannot change worktree isolation when resuming a task (worktree with task_id)',
      );
    }
    const requestedOverride =
      input.model !== undefined ? parseTaskModelOverride(input.model) : undefined;
    if (requestedOverride) assertOverrideModelUsable(ctx, requestedOverride.model);
    const rules = callerRules ?? catalog.permissions;
    const taskPermission = permissionDecision(rules, 'task', baseAgent.name);
    if (taskPermission === 'deny') throw new Error(`Task permission denied for ${baseAgent.name}`);
    if (taskPermission === 'ask') {
      await this.broker.ask(ctx, input.description, 'task', baseAgent.name, signal, {
        context: parentTask ? this.taskContext(parentTask, ctx) : this.permissionContext(ctx),
        toolName: 'task',
        input: { ...input },
        taskDescription: parentTask?.description,
      });
    }

    if (this.shuttingDown || signal?.aborted) throw new Error('Task cancelled');
    if (this.maxSubagents === 0) throw new Error('Subagents are disabled by maxSubagents: 0');
    const depth = (parentTask?.depth ?? -1) + 1;
    if (depth > MAX_DEPTH) throw new Error(`Maximum subagent depth (${MAX_DEPTH}) exceeded`);
    const effectivePrompt =
      input.include_context && !(input.task_id && this.runs.has(input.task_id))
        ? this.withParentContext(input.prompt, ctx)
        : input.prompt;
    let task: SubagentTaskRecord;
    if (input.task_id) {
      const continued = this.tasks.get(input.task_id);
      if (!continued) throw new Error(`Unknown task: ${input.task_id}`);
      if (continued.kind === 'command') throw new Error('Cannot resume a shell command task');
      task = continued;
      const failure = this.cleanupFailures.get(task);
      if (failure) throw failure;
      if (this.deleting.has(task.id)) throw new Error(`Task ${task.id} is being deleted`);
      if (task.parentSessionId !== ctx.sessionManager.getSessionId()) {
        throw new Error(`Task ${task.id} does not belong to this session`);
      }
      if (task.parentTaskId !== parentTask?.id) {
        throw new Error(`Task ${task.id} does not belong to this parent task`);
      }
      if (task.agent !== baseAgent.name) {
        throw new Error(`Task ${task.id} belongs to agent ${task.agent}, not ${baseAgent.name}`);
      }
      if (
        !this.workers.has(task.id) &&
        (!task.sessionDir || !existsSync(task.sessionDir)) &&
        (!task.sessionFile || !existsSync(task.sessionFile))
      ) {
        throw new Error(`Task ${task.id} session is unavailable`);
      }
      if (task.worktreePath && !existsSync(task.worktreePath)) {
        throw new Error(`Task ${task.id} worktree is unavailable`);
      }
    } else {
      task = this.createRecord(input, ctx, parentTask, baseAgent, depth, requestedOverride);
    }
    const override = task.modelOverride;
    // A resumed task re-checks its stored override: credentials may have gone.
    if (input.task_id && override) assertOverrideModelUsable(ctx, override.model);
    const agent: AgentDefinition = override
      ? { ...baseAgent, model: override.model, variant: override.variant }
      : baseAgent;

    const existing = this.runs.get(task.id);
    if (existing) {
      const { controller, result: existingRun } = existing;
      const worker = this.workers.get(task.id);
      if (!worker || controller.signal.aborted) {
        throw new Error(`Task ${task.id} is stopping; retry after it finishes`);
      }
      task.delivered = false;
      let rejectCancelled: ((error: Error) => void) | undefined;
      const cancelled = new Promise<never>((_resolve, reject) => {
        rejectCancelled = reject;
      });
      const abort = () => {
        controller.abort();
        rejectCancelled?.(new Error('Task cancelled'));
      };
      const waitFor = <T>(promise: Promise<T>): Promise<T> =>
        signal && !input.background ? Promise.race([promise, cancelled]) : promise;
      if (!input.background && signal?.aborted) {
        controller.abort();
        throw new Error('Task cancelled');
      }
      if (!input.background) signal?.addEventListener('abort', abort, { once: true });
      try {
        if (worker.phase === 'running') {
          await waitFor(worker.rpc.request('follow_up', { message: input.prompt }));
        } else {
          worker.pending.push({ type: 'follow_up', message: input.prompt });
        }
        if (input.background) {
          if (!task.background) {
            task.background = true;
            this.persist(task);
            void this.notifyWhenDone(task, existingRun, ctx);
          }
          const state = task.state === 'queued' ? 'queued' : 'running';
          const status = `${state === 'queued' ? 'Background task queued' : 'Background task updated'}\n${BACKGROUND_LAUNCH_GUIDANCE}`;
          return { task, text: renderTaskResult(task.id, state, status), state };
        }
        this.claimForeground(task.id);
        try {
          const output = await waitFor(existingRun);
          task.delivered = true;
          this.persist(task);
          return { task, text: renderTaskResult(task.id, 'completed', output), state: 'completed' };
        } finally {
          this.releaseForeground(task.id);
        }
      } finally {
        signal?.removeEventListener('abort', abort);
      }
    }

    // A previous run may still be delivering its result to a parent worker.
    // Give each resumed run its own record so that delivery cannot mark it done.
    if (input.task_id) {
      task = { ...task };
      this.tasks.set(task.id, task);
    }
    task.state = 'queued';
    task.delivered = false;
    task.background = input.background === true;
    task.output = undefined;
    task.error = undefined;
    task.outputFile = undefined;
    task.errorFile = undefined;
    task.currentTool = undefined;
    task.toolCalls = 0;
    task.retryAttempt = undefined;
    task.startedAt = undefined;
    task.finishedAt = undefined;
    this.persist(task);
    this.updateTaskWidget(ctx);

    const controller = new AbortController();
    const abort = () => controller.abort();
    if (!input.background) {
      if (signal?.aborted) controller.abort();
      else signal?.addEventListener('abort', abort, { once: true });
      this.claimForeground(task.id);
    }
    const run = this.runTask(
      task,
      agent,
      effectivePrompt,
      catalog,
      ctx,
      controller.signal,
      update ? (text) => update(text, task) : undefined,
    ).finally(() => {
      this.runs.delete(task.id);
      signal?.removeEventListener('abort', abort);
      // Dismiss outstanding worker UI requests even on normal exit.
      controller.abort();
    });
    this.runs.set(task.id, { controller, result: run });
    if (input.background) {
      void this.notifyWhenDone(task, run, ctx);
      return {
        task,
        text: renderTaskResult(
          task.id,
          'queued',
          `Background task queued\n${BACKGROUND_LAUNCH_GUIDANCE}`,
        ),
        state: 'queued',
      };
    }
    try {
      const output = await run;
      task.delivered = true;
      this.persist(task);
      return { task, text: renderTaskResult(task.id, 'completed', output), state: 'completed' };
    } finally {
      this.releaseForeground(task.id);
    }
  }

  private withParentContext(prompt: string, ctx: ExtensionContext): string {
    const branch = ctx.sessionManager.getBranch?.() ?? [];
    const turns: string[] = [];
    for (let i = branch.length - 1; i >= 0 && turns.length < 8; i--) {
      const entry: unknown = branch[i];
      if (!isRecord(entry) || entry.type !== 'message' || !isRecord(entry.message)) continue;
      const role = entry.message.role;
      if (role !== 'user' && role !== 'assistant') continue;
      const rawContent = entry.message.content;
      let text = '';
      if (typeof rawContent === 'string') {
        text = rawContent.trim();
      } else if (Array.isArray(rawContent)) {
        for (const part of rawContent) {
          if (!isRecord(part) || part.type !== 'text' || typeof part.text !== 'string') continue;
          const trimmed = part.text.trim();
          if (!trimmed) continue;
          text += (text ? '\n' : '') + trimmed.slice(0, 1001 - text.length);
          if (text.length > 1000) break;
        }
      }
      if (!text) continue;
      const clipped = text.length > 1000 ? `${text.slice(0, 1000)}…` : text;
      turns.push(`[${role}]: ${clipped}`);
    }
    const recent = turns.reverse().join('\n\n');
    if (!recent) return prompt;
    const bounded = recent.length > 8192 ? recent.slice(-8192) : recent;
    return `<parent_context>\n${bounded}\n</parent_context>\n\n${prompt}`;
  }

  private createRecord(
    input: TaskInput,
    ctx: ExtensionContext,
    parentTask: TaskRecord | undefined,
    agent: AgentDefinition,
    depth: number,
    modelOverride?: { model: string; variant?: string },
  ): SubagentTaskRecord {
    const parentSession = parentTask?.sessionFile ?? ctx.sessionManager.getSessionFile();
    const id = randomUUID();
    const sessionDir = join(
      getAgentDir(),
      'sessions',
      'pi-landstrip',
      ctx.sessionManager.getSessionId(),
      id,
    );
    mkdirSync(sessionDir, { recursive: true });
    let worktree: { worktreePath: string; repoRoot: string } | undefined;
    if (input.worktree) {
      try {
        worktree = createTaskGitWorktree(ctx.cwd, sessionDir);
      } catch (error) {
        rmSync(sessionDir, { recursive: true, force: true });
        throw error;
      }
    }
    const task: SubagentTaskRecord = {
      version: 1,
      kind: 'subagent',
      id,
      parentSessionId: ctx.sessionManager.getSessionId(),
      parentTaskId: parentTask?.id,
      parentSessionFile: parentSession,
      sessionDir,
      cwd: worktree?.worktreePath,
      worktreePath: worktree?.worktreePath,
      worktreeRepoRoot: worktree?.repoRoot,
      agent: agent.name,
      description: input.description,
      depth,
      state: 'queued',
      background: input.background === true,
      modelOverride,
    };
    this.tasks.set(task.id, task);
    return task;
  }

  private async runTask(
    task: SubagentTaskRecord,
    agent: AgentDefinition,
    prompt: string,
    catalog: AgentCatalog,
    ctx: ExtensionContext,
    signal: AbortSignal,
    update?: (text: string) => void,
  ): Promise<string> {
    let worker: WorkerHandle | undefined;
    let started = false;
    const starting: ActiveWorker = { phase: 'starting', pending: [] };
    this.workers.set(task.id, starting);
    try {
      const release = await this.semaphore.acquire(signal);
      this.leases.set(task.id, { phase: 'held', release });
      if (signal.aborted) throw new Error('Task cancelled');
      task.state = 'running';
      task.startedAt = Date.now();
      task.finishedAt = undefined;
      task.error = undefined;
      started = true;
      this.integration.emit?.({ type: 'subagent.start', context: this.taskContext(task, ctx) });
      this.persist(task);
      this.updateTaskWidget(ctx);
      const rules = mergePermissionRules(catalog.permissions, agent.permissions);
      // The factory observes cancellation and owns cleanup until it returns a handle.
      worker = await this.createWorker(task, agent, rules, ctx, signal, (request) =>
        this.handleWorkerRequest(task, rules, ctx, request, signal),
      );
      if (signal.aborted) throw new Error('Task cancelled');
      const { rpc } = worker;
      let turns = 0;
      let streamedText = '';
      let streamedBytes = 0;
      let workerError: string | undefined;
      const unsubscribe = rpc.onEvent((event) => {
        if (
          event.type === 'message_start' &&
          isRecord(event.message) &&
          event.message.role === 'assistant'
        ) {
          streamedText = '';
          streamedBytes = 0;
        }
        if (update && event.type === 'message_update' && isRecord(event.assistantMessageEvent)) {
          const messageEvent = event.assistantMessageEvent;
          if (messageEvent.type === 'text_delta' && typeof messageEvent.delta === 'string') {
            streamedText += messageEvent.delta;
            streamedBytes += Buffer.byteLength(messageEvent.delta);
            // Keep a rolling preview only. The final result comes from the worker.
            if (streamedBytes > MAX_TASK_OUTPUT_BYTES) {
              streamedText = `…${utf8Slice(streamedText, MAX_TASK_OUTPUT_BYTES / 2, true)}`;
              streamedBytes = Buffer.byteLength(streamedText);
            }
            update(streamedText);
          }
        }
        if (event.type === 'message_end' && isRecord(event.message)) {
          if (event.message.role === 'assistant') {
            workerError =
              event.message.stopReason === 'error'
                ? typeof event.message.errorMessage === 'string'
                  ? event.message.errorMessage
                  : 'Subagent model request failed'
                : undefined;
          }
          const usage = taskUsageFromMessage(event.message);
          if (usage) {
            task.usage = addTaskUsage(task.usage, usage);
            this.persist(task);
            this.updateTaskWidget(ctx);
            update?.(streamedText || 'Subagent running');
          }
        }
        // Tool and retry progress is live UI state. Checkpoint counts with usage and completion.
        if (event.type === 'tool_execution_start' && typeof event.toolName === 'string') {
          task.currentTool = event.toolName;
          task.toolCalls = (task.toolCalls ?? 0) + 1;
          this.updateTaskWidget(ctx);
          update?.(streamedText || `Running ${event.toolName}`);
        }
        if (event.type === 'tool_execution_end') {
          task.currentTool = undefined;
          this.updateTaskWidget(ctx);
          update?.(streamedText || 'Subagent running');
        }
        if (event.type === 'auto_retry_start' && typeof event.attempt === 'number') {
          task.retryAttempt = event.attempt;
          this.updateTaskWidget(ctx);
          update?.(streamedText || `Retry ${event.attempt}`);
        }
        if (event.type === 'auto_retry_end') {
          task.retryAttempt = undefined;
          this.updateTaskWidget(ctx);
          update?.(streamedText || 'Subagent running');
        }
        if (event.type === 'turn_end') {
          turns += 1;
          if (agent.steps && turns >= agent.steps) void rpc.abort().catch(() => undefined);
        }
      });
      const abort = () => void rpc.stop().catch(() => undefined);
      signal.addEventListener('abort', abort, { once: true });
      try {
        if (signal.aborted) throw new Error('Task cancelled');
        const promptDone = rpc.prompt(prompt);
        const sendPending = async () => {
          await Promise.resolve(); // The first rpc.prompt() queues its write in a microtask.
          while (this.workers.get(task.id) === starting) {
            if (signal.aborted) throw new Error('Task cancelled');
            const input = starting.pending.shift();
            if (!input) {
              // Switch to direct dispatch without yielding after the empty check.
              this.workers.set(task.id, { phase: 'running', rpc });
              return;
            }
            if (input.type === 'steer') await rpc.steer(input.message);
            else await rpc.request(input.type, { message: input.message });
          }
        };
        await Promise.all([promptDone, sendPending()]);
        this.workers.delete(task.id);
        const output = (await rpc.getLastAssistantText()) ?? '';
        if (workerError) throw new Error(workerError);
        if (signal.aborted) throw new Error('Task cancelled');
        const worktreeNote = task.worktreePath
          ? summarizeTaskWorktree(task.worktreePath)
          : undefined;
        const fullOutput = worktreeNote
          ? output
            ? `${output}\n\n${worktreeNote}`
            : worktreeNote
          : output;
        task.state = 'completed';
        task.output = this.storeTaskText(task, fullOutput, 'output');
        task.currentTool = undefined;
        task.retryAttempt = undefined;
        task.finishedAt = Date.now();
        this.persist(task);
        this.updateTaskWidget(ctx);
        return task.output;
      } finally {
        signal.removeEventListener('abort', abort);
        unsubscribe();
      }
    } catch (error) {
      task.state = signal.aborted ? 'cancelled' : 'error';
      const message = formatError(error);
      task.error = this.storeTaskText(task, message, 'error');
      task.currentTool = undefined;
      task.retryAttempt = undefined;
      task.finishedAt = Date.now();
      this.persist(task);
      this.updateTaskWidget(ctx);
      if (task.error === message) throw error;
      throw new Error(task.error);
    } finally {
      this.workers.delete(task.id);
      starting.pending.length = 0;
      try {
        if (worker) await this.disposeWorker(task, ctx, worker.rpc, worker.dispose.bind(worker));
      } finally {
        this.releaseLease(task.id);
        if (
          started &&
          (task.state === 'completed' || task.state === 'cancelled' || task.state === 'error')
        ) {
          this.integration.emit?.({
            type: 'subagent.end',
            context: this.taskContext(task, ctx),
            status: task.state,
          });
        }
      }
    }
  }

  private async disposeWorker(
    task: SubagentTaskRecord,
    ctx: ExtensionContext,
    rpc: RpcProcess | undefined,
    dispose: () => Promise<void>,
  ): Promise<void> {
    // Cleanup failures must not replace the original task result or permit deletion.
    const report = (cause: unknown) => {
      const error = new Error(`Worker cleanup failed for ${task.id}: ${formatError(cause)}`, {
        cause,
      });
      this.cleanupFailures.set(task, error);
      ctx.ui.notify(error.message, 'error');
    };
    try {
      await rpc?.stop();
    } catch (error) {
      report(error);
    } finally {
      await dispose().catch(report);
    }
  }

  private async defaultWorker(
    task: SubagentTaskRecord,
    agent: AgentDefinition,
    rules: PermissionRules,
    ctx: ExtensionContext,
    signal: AbortSignal,
    onRequest: (request: ExtensionUiRequest) => Promise<ExtensionUiResult>,
  ): Promise<WorkerHandle> {
    if (signal.aborted) throw new Error('Task cancelled');
    const invocation = this.piInvocation();
    this.validatePiInvocation();
    const model = agent.model ?? (ctx.model ? `${ctx.model.provider}/${ctx.model.id}` : undefined);
    if (!model) throw new Error(`No model available for subagent ${agent.name}`);
    const endpoint = await workerEndpoint(ctx, model, agent.name, signal);
    if (signal.aborted) throw new Error('Task cancelled');
    const thinking =
      agent.variant && PI_THINKING_LEVELS.has(agent.variant)
        ? agent.variant
        : task.modelOverride
          ? resolveOverrideThinkingLevel(this.pi.getSettings(), endpoint.model)
          : this.pi.getThinkingLevel();
    if (agent.variant && !PI_THINKING_LEVELS.has(agent.variant)) {
      ctx.ui.notify(
        `Agent ${agent.name} uses unsupported Pi model variant: ${agent.variant}`,
        'warning',
      );
    }
    const providerOptionNames = Object.keys(agent.providerOptions);
    if (providerOptionNames.length > 0) {
      ctx.ui.notify(
        `Agent ${agent.name} options are not supported by Pi RPC mode: ${providerOptionNames.join(', ')}`,
        'warning',
      );
    }
    const taskEnabled = agent.permissions.some(
      (rule) => rule.permission === 'task' && rule.action !== 'deny',
    );
    const activeTools = taskEnabled
      ? [...new Set([...this.pi.getActiveTools(), 'task'])]
      : this.pi.getActiveTools().filter((tool) => tool !== 'task');
    const tools = permittedToolNames(activeTools, rules);
    const workerExtensions = this.integration.getWorkerExtensions?.() ?? [];
    const workerEntry = join(
      packageDir,
      existsSync(join(packageDir, 'worker-auth-entry.js'))
        ? 'worker-auth-entry.js'
        : 'worker-auth-entry.ts',
    );
    const args = [
      ...(endpoint.resolveAuth
        ? ['--experimental-import-meta-resolve', workerEntry, ...invocation.args]
        : invocation.args),
      '--mode',
      'rpc',
      '--offline',
      '--extension',
      join(packageDir, 'index.ts'),
      ...workerExtensions.flatMap((extension) => ['--extension', extension.entry]),
      ...(task.sessionFile
        ? ['--session', task.sessionFile]
        : task.sessionDir
          ? ['--session-dir', task.sessionDir]
          : []),
      '--provider',
      endpoint.provider,
      '--model',
      endpoint.model,
      '--thinking',
      thinking,
      '--system-prompt',
      agent.prompt,
      isProjectTrusted(ctx) ? '--approve' : '--no-approve',
      '--tools',
      tools.join(','),
    ];
    const config: WorkerConfig = { rules, taskEnabled, steps: agent.steps };
    const publicContext = this.taskContext(task, ctx);
    const temp = mkdtempSync(join(tmpdir(), `pi-landstrip-task-${task.id}-`));
    const agentDir = getAgentDir();
    let launch: LandstripRpcWorkerLaunch | undefined;
    let rpc: RpcProcess | undefined;
    const abortWorker = () => void rpc?.stop().catch(() => undefined);
    const dispose = async () => {
      try {
        await launch?.dispose();
      } finally {
        rmSync(temp, { recursive: true, force: true });
      }
    };
    try {
      const sessionWritePath =
        task.sessionDir ?? (task.sessionFile ? dirname(task.sessionFile) : undefined);
      if (!sessionWritePath) throw new Error('Subagent task has no session directory or file');
      const authPath = join(agentDir, 'auth.json');
      const settingsPath = join(agentDir, 'settings.json');
      const modelsStorePath = join(agentDir, 'models-store.json');
      const cliEntry = invocation.args[0] ?? invocation.command;
      const workerCwd = task.cwd ?? ctx.cwd;
      const worktreeGit = task.worktreePath ? resolveWorktreeGitDirs(task.worktreePath) : undefined;
      launch = await this.integration.prepareRpcWorker({
        permissionPromptLabel: workerDialogTitle(task),
        command: invocation.command,
        args,
        cwd: workerCwd,
        env: {
          ...workerEnvironment(process.env),
          [WORKER_ENV]: Buffer.from(JSON.stringify(config)).toString('base64url'),
          [LANDSTRIP_CONTEXT_ENV]: encodeLandstripContext(publicContext),
          JITI_FS_CACHE: 'false',
          TMPDIR: temp,
          TMP: temp,
          TEMP: temp,
        },
        ctx,
        domains: endpoint.domains,
        hasBash: tools.includes('bash'),
        readPaths: [
          ...new Set(
            [
              workerCwd,
              ctx.cwd,
              worktreeGit?.gitCommonDir,
              worktreeGit?.gitDir,
              ...agentBootstrapPaths(agentDir, !!endpoint.resolveAuth),
              ...(await collectWorkerResourceReadPaths({
                cwd: ctx.cwd,
                agentDir,
                projectTrusted: isProjectTrusted(ctx),
                runtimeEntries: [
                  cliEntry,
                  packageDir,
                  ...workerExtensions.map(({ entry }) => entry),
                ],
                provenance: [
                  ...(this.pi.getAllTools?.() ?? []),
                  ...(this.pi.getCommands?.() ?? []),
                ].flatMap(({ sourceInfo }) => (sourceInfo ? [sourceInfo] : [])),
              })),
              join(homedir(), '.agents', 'skills'),
              invocation.command,
              task.sessionDir,
              task.sessionFile,
              temp,
            ].filter((path): path is string => path !== undefined),
          ),
        ],
        writePaths: [
          sessionWritePath,
          temp,
          ...(worktreeGit ? [worktreeGit.gitDir] : []),
          ...(endpoint.resolveAuth ? [] : [authPath, `${authPath}.lock`]),
          `${settingsPath}.lock`,
          modelsStorePath,
          `${modelsStorePath}.lock`,
        ],
        protectedPaths: endpoint.resolveAuth
          ? [
              ...new Set(
                [authPath, canonicalizePath(authPath, ctx.cwd)].flatMap((path) => [
                  path,
                  `${path}.lock`,
                ]),
              ),
            ]
          : undefined,
        signal,
      });
      if (signal.aborted) throw new Error('Task cancelled');
      rpc = new RpcProcess({
        command: launch.command,
        args: launch.args,
        cwd: launch.cwd,
        env: launch.env,
        spawn: launch.spawn,
        onExtensionUiRequest: onRequest,
        onAuthPipe: endpoint.resolveAuth
          ? (pipe) => serveWorkerAuth(pipe, endpoint.resolveAuth!)
          : undefined,
        requestTimeoutMs: 120_000,
        settleTimeoutMs: 24 * 60 * 60 * 1000,
      });
      if (signal.aborted) throw new Error('Task cancelled');
      signal.addEventListener('abort', abortWorker, { once: true });
      const started = rpc.start();
      // The launcher can cancel synchronously before RpcProcess has a child to stop.
      if (signal.aborted) abortWorker();
      await started;
      const state = await rpc.getState();
      if (signal.aborted) throw new Error('Task cancelled');
      if (state.sessionFile) {
        task.sessionFile = state.sessionFile;
        this.persist(task);
      }
      return { rpc, dispose };
    } catch (error) {
      await this.disposeWorker(task, ctx, rpc, dispose);
      throw error;
    } finally {
      signal.removeEventListener('abort', abortWorker);
    }
  }

  private taskContext(task: TaskRecord, ctx: ExtensionContext): LandstripContextV3 {
    const context = this.integration.getContext?.(ctx) ?? {
      version: LANDSTRIP_RUNTIME_VERSION,
      host: 'pi',
      role: 'primary',
      sandbox: 'unavailable',
      cwd: ctx.cwd,
      sessionId: ctx.sessionManager.getSessionId(),
      depth: 0,
    };
    return {
      ...context,
      cwd: task.cwd ?? context.cwd,
      role: 'subagent',
      sessionId: undefined,
      taskId: task.id,
      parentTaskId: task.parentTaskId,
      agent: task.agent,
      depth: task.depth,
    };
  }

  private permissionContext(ctx: ExtensionContext): LandstripContextV3 {
    const context = this.integration.getContext?.(ctx) ?? {
      version: LANDSTRIP_RUNTIME_VERSION,
      host: 'pi',
      role: 'primary',
      sandbox: 'unavailable',
      cwd: ctx.cwd,
      sessionId: ctx.sessionManager.getSessionId(),
      depth: 0,
    };
    return { ...context, agent: this.primaryAgent?.name };
  }

  private piInvocation(): { command: string; args: string[] } {
    const pkg = resolvePiPackage();
    if (!pkg) {
      throw new Error(
        'Unable to determine the running Pi CLI entry; process-backed subagents are unavailable',
      );
    }
    return { command: process.execPath, args: [pkg.cliEntry] };
  }

  private validatePiInvocation(): void {
    const pkg = resolvePiPackage();
    if (!pkg) {
      throw new Error(
        'Unable to resolve the running Pi package; process-backed subagents are unavailable',
      );
    }
    if (!isSupportedPiVersion(pkg.version)) {
      throw new Error(
        `Process-backed subagents require Pi >=0.82.0; found ${pkg.version.join('.')}`,
      );
    }
  }

  private async handleWorkerRequest(
    task: TaskRecord,
    rules: PermissionRules,
    ctx: ExtensionContext,
    request: ExtensionUiRequest,
    signal: AbortSignal,
  ): Promise<ExtensionUiResult> {
    if (signal.aborted || this.shuttingDown) return { cancelled: true };
    if (request.method === 'input' && request.title === CONTROL_TITLE) {
      let response: ControlResponse;
      try {
        const control: unknown = JSON.parse(String(request.placeholder ?? ''));
        if (!isRecord(control) || (control.type !== 'permission' && control.type !== 'task')) {
          throw new Error('Invalid worker control request');
        }
        if (control.type === 'permission') {
          if (
            typeof control.permission !== 'string' ||
            !Array.isArray(control.resources) ||
            typeof control.toolName !== 'string' ||
            !isRecord(control.toolInput)
          ) {
            throw new Error('Invalid permission request');
          }
          const derivedPermission = permissionName(control.toolName);
          const derivedResources = permissionResources(
            control.toolName,
            control.toolInput,
            task.cwd ?? ctx.cwd,
          );
          const access = toolPermissions(rules, derivedPermission, derivedResources);
          const claimed: unknown[] = control.resources;
          if (
            control.permission !== derivedPermission ||
            access.denied ||
            !access.requests.length ||
            claimed.length !== access.requests.length ||
            access.requests.some(({ resource }, index) => resource !== claimed[index])
          ) {
            throw new Error('Invalid permission request');
          }
          await this.broker.askMany(ctx, task.description, access.requests, signal, {
            context: this.taskContext(task, ctx),
            toolName: control.toolName,
            input: control.toolInput,
            taskDescription: task.description,
          });
          response = { ok: true };
        } else {
          const input = control.input;
          if (!Check(taskParameters, input)) throw new Error('Invalid nested task request');
          if (!input.background) this.suspendLease(task.id);
          let result: SubagentResult;
          try {
            result = await this.execute(input, ctx, signal, task, rules);
          } finally {
            if (!input.background) await this.restoreLease(task.id, signal);
          }
          response = {
            ok: true,
            value: result.text,
            task: taskDetails(result.task, result.state),
          };
        }
      } catch (error) {
        response = { ok: false, error: formatError(error) };
      }
      return { value: JSON.stringify(response) };
    }
    if (['select', 'confirm', 'input', 'editor'].includes(request.method)) {
      const release = await this.workerUiQueue.acquire(signal);
      try {
        if (
          signal.aborted ||
          this.shuttingDown ||
          this.runs.get(task.id)?.controller.signal !== signal
        ) {
          return { cancelled: true };
        }
        return await this.forwardWorkerUi(ctx, task, request, signal);
      } finally {
        release();
      }
    }
    return this.forwardWorkerUi(ctx, task, request, signal);
  }

  private async forwardWorkerUi(
    ctx: ExtensionContext,
    task: TaskRecord,
    request: ExtensionUiRequest,
    signal: AbortSignal,
  ): Promise<ExtensionUiResult> {
    if (
      request.method === 'select' &&
      typeof request.title === 'string' &&
      Array.isArray(request.options)
    ) {
      const options = request.options.filter((value): value is string => typeof value === 'string');
      const value = await ctx.ui.select(workerDialogTitle(task, request.title), options, {
        signal,
      });
      return value === undefined ? { cancelled: true } : { value };
    }
    if (request.method === 'confirm' && typeof request.title === 'string') {
      return {
        confirmed: await ctx.ui.confirm(
          workerDialogTitle(task, request.title),
          typeof request.message === 'string' ? request.message : '',
          { signal },
        ),
      };
    }
    if (request.method === 'input' && typeof request.title === 'string') {
      const value = await ctx.ui.input(
        workerDialogTitle(task, request.title),
        typeof request.placeholder === 'string' ? request.placeholder : undefined,
        { signal },
      );
      return value === undefined ? { cancelled: true } : { value };
    }
    if (request.method === 'editor' && typeof request.title === 'string') {
      const value = await ctx.ui.editor(
        workerDialogTitle(task, request.title),
        typeof request.prefill === 'string' ? request.prefill : undefined,
      );
      return value === undefined ? { cancelled: true } : { value };
    }
    if (request.method === 'notify' && typeof request.message === 'string') {
      const level =
        request.notifyType === 'warning' || request.notifyType === 'error'
          ? request.notifyType
          : 'info';
      ctx.ui.notify(request.message, level);
    }
  }

  private async notifyWhenDone(
    task: TaskRecord,
    run: Promise<string>,
    ctx: ExtensionContext,
  ): Promise<void> {
    let output: string;
    let state: TaskCompletion['status'];
    try {
      output = await run;
      state = 'completed';
    } catch (error) {
      output = formatError(error);
      state = task.state === 'cancelled' ? 'cancelled' : 'error';
    }
    if (
      this.shuttingDown ||
      task.delivered ||
      this.tasks.get(task.id) !== task ||
      this.foregroundClaims.has(task.id)
    )
      return;

    const status = state === 'error' ? 'failed' : state;
    const title = `Background task ${status}: ${task.description}`;
    const durationSec = taskDuration(task) ?? '';
    this.recordCompletion(task.id, {
      status: state,
      text: `@${task.agent}: ${task.description} ${status} (${durationSec})`,
    });
    try {
      this.updateTaskWidget(ctx);
      const delivered = await this.deliverBackground(
        task,
        `${title}\n\n${renderTaskResult(task.id, state, output)}`,
      );
      if (!delivered || this.tasks.get(task.id) !== task || task.delivered) return;
      task.delivered = true;
      this.persist(task);
      if (state !== 'completed') ctx.ui.notify(title, state === 'cancelled' ? 'info' : 'error');
      this.notifyTaskUpdate();
    } catch (error) {
      ctx.ui.notify(`Cannot report task ${task.id}: ${formatError(error)}`, 'error');
    }
  }

  private async deliverBackground(task: TaskRecord, content: string): Promise<boolean> {
    if (this.activeSessionId !== task.parentSessionId) return false;
    const parent = task.parentTaskId ? this.workers.get(task.parentTaskId) : undefined;
    if (parent?.phase === 'running') {
      try {
        await parent.rpc.request('follow_up', { message: content });
        return true;
      } catch {
        // The parent may have settled between lookup and delivery; route to root.
      }
    }
    if (
      this.activeSessionId !== task.parentSessionId ||
      this.tasks.get(task.id) !== task ||
      task.delivered
    )
      return false;
    this.pi.sendMessage(
      {
        customType: 'landstrip.task.result',
        content,
        display: true,
        details: { taskId: task.id },
      },
      { triggerTurn: true, deliverAs: 'followUp' },
    );
    return true;
  }

  private renderTaskResultMessage(
    message: { content: unknown; details?: unknown },
    options: MessageRenderOptions,
    theme: Theme,
  ): Box {
    const rawContent =
      typeof message.content === 'string' ? message.content : messageContentText(message);
    const parsed = parseTaskEnvelope(rawContent);
    const detailsTaskId =
      isRecord(message.details) && typeof message.details.taskId === 'string'
        ? message.details.taskId
        : undefined;
    const taskId = parsed?.taskId ?? detailsTaskId;
    const task = taskId ? this.tasks.get(taskId) : undefined;
    const resolvedState: TaskState =
      parsed && Check(taskStateSchema, parsed.state)
        ? parsed.state
        : (task?.state ?? (parsed?.isError ? 'error' : 'completed'));

    const stateBadge = taskState(theme, resolvedState);
    const modeBadge = theme.fg('accent', '[bg]');
    const headerLines: string[] = [];
    if (task) {
      const tag = task.kind === 'command' ? '$ bash' : `@${task.agent}`;
      headerLines.push(
        `${stateBadge} ${modeBadge} ${theme.fg('accent', theme.bold(tag))}${theme.fg('muted', ' — ')}${theme.fg('text', task.description)}`,
      );
      appendTaskMetrics(headerLines, theme, task);
    } else {
      const preamble = parsed?.preamble
        ? `${theme.fg('muted', ' — ')}${theme.fg('text', parsed.preamble)}`
        : '';
      headerLines.push(`${stateBadge} ${modeBadge}${preamble}`);
    }

    const bodyKind: 'markdown' | 'plain' | 'error' = parsed?.isError
      ? 'error'
      : task?.kind === 'command' || parsed?.isCommand
        ? 'plain'
        : 'markdown';

    const outputPad = typeof options?.outputPad === 'number' ? options.outputPad : 1;
    const bgFn =
      typeof (theme as { bg?: unknown }).bg === 'function'
        ? (text: string) => theme.bg('customMessageBg', text)
        : undefined;
    const box = new Box(outputPad, 1, bgFn);
    box.addChild(
      new SubagentReportComponent({
        headerLines,
        body: parsed ? parsed.body : rawContent,
        bodyKind,
        expanded: Boolean(options?.expanded),
        previewLines: 5,
        expandHint: formatExpandHint(options),
        footerLines: taskId ? [theme.fg('dim', `↳ /agents ${taskId.slice(0, 8)} to inspect`)] : [],
        theme,
      }),
    );
    return box;
  }

  private storeTaskText(task: TaskRecord, value: string, kind: 'output' | 'error'): string {
    if (Buffer.byteLength(value) <= MAX_TASK_OUTPUT_BYTES) return value;
    const directory = task.sessionDir ?? (task.sessionFile ? dirname(task.sessionFile) : undefined);
    if (!directory) throw new Error(`Task ${task.id} has no artifact directory`);
    mkdirSync(directory, { recursive: true });
    const artifactPath = join(directory, `${kind}.txt`);
    const bounded = boundTaskOutput(value, artifactPath);
    if (kind === 'output') task.outputFile = artifactPath;
    else task.errorFile = artifactPath;
    return bounded;
  }

  private persist(task: TaskRecord): void {
    this.pi.appendEntry(TASK_ENTRY, { ...task });
  }

  private recordCompletion(id: string, completion: TaskCompletion): void {
    this.recentCompletions.delete(id);
    this.recentCompletions.set(id, completion);
    if (this.recentCompletions.size > TASK_WIDGET_ROWS) {
      const oldest = this.recentCompletions.keys().next();
      if (!oldest.done) this.recentCompletions.delete(oldest.value);
    }
  }

  private updateTaskWidget(ctx: ExtensionContext): void {
    if (this.shuttingDown || !ctx.hasUI || (ctx.mode !== undefined && ctx.mode !== 'tui')) return;

    const active: TaskRecord[] = [];
    let running = 0;
    let background = 0;
    for (const task of this.tasks.values()) {
      if (!isActive(task)) continue;
      active.push(task);
      if (task.state === 'running') running++;
      if (task.background) background++;
    }
    ctx.ui.setStatus?.('landstrip-tasks', background ? `${background}BG` : undefined);
    if (active.length === 0 && this.recentCompletions.size === 0) {
      ctx.ui.setWidget(TASK_WIDGET, undefined);
      return;
    }

    const tree = taskTreeLines(activeTaskRecords(this.tasks, active));
    const visible = tree.slice(0, TASK_WIDGET_ROWS);
    const hidden = tree.length - visible.length;
    const queued = active.length - running;
    const runningSummary =
      this.maxSubagents > 0 ? `${running}/${this.maxSubagents} running` : `${running} running`;
    const summary = queued > 0 ? `${runningSummary} · ${queued} queued` : runningSummary;

    ctx.ui.setWidget(TASK_WIDGET, (tui, theme) => {
      // Pi disposes the previous component on replacement and removal.
      const clock = visible.some(({ task }) => task.state === 'running')
        ? setInterval(() => tui.requestRender(), 1000).unref()
        : undefined;
      return {
        dispose: () => clearInterval(clock),
        render: (width: number) => {
          const header = theme.fg('accent', theme.bold('Tasks')) + theme.fg('dim', `  ${summary}`);
          const shown = visible.map(({ task, prefix }) => {
            const state = taskState(theme, task.state);
            const tag = task.kind === 'command' ? '$ bash' : `@${task.agent}`;
            const agent = theme.fg('accent', tag);
            const mode = theme.fg(
              task.background ? 'accent' : 'muted',
              task.background ? '[bg]' : '[fg]',
            );
            const progress = taskProgress(task);
            const suffix =
              progress.length > 0 ? theme.fg('dim', `  ·  ${progress.join(' · ')}`) : '';
            const indentWidth = visibleWidth(prefix);
            const descriptionWidth = Math.max(
              1,
              width - indentWidth - visibleWidth(`${state}  ${mode}  ${agent}  ${suffix}`),
            );
            const description = theme.fg(
              'text',
              truncateToWidth(task.description, descriptionWidth),
            );
            return `${prefix}${state}  ${mode}  ${agent}  ${description}${suffix}`;
          });
          if (hidden) shown.push(theme.fg('dim', `   … ${hidden} more`));
          if (this.recentCompletions.size > 0 && shown.length < TASK_WIDGET_ROWS) {
            for (const comp of this.recentCompletions.values()) {
              if (shown.length >= TASK_WIDGET_ROWS) break;
              const icon =
                comp.status === 'completed'
                  ? theme.fg('success', '✓')
                  : comp.status === 'cancelled'
                    ? theme.fg('muted', '⊘')
                    : theme.fg('error', '✗');
              shown.push(`  ${icon} ${theme.fg('dim', comp.text)}`);
            }
          }
          return [header, ...shown].map((line) => truncateToWidth(line, Math.max(1, width)));
        },
        invalidate() {},
      };
    });
  }

  private cancellationTargets(taskIds: readonly string[]): TaskRecord[] {
    const children = new Map<string, string[]>();
    for (const { id, parentTaskId } of this.tasks.values()) {
      if (!parentTaskId) continue;
      const siblings = children.get(parentTaskId);
      if (siblings) siblings.push(id);
      else children.set(parentTaskId, [id]);
    }

    const targets: TaskRecord[] = [];
    const seen = new Set<string>();
    const stack = [...taskIds].reverse();
    while (stack.length) {
      const id = stack.pop()!;
      if (seen.has(id)) continue;
      seen.add(id);
      const task = this.tasks.get(id);
      if (!task) continue;
      if (isActive(task)) targets.push(task);
      const descendants = children.get(id);
      if (!descendants) continue;
      for (let i = descendants.length - 1; i >= 0; i--) stack.push(descendants[i]);
    }
    return targets;
  }

  async cancelTasks(taskIds: readonly string[], ctx: ExtensionContext): Promise<number> {
    const targets = this.cancellationTargets(taskIds);
    for (const task of targets) {
      task.state = 'cancelled';
      task.finishedAt = Date.now();
      this.runs.get(task.id)?.controller.abort();
      this.persist(task);
    }
    if (targets.length > 0) {
      this.updateTaskWidget(ctx);
      this.notifyTaskUpdate();
    }
    return targets.length;
  }

  async deleteTasks(taskIds: readonly string[], ctx: ExtensionContext): Promise<number> {
    let deleted = 0;
    for (const taskId of taskIds) {
      const task = this.tasks.get(taskId);
      if (!task || this.deleting.has(taskId)) continue;
      this.deleting.add(taskId);
      try {
        task.delivered = true;
        if (isActive(task)) {
          task.state = 'cancelled';
          task.finishedAt = Date.now();
          this.runs.get(taskId)?.controller.abort();
        }
        const run = this.runs.get(taskId);
        if (run) await Promise.allSettled([run.result]);
        if (this.tasks.get(taskId) !== task) continue;
        const failure = this.cleanupFailures.get(task);
        if (failure) throw failure;
        if (task.kind !== 'command') removeTaskGitWorktree(task);
        if (task.sessionDir) rmSync(task.sessionDir, { recursive: true, force: true });
        task.deleted = true;
        this.persist(task);
        this.tasks.delete(taskId);
        this.foregroundClaims.delete(taskId);
        this.recentCompletions.delete(taskId);
        deleted += 1;
      } catch (error) {
        ctx.ui.notify(`Could not delete task ${taskId}: ${formatError(error)}`, 'error');
      } finally {
        this.deleting.delete(taskId);
      }
    }
    if (deleted > 0) {
      this.updateTaskWidget(ctx);
      this.notifyTaskUpdate();
    }
    return deleted;
  }

  private restore(ctx: ExtensionContext): void {
    const sessionId = ctx.sessionManager.getSessionId();
    for (const entry of ctx.sessionManager.getBranch()) {
      if (entry.type !== 'custom' || entry.customType !== TASK_ENTRY) continue;
      const task: unknown = entry.data;
      if (!Check(taskRecordSchema, task) || task.parentSessionId !== sessionId) continue;
      if (task.deleted) this.tasks.delete(task.id);
      else this.tasks.set(task.id, task);
    }
    // Only copy the last checkpoint of each surviving task. Earlier snapshots
    // belong to the session manager and may include large tool results.
    for (const [id, task] of this.tasks) {
      const restored: TaskRecord = { ...task };
      restored.kind ??= 'subagent';
      if (task.usage) restored.usage = { ...task.usage };
      if (isActive(task)) restored.state = 'interrupted';
      this.tasks.set(id, restored);
    }
    for (const task of this.tasks.values()) {
      if (!task.background || task.delivered) continue;
      if (task.state !== 'completed' && task.state !== 'error') continue;
      const failed = task.state === 'error';
      const value = failed ? (task.error ?? 'Task failed') : (task.output ?? '');
      const content = `Background task ${failed ? 'failed' : 'completed'}: ${task.description}\n\n${renderTaskResult(task.id, failed ? 'error' : 'completed', value)}`;
      this.pi.sendMessage(
        {
          customType: 'landstrip.task.result',
          content,
          display: true,
          details: { taskId: task.id },
        },
        { triggerTurn: true, deliverAs: 'followUp' },
      );
      task.delivered = true;
      this.persist(task);
    }
    this.updateTaskWidget(ctx);
  }

  private async restorePrimaryAgent(ctx: ExtensionContext): Promise<void> {
    this.primaryAgent = undefined;
    this.primaryRules = undefined;
    this.primaryConfigurationError = false;
    const catalog = this.loadCatalog(ctx.cwd, getAgentDir(), isProjectTrusted(ctx));
    this.setMaxSubagents(catalog.maxSubagents);
    if (catalog.diagnostics.length > 0) {
      this.invalidatePrimaryAgent(catalog, ctx);
      return;
    }
    let name = 'build';
    for (const entry of ctx.sessionManager.getBranch()) {
      if (entry.type !== 'custom' || entry.customType !== PRIMARY_AGENT_ENTRY) continue;
      const value = entry.data as { name?: unknown } | undefined;
      if (typeof value?.name === 'string') name = value.name;
    }
    const agents = availableAgents(catalog).filter(isPrimaryAgent);
    const agent = agents.find((candidate) => candidate.name === name) ?? agents[0];
    if (!agent) {
      this.updateAgentStatus(ctx);
      return;
    }
    const activated = await this.activatePrimaryAgent(agent, catalog, ctx, false);
    if (!activated) {
      this.invalidatePrimaryAgent(catalog, ctx);
    }
  }

  private invalidatePrimaryAgent(catalog: AgentCatalog, ctx: ExtensionContext): void {
    this.primaryAgent = undefined;
    this.primaryRules = [{ permission: '*', pattern: '*', action: 'deny' }];
    this.primaryConfigurationError = true;
    this.pi.registerTool(this.createTaskTool(undefined, this.primaryRules, ctx));
    for (const diagnostic of catalog.diagnostics) ctx.ui.notify(diagnostic, 'error');
    this.updateAgentStatus(ctx);
  }

  private async applyPrimaryAgentRuntime(
    agent: AgentDefinition,
    ctx: ExtensionContext,
  ): Promise<boolean> {
    if (agent.variant && !PI_THINKING_LEVELS.has(agent.variant)) {
      ctx.ui.notify(
        `Agent ${agent.name} uses unsupported Pi model variant: ${agent.variant}`,
        'error',
      );
      return false;
    }

    if (agent.model) {
      const models = ctx.modelRegistry.getAll();
      const qualified = models.filter((model) => `${model.provider}/${model.id}` === agent.model);
      const matches =
        qualified.length > 0 ? qualified : models.filter((model) => model.id === agent.model);
      if (matches.length === 0) {
        ctx.ui.notify(`Model not found for primary agent ${agent.name}: ${agent.model}`, 'error');
        return false;
      }
      if (matches.length > 1) {
        ctx.ui.notify(`Ambiguous model for primary agent ${agent.name}: ${agent.model}`, 'error');
        return false;
      }
      const model = matches[0]!;
      if (ctx.model?.provider !== model.provider || ctx.model.id !== model.id) {
        try {
          if (!(await this.pi.setModel(model))) {
            ctx.ui.notify(
              `No authentication configured for primary agent ${agent.name} model: ${agent.model}`,
              'error',
            );
            return false;
          }
        } catch (error) {
          ctx.ui.notify(
            `Could not select model for primary agent ${agent.name}: ${formatError(error)}`,
            'error',
          );
          return false;
        }
      }
    }

    if (agent.variant) this.pi.setThinkingLevel(agent.variant as PiThinkingLevel);
    return true;
  }

  private async activatePrimaryAgent(
    agent: AgentDefinition,
    catalog: AgentCatalog,
    ctx: ExtensionContext,
    persist: boolean,
  ): Promise<boolean> {
    if (!(await this.applyPrimaryAgentRuntime(agent, ctx))) return false;
    this.primaryAgent = agent;
    this.primaryRules = mergePermissionRules(catalog.permissions, agent.permissions);
    this.primaryConfigurationError = false;
    this.broker.reset();
    this.pi.registerTool(this.createTaskTool(undefined, this.primaryRules, ctx));
    if (persist) this.pi.appendEntry(PRIMARY_AGENT_ENTRY, { name: agent.name });
    this.updateAgentStatus(ctx);
    if (ctx.hasUI && persist) ctx.ui.notify(`Primary agent: ${agent.name}`, 'info');
    return true;
  }

  private async dispose(): Promise<void> {
    this.shuttingDown = true;
    this.broker.reset();
    this.workerUiQueue.reset();
    const pending: Promise<string>[] = [];
    for (const { controller, result } of this.runs.values()) {
      controller.abort();
      pending.push(result);
    }
    await Promise.allSettled(pending);
    this.workers.clear();
    this.runs.clear();
    this.foregroundClaims.clear();
    for (const taskId of this.leases.keys()) this.releaseLease(taskId);
    this.tasks.clear();
    this.recentCompletions.clear();
  }

  private claimForeground(taskId: string): void {
    this.foregroundClaims.set(taskId, (this.foregroundClaims.get(taskId) ?? 0) + 1);
  }

  private releaseForeground(taskId: string): void {
    const claims = this.foregroundClaims.get(taskId) ?? 0;
    if (claims <= 1) this.foregroundClaims.delete(taskId);
    else this.foregroundClaims.set(taskId, claims - 1);
  }

  private releaseLease(taskId: string): void {
    const lease = this.leases.get(taskId);
    this.leases.delete(taskId);
    if (lease?.phase === 'held') lease.release();
  }

  private suspendLease(taskId: string): void {
    const lease = this.leases.get(taskId);
    if (!lease) return;
    if (lease.phase === 'held') {
      this.leases.set(taskId, { phase: 'suspended', children: 1 });
      lease.release();
    } else {
      lease.children += 1;
    }
  }

  private async restoreLease(taskId: string, signal: AbortSignal): Promise<void> {
    const lease = this.leases.get(taskId);
    if (!lease || lease.phase === 'held' || signal.aborted) return;
    // A priority resumption must not overtake a queued sibling.
    lease.children -= 1;
    if (lease.children > 0 || lease.phase === 'resuming') return;
    lease.phase = 'resuming';
    const release = await this.semaphore.acquire(signal, 'resume');
    // Another foreground request may have arrived while waiting for the slot.
    if (signal.aborted || this.leases.get(taskId) !== lease || lease.children > 0) {
      lease.phase = 'suspended';
      release();
      return;
    }
    this.leases.set(taskId, { phase: 'held', release });
  }
}

export function registerSubagents(
  pi: ExtensionAPI,
  integration: LandstripIntegration,
  permissionPrompts = new PermissionPromptCoordinator(),
): SubagentRuntime {
  const runtime = new SubagentRuntime(pi, integration, undefined, undefined, permissionPrompts);
  runtime.register();
  return runtime;
}
