// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { execFileSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  type ExtensionAPI,
  type ExtensionContext,
  SessionManager,
} from '@earendil-works/pi-coding-agent';
import { visibleWidth } from '@earendil-works/pi-tui';
import { binaryPath } from '@landstrip/landstrip-api';
import * as fc from 'fast-check';
import { afterEach, describe, expect, onTestFinished, test, vi } from 'vitest';

import type { AgentCatalog } from './agents.ts';
import {
  getLandstripSandboxArgumentCompletions,
  getLandstripAgentsArgumentCompletions,
  matchingTasksById,
} from './commands.ts';
import {
  default as registerLandstrip,
  createLandstripIntegration,
  type LandstripBashInput,
  type LandstripIntegration,
} from './index.ts';
import type { RpcProcess } from './rpc-process.ts';
import * as subagents from './subagents.ts';
import { SubagentRuntime, type SubagentTaskRecord, type TasksToolInput } from './subagents.ts';

afterEach(() => {
  vi.unstubAllEnvs();
});

function createMockExtensionAPI() {
  const tools = new Map<string, any>();
  const shortcuts = new Map<string, any>();
  const commands = new Map<string, any>();
  const listeners = new Map<string, Array<(...args: any[]) => any>>();
  const messageRenderers = new Map<string, any>();
  const messages: any[] = [];
  const entries: any[] = [];
  let activeTools: string[] = ['bash', 'task', 'tasks'];

  const api: Partial<ExtensionAPI> = {
    registerTool(tool: any) {
      tools.set(tool.name, tool);
    },
    registerShortcut(key: string, options: any) {
      shortcuts.set(key, options);
    },
    registerCommand(name: string, options: any) {
      commands.set(name, options);
    },
    registerMessageRenderer(customType: string, renderer: any) {
      messageRenderers.set(customType, renderer);
    },
    on(event: string, handler: (...args: any[]) => any) {
      const list = listeners.get(event) ?? [];
      list.push(handler);
      listeners.set(event, list);
      return () => {
        const idx = list.indexOf(handler);
        if (idx !== -1) list.splice(idx, 1);
      };
    },
    sendMessage(message: any, options?: any) {
      messages.push({ message, options });
    },
    appendEntry(customType: string, data: any) {
      entries.push({ customType, data });
    },
    getActiveTools() {
      return [...activeTools];
    },
    setActiveTools(next: string[]) {
      activeTools = [...next];
    },
  };

  return {
    api: api as ExtensionAPI,
    tools,
    shortcuts,
    commands,
    listeners,
    messages,
    entries,
    messageRenderers,
  };
}

function createMockExtensionContext(dir: string): ExtensionContext {
  const sessionEntries: any[] = [];
  return {
    cwd: dir,
    hasUI: false,
    sessionManager: {
      getSessionId: () => 'test-session-123',
      getSessionFile: () => join(dir, 'session.json'),
      getBranch: () => sessionEntries,
      appendCustomEntry: (_type: string, data: any) => {
        sessionEntries.push({ type: 'custom', customType: 'landstrip.task', data });
      },
    } as any,
    ui: {
      notify: vi.fn(),
      setWidget: vi.fn(),
      custom: vi.fn(),
    } as any,
  } as unknown as ExtensionContext;
}

describe('Task Cancellation vs Deletion Lifecycle', () => {
  test('cancelTasks transitions active tasks to cancelled without deleting them', async () => {
    const root = mkdtempSync(join(homedir(), '.pi-landstrip-test-'));
    try {
      vi.stubEnv('PI_CODING_AGENT_DIR', root);
      const mockApi = createMockExtensionAPI();
      let aborted = false;

      const integration: LandstripIntegration = {
        ...createLandstripIntegration({ registerBashTool: false, cwd: root }),
        runSandboxedCommand: async (_cmd, _cwd, options) => {
          options.signal?.addEventListener('abort', () => {
            aborted = true;
          });
          return new Promise((resolve) => {
            options.signal?.addEventListener('abort', () => {
              resolve({ exitCode: null });
            });
          });
        },
      };

      const runtime = new SubagentRuntime(mockApi.api, integration);
      runtime.register();

      const ctx = createMockExtensionContext(root);
      // Initialize active session
      for (const listener of mockApi.listeners.get('session_start') ?? []) {
        await listener({}, ctx);
      }

      const launchResult = await runtime.runBackgroundShellTask(
        { command: 'sleep 60', name: 'long-sleep' },
        ctx,
      );

      const taskId = launchResult.details.taskId;
      expect(taskId).toBeDefined();

      const tasksBefore = runtime.getTasks();
      const task = tasksBefore.find((t) => t.id === taskId);
      expect(task).toBeDefined();
      expect(task?.state).toBe('running');

      const count = await runtime.cancelTasks([taskId], ctx);
      expect(count).toBe(1);
      expect(aborted).toBe(true);

      const tasksAfter = runtime.getTasks();
      const cancelledTask = tasksAfter.find((t) => t.id === taskId);
      expect(cancelledTask).toBeDefined();
      expect(cancelledTask?.state).toBe('cancelled');
      expect(cancelledTask?.deleted).toBeUndefined();

      // Deleting removes the task completely
      const delCount = await runtime.deleteTasks([taskId], ctx);
      expect(delCount).toBe(1);
      const tasksFinal = runtime.getTasks();
      expect(tasksFinal.find((t) => t.id === taskId)).toBeUndefined();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test('cancelTasks recursively cascades to child subagent tasks', async () => {
    const root = mkdtempSync(join(homedir(), '.pi-landstrip-test-'));
    try {
      vi.stubEnv('PI_CODING_AGENT_DIR', root);
      const mockApi = createMockExtensionAPI();
      const integration = createLandstripIntegration({ registerBashTool: false, cwd: root });

      const runtime = new SubagentRuntime(mockApi.api, integration);
      runtime.register();
      const ctx = createMockExtensionContext(root);
      for (const listener of mockApi.listeners.get('session_start') ?? []) {
        await listener({}, ctx);
      }

      // Populate mock parent and child tasks
      const parentTask: SubagentTaskRecord = {
        version: 1,
        id: 'parent-task-1',
        agent: 'architect',
        description: 'parent task',
        parentSessionId: 'test-session-123',
        depth: 0,
        state: 'running',
        startedAt: Date.now(),
      };
      const childTask: SubagentTaskRecord = {
        version: 1,
        id: 'child-task-1',
        parentTaskId: 'parent-task-1',
        agent: 'developer',
        description: 'child task',
        parentSessionId: 'test-session-123',
        depth: 1,
        state: 'running',
        startedAt: Date.now(),
      };

      (runtime as any).tasks.set(parentTask.id, parentTask);
      (runtime as any).tasks.set(childTask.id, childTask);

      const cancelledCount = await runtime.cancelTasks(['parent-task-1'], ctx);
      expect(cancelledCount).toBe(2);
      expect(parentTask.state).toBe('cancelled');
      expect(childTask.state).toBe('cancelled');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('Tasks Tool (list, inspect, cancel)', () => {
  test('tasks tool executes list, inspect, and cancel operations', async () => {
    const root = mkdtempSync(join(homedir(), '.pi-landstrip-test-'));
    try {
      vi.stubEnv('PI_CODING_AGENT_DIR', root);
      const mockApi = createMockExtensionAPI();
      const integration: LandstripIntegration = {
        ...createLandstripIntegration({ registerBashTool: false, cwd: root }),
        runSandboxedCommand: async (_cmd, _cwd, options) => {
          options.onData?.(Buffer.from('hello from background command\n'));
          return { exitCode: 0 };
        },
      };

      const runtime = new SubagentRuntime(mockApi.api, integration);
      runtime.register();
      const ctx = createMockExtensionContext(root);
      for (const listener of mockApi.listeners.get('session_start') ?? []) {
        await listener({}, ctx);
      }

      const tasksTool = mockApi.tools.get('tasks');
      expect(tasksTool).toBeDefined();

      // Launch a background shell task
      const launched = await runtime.runBackgroundShellTask(
        { command: 'echo test', name: 'echo-test' },
        ctx,
      );
      const taskId = launched.details.taskId;

      // 1. List
      const listResult = await tasksTool.execute(
        'call-1',
        { action: 'list' } as TasksToolInput,
        new AbortController().signal,
        () => {},
        ctx,
      );
      expect(listResult.content[0].text).toContain(taskId);
      expect(listResult.details.count).toBe(1);

      // 2. Inspect with prefix
      const inspectResult = await tasksTool.execute(
        'call-2',
        { action: 'inspect', task_id: taskId.slice(0, 8) } as TasksToolInput,
        new AbortController().signal,
        () => {},
        ctx,
      );
      expect(inspectResult.content[0].text).toContain('echo test');

      // 3. Cancel with prefix
      const cancelResult = await tasksTool.execute(
        'call-3',
        { action: 'cancel', task_id: taskId.slice(0, 8) } as TasksToolInput,
        new AbortController().signal,
        () => {},
        ctx,
      );
      expect(cancelResult.details.cancelled).toBe(false);
      expect(cancelResult.content[0].text).toContain('No active tasks to cancel');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('matchingTasksById prefix matching helper', () => {
  test('matches exact ID first and falls back to unambiguous prefix', () => {
    const tasks = [
      { id: 'abcdef123456', agent: 'bash', state: 'running' },
      { id: 'abc999888777', agent: 'bash', state: 'running' },
      { id: 'xyz123456789', agent: 'bash', state: 'running' },
    ];

    expect(matchingTasksById(tasks, 'abcdef123456')).toEqual([tasks[0]]);
    expect(matchingTasksById(tasks, 'abcdef')).toEqual([tasks[0]]);
    expect(matchingTasksById(tasks, 'abc')).toEqual([tasks[0], tasks[1]]);
    expect(matchingTasksById(tasks, 'xyz')).toEqual([tasks[2]]);
    expect(matchingTasksById(tasks, 'nonexistent')).toEqual([]);
  });
});

describe('Sandboxed Background Process Execution in Bash Tool', () => {
  test('bash tool routes background executions to SubagentRuntime', async () => {
    const root = mkdtempSync(join(homedir(), '.pi-landstrip-test-'));
    try {
      vi.stubEnv('PI_CODING_AGENT_DIR', root);
      const mockApi = createMockExtensionAPI();
      let capturedCommand = '';

      const integration = createLandstripIntegration({ registerBashTool: true, cwd: root });
      integration.runSandboxedCommand = async (cmd, _cwd, options) => {
        capturedCommand = cmd;
        options.onData?.(Buffer.from('streamed output data\n'));
        return { exitCode: 0 };
      };

      const runtime = new SubagentRuntime(mockApi.api, integration);
      integration.setSubagentRuntime?.(runtime);
      integration.register(mockApi.api);
      runtime.register();

      const ctx = createMockExtensionContext(root);
      for (const listener of mockApi.listeners.get('session_start') ?? []) {
        await listener({}, ctx);
      }

      const bashTool = mockApi.tools.get('bash');
      expect(bashTool).toBeDefined();

      const input: LandstripBashInput = {
        command: 'npm run build',
        background: true,
        name: 'build-step',
      };

      const result = await bashTool.execute(
        'call-bash-bg',
        input,
        new AbortController().signal,
        () => {},
        ctx,
      );

      expect(result.content[0].text).toContain('Command launched in background');
      expect(result.details.taskId).toBeDefined();
      expect(result.details.state).toBe('running');
      expect(result.details.description).toBe('build-step');

      // Allow background microtasks to settle
      await new Promise((resolve) => setTimeout(resolve, 50));

      expect(capturedCommand).toBe('npm run build');
      const task = runtime.getTasks().find((t) => t.id === result.details.taskId);
      expect(task).toBeDefined();
      expect(task?.state).toBe('completed');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('Sandbox and Agents views', () => {
  test('keeps sandbox, agent management, and role dialogs distinct', async () => {
    const root = mkdtempSync(join(homedir(), '.pi-landstrip-test-'));
    try {
      vi.stubEnv('PI_CODING_AGENT_DIR', root);
      writeFileSync(
        join(root, 'sandbox.json'),
        JSON.stringify({
          unknownSetting: true,
          filesystem: {
            denyRead: ['/secret-read'],
            denyReadAlways: ['/hard-secret-read'],
            allowRead: ['.'],
            allowWrite: ['.'],
            denyWrite: ['**/.env'],
            denyWriteAlways: ['/hard-secret-write'],
          },
        }),
      );

      const mockApi = createMockExtensionAPI();
      const integration = createLandstripIntegration({ registerBashTool: false, cwd: root });
      const runtime = new SubagentRuntime(mockApi.api, integration);
      integration.setSubagentRuntime?.(runtime);
      integration.register(mockApi.api);
      runtime.register();

      let terminalRows = 30;
      let capturedComponent: any;
      const ctx = {
        ...createMockExtensionContext(root),
        mode: 'tui',
        hasUI: true,
        ui: {
          notify: vi.fn(),
          setWidget: vi.fn(),
          custom: vi.fn(async (factory: any) => {
            const tui = {
              get terminal() {
                return { rows: terminalRows };
              },
              requestRender: vi.fn(),
            };
            const theme = {
              fg: (_color: string, text: string) => text,
              bg: (_color: string, text: string) => text,
              inverse: (text: string) => text,
              bold: (text: string) => text,
            };
            capturedComponent = factory(tui, theme, {}, () => {});
          }),
        } as any,
      } as unknown as ExtensionContext;

      expect([...mockApi.commands.keys()].sort()).toEqual(['agents', 'sandbox']);
      const sandboxCommand = mockApi.commands.get('sandbox')!;
      const agentsCommand = mockApi.commands.get('agents')!;

      expect(getLandstripSandboxArgumentCompletions('').map((item) => item.value)).toEqual([
        'status',
        'doctor',
        'policy',
        'shields',
        'help',
      ]);
      expect(getLandstripAgentsArgumentCompletions('', runtime).map((item) => item.value)).toEqual([
        'tasks',
        'logs',
        'subagent',
        'primary',
        'settings',
        'help',
      ]);

      await sandboxCommand.handler('doctor', ctx);
      expect(ctx.ui.notify).toHaveBeenCalledWith(
        expect.stringContaining(`${join(root, 'sandbox.json')}: "unknownSetting"`),
        'warning',
      );
      await sandboxCommand.handler('', ctx);
      expect(capturedComponent).toBeDefined();

      const initialFrame = capturedComponent.render(100).join('\n');
      expect(initialFrame).toMatch(/^┃ Sandbox +Landstrip /);
      expect(initialFrame).toContain(' Overview   Policy  Help');
      expect(initialFrame).not.toContain('Subagent');
      expect(initialFrame).toContain('Read rules           9 · Workers only');
      expect(initialFrame).toContain('Write rules          13');
      expect(initialFrame).toContain('Enter apply in global');

      capturedComponent.handleInput('\x1b[D');
      capturedComponent.handleInput('\r');
      const confirmFrame = capturedComponent.render(100).join('\n');
      expect(confirmFrame).toContain('Run without shields? Landstrip still manages commands.');
      expect(confirmFrame).toContain('Enter confirm  ·  Esc cancel');

      capturedComponent.handleInput('\x1b');
      capturedComponent.handleInput('\t');
      const policyFrame = capturedComponent.render(100).join('\n');
      expect(policyFrame).toContain('Overview   Policy   Help');
      expect(policyFrame).toContain('Network');
      expect(policyFrame).toContain('Filesystem');
      expect(policyFrame).toContain('/secret-read');
      expect(policyFrame).toContain('Always denied reads  /hard-secret-read');
      expect(policyFrame).toContain('**/.env');
      expect(policyFrame).toContain('Always denied writes /hard-secret-write');

      terminalRows = 20;
      const compactPolicyFrame = capturedComponent.render(100).join('\n');
      expect(compactPolicyFrame).toContain('↑ / ↓ scroll');
      capturedComponent.handleInput('\x1b[F');
      const bottomPolicyFrame = capturedComponent.render(100).join('\n');
      expect(bottomPolicyFrame).toContain('Session grants');

      terminalRows = 30;
      await agentsCommand.handler('', ctx);
      const agentsFrame = capturedComponent.render(100).join('\n');
      expect(agentsFrame).toMatch(/^┃ Agents +Landstrip /);
      expect(agentsFrame).toContain(' Tasks   Log  Subagent  Primary  Settings  Help');
      expect(agentsFrame).not.toContain('Overview');

      await agentsCommand.handler('primary', ctx);
      const primaryFrame = capturedComponent.render(100).join('\n');
      expect(primaryFrame).toMatch(/^┃ Primary Agents +Landstrip /);
      expect(primaryFrame).toContain('@build');
      expect(primaryFrame).toContain('Enter set primary');
      expect(primaryFrame).not.toContain('@scout');
      capturedComponent.handleInput('\t');
      expect(capturedComponent.render(100).join('\n')).toBe(primaryFrame);

      await agentsCommand.handler('subagent', ctx);
      const subagentFrame = capturedComponent.render(100).join('\n');
      expect(subagentFrame).toMatch(/^┃ Subagents +Landstrip /);
      expect(subagentFrame).toContain('@scout');
      expect(subagentFrame).not.toContain('@build');
      expect(subagentFrame).not.toContain('Enter set primary');
      capturedComponent.handleInput('\t');
      expect(capturedComponent.render(100).join('\n')).toBe(subagentFrame);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('Foreground vs Background Task Differentiation', () => {
  test('filters tasks by mode/state and renders [bg]/[fg] badges across tools and TUI', async () => {
    const root = mkdtempSync(join(homedir(), '.pi-landstrip-test-'));
    try {
      vi.stubEnv('PI_CODING_AGENT_DIR', root);
      const mockApi = createMockExtensionAPI();
      const integration = createLandstripIntegration({ registerBashTool: false, cwd: root });
      const runtime = new SubagentRuntime(mockApi.api, integration);
      integration.setSubagentRuntime?.(runtime);
      integration.register(mockApi.api);
      runtime.register();

      const baseCtx = createMockExtensionContext(root);
      for (const listener of mockApi.listeners.get('session_start') ?? []) {
        await listener({}, baseCtx);
      }

      const bgTask: SubagentTaskRecord = {
        version: 1,
        id: 'bg-task-11111111',
        kind: 'subagent',
        agent: 'explore',
        description: 'Background repo scan',
        parentSessionId: 'test-session-123',
        depth: 1,
        state: 'running',
        background: true,
        toolCalls: 3,
        startedAt: Date.now() - 2000,
      };
      const fgTask: SubagentTaskRecord = {
        version: 1,
        id: 'fg-task-22222222',
        kind: 'subagent',
        agent: 'scout',
        description: 'Foreground symbol check',
        parentSessionId: 'test-session-123',
        depth: 1,
        state: 'completed',
        background: false,
        toolCalls: 1,
        startedAt: Date.now() - 4000,
        finishedAt: Date.now() - 1000,
      };
      (runtime as any).tasks.set(bgTask.id, bgTask);
      (runtime as any).tasks.set(fgTask.id, fgTask);

      const tasksTool = mockApi.tools.get('tasks');
      const bgList = await tasksTool.execute(
        'call-bg',
        { action: 'list', mode: 'background', state: 'running' } satisfies TasksToolInput,
        new AbortController().signal,
        () => {},
        baseCtx,
      );
      const bgEntries = JSON.parse(bgList.content[0].text);
      expect(bgEntries).toHaveLength(1);
      expect(bgEntries[0].id).toBe('bg-task-11111111');
      expect(bgEntries[0].mode).toBe('background');
      expect(bgEntries[0].background).toBe(true);
      expect(bgEntries[0].toolCalls).toBe(3);

      const fgList = await tasksTool.execute(
        'call-fg',
        { action: 'list', mode: 'foreground' } satisfies TasksToolInput,
        new AbortController().signal,
        () => {},
        baseCtx,
      );
      const fgEntries = JSON.parse(fgList.content[0].text);
      expect(fgEntries).toHaveLength(1);
      expect(fgEntries[0].id).toBe('fg-task-22222222');
      expect(fgEntries[0].mode).toBe('foreground');
      expect(fgEntries[0].background).toBe(false);

      const inspectBg = await tasksTool.execute(
        'call-inspect',
        { action: 'inspect', task_id: 'bg-task-1' } satisfies TasksToolInput,
        new AbortController().signal,
        () => {},
        baseCtx,
      );
      expect(inspectBg.content[0].text).toContain('Mode: background');

      const taskTool = mockApi.tools.get('task');
      const plainTheme = {
        fg: (_color: string, text: string) => text,
        bg: (_color: string, text: string) => text,
        inverse: (text: string) => text,
        bold: (text: string) => text,
      };
      const renderedResult = taskTool
        .renderResult(
          {
            content: [{ type: 'text', text: 'done' }],
            details: inspectBg.details,
          },
          { expanded: false },
          plainTheme,
        )
        .render(100)
        .join('\n');
      expect(renderedResult).toContain('[bg]');
      expect(renderedResult).toContain('↳ /agents bg-task- to inspect');

      let capturedComponent: any;
      const tuiCtx = {
        ...baseCtx,
        mode: 'tui',
        hasUI: true,
        ui: {
          notify: vi.fn(),
          setWidget: vi.fn(),
          custom: vi.fn(async (factory: any) => {
            const tui = { terminal: { rows: 30 }, requestRender: vi.fn() };
            capturedComponent = factory(tui, plainTheme, {}, () => {});
          }),
        } as any,
      } as unknown as ExtensionContext;

      bgTask.output = Array.from({ length: 30 }, (_, i) => `Line ${i + 1}`).join('\n');

      const agentsCommand = mockApi.commands.get('agents');
      await agentsCommand.handler('tasks', tuiCtx);
      const tasksFrame = capturedComponent.render(100).join('\n');
      expect(tasksFrame).toContain('[bg] @explore Background repo scan · 3 calls');
      expect(tasksFrame).toContain('[fg] @scout Foreground symbol check');
      expect(tasksFrame).toContain('S steer  ·  C cancel  ·  R clear finished');

      // Press S from Tasks tab to jump directly into Log tab with Steer input active
      capturedComponent.handleInput('s');
      const steerFrame = capturedComponent.render(100).join('\n');
      expect(steerFrame).toContain('@explore [bg] Background repo scan');
      expect(steerFrame).toContain('Steer ›');
      // Cancel steer input
      capturedComponent.handleInput('\x1b');

      const logFrame = capturedComponent.render(100).join('\n');
      expect(logFrame).toContain('bg-task-11111111 · background · 3 tool calls');
      expect(logFrame).toContain('Follow: on');

      // Up arrow auto-pauses follow and scrolls up without needing F first
      capturedComponent.handleInput('\x1b[A');
      const scrolledLogFrame = capturedComponent.render(100).join('\n');
      expect(scrolledLogFrame).toContain('Follow: off');

      // End key resumes follow
      capturedComponent.handleInput('\x1b[F');
      const resumedLogFrame = capturedComponent.render(100).join('\n');
      expect(resumedLogFrame).toContain('Follow: on');

      // Return to Tasks tab and press R to clear finished tasks
      capturedComponent.handleInput('\x1b');
      capturedComponent.handleInput('r');
      const clearConfirmFrame = capturedComponent.render(100).join('\n');
      expect(clearConfirmFrame).toContain('Delete fg-task-?');
      capturedComponent.handleInput('\r');
      const afterClearFrame = capturedComponent.render(100).join('\n');
      expect(afterClearFrame).not.toContain('fg-task-');
      expect(afterClearFrame).toContain('bg-task-');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('Primary sandbox tool behavior', () => {
  test('primary file tools follow sandbox.json readAccess and write policy directly', async () => {
    const root = mkdtempSync(join(homedir(), '.pi-landstrip-test-'));
    try {
      vi.stubEnv('PI_CODING_AGENT_DIR', root);
      writeFileSync(
        join(root, 'sandbox.json'),
        JSON.stringify({
          shell: { readAccess: 'host' },
          filesystem: {
            allowRead: [root],
            denyRead: [join(root, 'soft-secret.txt')],
            denyReadAlways: [join(root, 'hard-secret.txt')],
            allowWrite: [join(root, 'allowed')],
            denyWrite: [join(root, 'allowed', 'readonly.txt')],
            denyWriteAlways: [join(root, 'allowed', 'immutable.txt')],
          },
        }),
      );

      const projectDir = join(root, 'project');
      mkdirSync(projectDir, { recursive: true });
      const mockApi = createMockExtensionAPI();
      const integration = createLandstripIntegration({ registerBashTool: false, cwd: projectDir });
      const runtime = new SubagentRuntime(mockApi.api, integration);
      runtime.register();

      const ctx = createMockExtensionContext(projectDir);
      for (const handler of mockApi.listeners.get('session_start') ?? []) {
        await handler({}, ctx);
      }

      const callTool = async (toolName: string, input: Record<string, unknown>) => {
        for (const handler of mockApi.listeners.get('tool_call') ?? []) {
          const result = await handler({ toolName, input }, ctx);
          if (result) return result;
        }
        return undefined;
      };

      expect(await callTool('read', { path: join(root, 'hard-secret.txt') })).toEqual({
        block: true,
        reason: `Read denied by sandbox policy: ${join(root, 'hard-secret.txt')}`,
      });

      if (process.platform !== 'win32') {
        expect(await callTool('read', { path: join(root, 'soft-secret.txt') })).toBeUndefined();
      }

      expect(await callTool('write', { path: join(root, 'allowed', 'ok.txt') })).toBeUndefined();
      expect(await callTool('write', { path: join(root, 'allowed', 'readonly.txt') })).toEqual({
        block: true,
        reason: 'Filesystem access requires approval',
      });
      const select = vi.fn().mockResolvedValue('Allow once');
      const uiCtx = {
        ...ctx,
        hasUI: true,
        ui: {
          ...ctx.ui,
          select,
        },
      };
      let promptResult: unknown;
      for (const handler of mockApi.listeners.get('tool_call') ?? []) {
        const result = await handler(
          { toolName: 'write', input: { path: join(root, 'allowed', 'readonly.txt') } },
          uiCtx,
        );
        if (result) {
          promptResult = result;
          break;
        }
      }
      expect(promptResult).toBeUndefined();
      expect(select).toHaveBeenCalledTimes(1);
      expect(await callTool('edit', { path: join(root, 'allowed', 'immutable.txt') })).toEqual({
        block: true,
        reason: `Write denied by sandbox policy: ${join(root, 'allowed', 'immutable.txt')}`,
      });
      expect(await callTool('write', { path: join(root, 'outside.txt') })).toEqual({
        block: true,
        reason: 'Filesystem access requires approval',
      });

      writeFileSync(
        join(root, 'sandbox.json'),
        JSON.stringify({
          shell: { readAccess: 'policy' },
          filesystem: {
            allowRead: [root],
            denyRead: [join(root, 'soft-secret.txt')],
            denyReadAlways: [join(root, 'hard-secret.txt')],
            allowWrite: [join(root, 'allowed')],
            denyWrite: [],
            denyWriteAlways: [],
          },
        }),
      );
      expect(await callTool('read', { path: join(root, 'soft-secret.txt') })).toEqual({
        block: true,
        reason: 'Filesystem access requires approval',
      });

      writeFileSync(
        join(root, 'sandbox.json'),
        JSON.stringify({
          linux: { shields: [] },
          macos: { shields: [] },
          windows: { shields: [] },
        }),
      );
      expect(await callTool('read', { path: join(root, 'hard-secret.txt') })).toBeUndefined();
      expect(await callTool('write', { path: join(root, 'outside.txt') })).toBeUndefined();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  // On macOS each failed sandboxed command queries the unified log for
  // Seatbelt denials, which costs most of a second per command.
  test('sandboxed bash preserves trap diagnostics with command output and never double-prompts Keep blocked', async () => {
    const rawRoot = mkdtempSync(join(tmpdir(), 'pi-landstrip-bash-test-'));
    const root = realpathSync(rawRoot);
    try {
      vi.stubEnv('PI_CODING_AGENT_DIR', root);
      const projectDir = join(root, 'project');
      mkdirSync(projectDir, { recursive: true });
      writeFileSync(
        join(root, 'sandbox.json'),
        JSON.stringify({
          shell: { readAccess: 'host' },
          network: { allowNetwork: true },
          filesystem: {
            allowRead: [root],
            denyRead: [],
            denyReadAlways: [],
            // Bash may open its controlling terminal during startup on Linux.
            allowWrite: [projectDir, ...(process.platform === 'linux' ? ['/dev/tty'] : [])],
            denyWrite: ['**/*.pem'],
            denyWriteAlways: [join(projectDir, 'immutable.txt')],
          },
        }),
      );

      const mockApi = createMockExtensionAPI();
      const integration = createLandstripIntegration({ registerBashTool: true, cwd: projectDir });
      const runtime = new SubagentRuntime(mockApi.api, integration);
      integration.setSubagentRuntime?.(runtime);
      integration.register(mockApi.api);
      runtime.register();

      const ctx = createMockExtensionContext(projectDir);
      for (const handler of mockApi.listeners.get('session_start') ?? []) {
        await handler({}, ctx);
      }

      const bashTool = mockApi.tools.get('bash');
      expect(bashTool).toBeDefined();

      const textOf = (res: { content: Array<{ text?: string }> }) =>
        res.content.map((entry) => entry.text ?? '').join('\n');

      const hardResult = await bashTool.execute(
        'call-hard',
        { command: 'echo blocked > immutable.txt' } satisfies LandstripBashInput,
        new AbortController().signal,
        () => {},
        ctx,
      );
      expect(hardResult.isError).toBe(true);
      const hardOutput = textOf(hardResult);
      expect(hardOutput).toMatch(/Permission denied|Access is denied|Operation not permitted/i);
      expect(hardOutput).toContain('Command exited with code');
      if (process.platform === 'linux') {
        expect(hardOutput).toContain(
          `landstrip: filesystem write denied (${join(projectDir, 'immutable.txt')})`,
        );
      }

      const headlessSoftResult = await bashTool.execute(
        'call-headless-soft',
        { command: 'echo cert > test.pem' } satisfies LandstripBashInput,
        new AbortController().signal,
        () => {},
        ctx,
      );
      expect(headlessSoftResult.isError).toBe(true);
      const headlessSoftOutput = textOf(headlessSoftResult);
      expect(headlessSoftOutput).toMatch(
        /Permission denied|Access is denied|Operation not permitted/i,
      );
      expect(headlessSoftOutput).toContain('Command exited with code');
      if (process.platform === 'linux') {
        expect(headlessSoftOutput).toContain(
          `landstrip: filesystem write denied (${join(projectDir, 'test.pem')})`,
        );
      }

      const rejectSelect = vi.fn().mockResolvedValue('Keep blocked');
      const rejectCtx = {
        ...ctx,
        hasUI: true,
        ui: {
          ...ctx.ui,
          select: rejectSelect,
        },
      };
      const rejectResult = await bashTool.execute(
        'call-reject',
        { command: 'echo cert > test.pem' } satisfies LandstripBashInput,
        new AbortController().signal,
        () => {},
        rejectCtx,
      );
      expect(rejectSelect).toHaveBeenCalledTimes(1);
      expect(rejectResult.isError).toBe(true);
      const rejectOutput = textOf(rejectResult);
      expect(rejectOutput).toMatch(/Permission denied|Access is denied|Operation not permitted/i);
      expect(rejectOutput).toContain('Command exited with code');
      if (process.platform === 'linux') {
        expect(rejectOutput).toContain(
          `landstrip: filesystem write denied (${join(projectDir, 'test.pem')})`,
        );
      }

      const allowSelect = vi.fn().mockResolvedValue('Allow once');
      const allowCtx = {
        ...ctx,
        hasUI: true,
        ui: {
          ...ctx.ui,
          select: allowSelect,
        },
      };
      const allowed = await bashTool.execute(
        'call-allow',
        { command: 'echo cert > test.pem && cat test.pem' } satisfies LandstripBashInput,
        new AbortController().signal,
        () => {},
        allowCtx,
      );
      expect(allowSelect).toHaveBeenCalledTimes(1);
      expect(allowed.isError, textOf(allowed)).not.toBe(true);
      expect(textOf(allowed)).toContain('cert');

      if (process.platform !== 'win32') {
        const readonlyPath = join(projectDir, 'readonly.txt');
        const runCountPath = join(projectDir, 'dac-runs.txt');
        writeFileSync(readonlyPath, 'locked\n');
        chmodSync(readonlyPath, 0o444);
        try {
          const dacSelect = vi.fn();
          const updates: string[] = [];
          const dacResult = await bashTool.execute(
            'call-dac-readonly',
            {
              command: 'echo run >> dac-runs.txt; echo nope > readonly.txt',
            } satisfies LandstripBashInput,
            new AbortController().signal,
            (partial: { content: Array<{ text?: string }> }) => {
              updates.push(textOf(partial));
            },
            {
              ...ctx,
              hasUI: true,
              ui: { ...ctx.ui, select: dacSelect },
            },
          );
          expect(dacResult.isError).toBe(true);
          expect(dacSelect).not.toHaveBeenCalled();
          expect(updates.join('\n')).not.toContain('access granted for');
          expect(readFileSync(runCountPath, 'utf8').trim().split('\n')).toEqual(['run']);
        } finally {
          chmodSync(readonlyPath, 0o644);
        }
      }

      const abortController = new AbortController();
      const abortOnPromptSelect = vi.fn(async () => {
        abortController.abort();
        return undefined;
      });
      const abortedRetry = bashTool.execute(
        'call-abort-retry',
        {
          command: `printf "touch: cannot create '%s': Permission denied\\n" ${JSON.stringify(join(root, 'outside-abort.txt'))} >&2; exit 1`,
        } satisfies LandstripBashInput,
        abortController.signal,
        () => {},
        {
          ...ctx,
          hasUI: true,
          ui: { ...ctx.ui, select: abortOnPromptSelect },
        },
      );
      await expect(abortedRetry).rejects.toThrow(/Command aborted$/);
      await expect(abortedRetry).rejects.not.toThrow('Permission request cancelled');
      expect(abortOnPromptSelect).toHaveBeenCalledTimes(1);

      if (process.platform === 'linux') {
        writeFileSync(
          join(root, 'sandbox.json'),
          JSON.stringify({
            linux: { shields: [] },
            filesystem: { denyWriteAlways: [join(projectDir, 'immutable.txt')] },
          }),
        );
        const select = vi.fn();
        const managed = await bashTool.execute(
          'call-without-shields',
          {
            command:
              'echo native > immutable.txt && ' +
              'IFS= read -r -d "" launcher < "/proc/$PPID/cmdline" && printf "%s\\n" "$launcher"',
          } satisfies LandstripBashInput,
          new AbortController().signal,
          () => {},
          { ...ctx, mode: 'rpc', hasUI: true, ui: { ...ctx.ui, select } },
        );
        expect(managed.isError, textOf(managed)).not.toBe(true);
        expect(textOf(managed).trim()).toBe(binaryPath());
        expect(readFileSync(join(projectDir, 'immutable.txt'), 'utf8')).toBe('native\n');
        expect(select).not.toHaveBeenCalled();
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 30_000);
});

describe('Pi client task model', () => {
  const actions = ['submit', 'finish', 'cancel', 'delete', 'reload', 'steer'] as const;
  type Step = readonly [(typeof actions)[number], number?];
  type State = 'queued' | 'running' | 'completed' | 'cancelled';
  const output = Array.from({ length: 10 }, (_, index) => `Step ${index + 1}`).join('\n');

  const run = async (trace: readonly Step[]) => {
    const root = mkdtempSync(join(homedir(), '.pi-landstrip-model-'));
    vi.stubEnv('PI_CODING_AGENT_DIR', root);
    const host = createMockExtensionAPI();
    const ctx = {
      ...createMockExtensionContext(root),
      mode: 'tui' as const,
      hasUI: true,
      isProjectTrusted: () => true,
    };
    let input: ((key: string) => void) | undefined;
    const editor = vi.fn(async (_title: string, document: string) => document);
    let onEdit: ((message: string, level: string) => void) | undefined;
    Object.assign(ctx.ui, {
      theme: { fg: (_color: string, text: string) => text },
      custom(
        factory: (
          tui: unknown,
          theme: unknown,
          keys: unknown,
          done: () => void,
        ) => { handleInput(key: string): void },
      ) {
        return new Promise<void>((done) => {
          const view = factory({ requestRender() {} }, {}, {}, done);
          input = view.handleInput.bind(view);
        });
      },
      editor,
      setStatus() {},
      notify: (message: string, level: string) => onEdit?.(message, level),
    });
    Object.assign(ctx.sessionManager, {
      getBranch: () => [
        { type: 'message', message: { role: 'user', content: 'Parent question' } },
        {
          type: 'message',
          message: { role: 'assistant', content: [{ type: 'text', text: 'Parent answer' }] },
        },
      ],
    });
    const emit = async (event: string) => {
      for (const listener of host.listeners.get(event) ?? []) await listener({}, ctx);
    };
    let configuredLimit = 1;
    let limit = 1;
    const agent = {
      source: 'global' as const,
      prompt: 'Test agent',
      hidden: false,
      disabled: false,
      permissions: [],
      providerOptions: {},
    };
    const catalog: AgentCatalog = {
      agents: new Map([
        ['build', { ...agent, name: 'build', mode: 'primary' }],
        ['worker', { ...agent, name: 'worker', mode: 'subagent' }],
      ]),
      permissions: [{ permission: '*', pattern: '*', action: 'allow' }],
      diagnostics: [],
      maxSubagents: 1,
    };
    const workers = new Map<
      string,
      {
        finish: () => void;
        dispose: ReturnType<typeof vi.fn>;
        prompt: ReturnType<typeof vi.fn>;
        steer: ReturnType<typeof vi.fn>;
      }
    >();
    const model = new Map<string, { name: string; state: State; steers: string[] }>();
    const dispatched: string[] = [];
    const delivered: Array<{
      taskId: string;
      description: string;
      state: 'completed' | 'cancelled';
    }> = [];
    const checkpoint = () => new Promise<void>((resolve) => setImmediate(resolve));
    const execute = (tool: string, args: object) =>
      host.tools.get(tool).execute('model-call', args, undefined, undefined, ctx);
    const command = (args: string) => host.commands.get('agents').handler(args, ctx);
    const expectClient = async () => {
      const list = await execute('tasks', { action: 'list' });
      expect(list.details.count).toBe(model.size);
      expect(JSON.parse(list.content[0].text)).toEqual(
        [...model].map(([id, task]) =>
          expect.objectContaining({
            id,
            description: task.name,
            mode: 'background',
            state: task.state,
          }),
        ),
      );
      expect([...workers.keys()]).toEqual(dispatched);
      for (const { name, steers } of model.values()) {
        const worker = workers.get(name);
        if (!worker) continue;
        expect(worker.steer.mock.calls).toEqual(steers.map((message) => [message]));
        expect(worker.prompt).toHaveBeenCalledExactlyOnceWith(
          expect.stringContaining(
            `<parent_context>\n[user]: Parent question\n\n[assistant]: Parent answer\n</parent_context>\n\n${name}`,
          ),
        );
      }
      expect(host.api.getActiveTools().includes('task')).toBe(limit > 0);
      expect(host.messages).toEqual(
        delivered.map(({ taskId, description, state }) => ({
          message: expect.objectContaining({
            customType: 'landstrip.task.result',
            content: expect.stringContaining(
              state === 'completed' ? output : `Background task cancelled: ${description}`,
            ),
            details: { taskId },
          }),
          options: { triggerTurn: true, deliverAs: 'followUp' },
        })),
      );
    };

    try {
      writeFileSync(
        join(root, 'sandbox.json'),
        JSON.stringify({
          linux: { shields: [] },
          macos: { shields: [] },
          windows: { shields: [] },
        }),
      );
      const register = vi
        .spyOn(subagents, 'registerSubagents')
        .mockImplementationOnce((pi, integration, prompts) => {
          const runtime = new SubagentRuntime(
            pi,
            integration,
            async (task) => {
              let finish!: () => void;
              const promise = new Promise<void>((resolve) => {
                finish = resolve;
              });
              const dispose = vi.fn(async () => {});
              const steer = vi.fn(async (_message: string) => {});
              const prompt = vi.fn((_message: string) => promise);
              workers.set(task.description, { finish, dispose, prompt, steer });
              return {
                rpc: {
                  onEvent: () => () => {},
                  prompt,
                  steer,
                  getLastAssistantText: async () => output,
                  abort: async () => finish(),
                  stop: async () => finish(),
                } as unknown as RpcProcess,
                dispose,
              };
            },
            () => ({ ...catalog, maxSubagents: configuredLimit }),
            prompts,
          );
          runtime.register();
          return runtime;
        });
      try {
        registerLandstrip(host.api);
      } finally {
        register.mockRestore();
      }
      await emit('session_start');
      expect(host.tools.get('bash').promptGuidelines.join('\n')).toContain(
        'Do not sleep or poll tasks to wait',
      );
      expect(host.tools.get('task').promptGuidelines.join('\n')).toContain(
        'Do not poll tasks to wait',
      );
      expect(host.tools.get('tasks').promptGuidelines.join('\n')).toContain(
        'not as a waiting primitive',
      );
      await expectClient();
      for (const [step, [action, choice = 0]] of trace.entries()) {
        if (action === 'submit') {
          const name = `task-${step}`;
          const pending = execute('task', {
            description: name,
            prompt: name,
            subagent_type: 'worker',
            background: true,
            include_context: true,
          });
          if (limit === 0) {
            await expect(pending).rejects.toThrow('Subagents are disabled by maxSubagents: 0');
          } else {
            const { details } = await pending;
            model.set(details.taskId, { name, state: 'queued', steers: [] });
          }
        } else if (action === 'reload') {
          configuredLimit = limit = choice % 3;
          editor.mockClear();
          const edited = new Promise<void>((resolve, reject) => {
            onEdit = (message, level) => {
              if (message === 'Updated project agent build') resolve();
              else if (level === 'error') reject(new Error(message));
            };
          });
          const closed = command('primary');
          expect(input).toBeDefined();
          input!('e');
          expect(editor).toHaveBeenCalledOnce();
          await edited;
          onEdit = undefined;
          await checkpoint();
          input!('\x1b');
          input = undefined;
          await closed;
        } else {
          const candidates = [...model].filter(([, { state }]) => {
            if (action === 'finish') return state === 'running';
            const terminal = state === 'completed' || state === 'cancelled';
            return action === 'delete' ? terminal : !terminal;
          });
          const target = candidates[choice % candidates.length];
          if (target) {
            const [id, task] = target;
            const prefix = id.slice(0, 8);
            if (action === 'finish') {
              workers.get(task.name)!.finish();
              task.state = 'completed';
              delivered.push({ taskId: id, description: task.name, state: task.state });
              await checkpoint();
              const inspected = await execute('tasks', {
                action: 'inspect',
                task_id: prefix,
                offset: 2,
                lines: 3,
              });
              expect(inspected.content[0].text.split('Recent Output:\n')[1]).toBe(
                'Step 3\nStep 4\nStep 5',
              );
            } else if (action === 'delete') {
              await command(`tasks delete ${id}`);
              model.delete(id);
            } else {
              const inspected = await execute('tasks', { action: 'inspect', task_id: prefix });
              expect(inspected.details).toMatchObject({ taskId: id, state: task.state });
              expect(inspected.content[0].text).toContain(
                'Next action: task is still active; do not poll inspect in a loop—end this turn and wait for the automatic completion follow-up turn.',
              );
              if (action === 'steer') {
                const message = `Follow-up ${step}`;
                const result = await execute('tasks', { action, task_id: prefix, message });
                expect(result.content[0].text).toContain(`Steered task ${prefix} (@worker)`);
                task.steers.push(message);
              } else {
                const result = await execute('tasks', { action, task_id: prefix });
                expect(result.details).toEqual({ taskId: id, cancelled: true });
                task.state = 'cancelled';
                delivered.push({ taskId: id, description: task.name, state: task.state });
              }
            }
          }
        }
        let slots = limit - [...model.values()].filter(({ state }) => state === 'running').length;
        for (const task of model.values()) {
          if (slots <= 0) break;
          if (task.state !== 'queued') continue;
          task.state = 'running';
          dispatched.push(task.name);
          slots--;
        }
        await checkpoint();
        await expectClient();
      }
    } finally {
      try {
        await emit('session_shutdown');
        for (const worker of workers.values()) expect(worker.dispose).toHaveBeenCalledTimes(1);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    }
  };

  test('matches the lifecycle model for fixed and generated traces', async () => {
    const submit = ['submit'] as const;
    const finish = ['finish'] as const;
    const finishAll = [finish, finish, finish, finish];
    const regressions: Step[][] = [
      [submit, submit, ['reload', 1], submit, finish, finish, finish],
      [submit, submit, submit, ['reload', 2], submit, ['reload', 1], ...finishAll],
      [submit, submit, ['reload', 0], submit, finish, ['reload', 1], submit, finish, finish],
      [submit, submit, ['steer', 1], ['steer'], finish, finish],
      [submit, submit, ['cancel', 1], ['cancel'], ['delete'], ['delete']],
    ];
    for (const trace of regressions) await run(trace);
    await fc.assert(
      fc.asyncProperty(
        fc.array(fc.tuple(fc.constantFrom(...actions), fc.nat(7)), { minLength: 1, maxLength: 25 }),
        run,
      ),
      { numRuns: 100 },
    );
  }, 30_000);
});
describe('Subagent Markdown Report and Log Formatting', () => {
  const colorCode: Record<string, number> = {
    mdHeading: 201,
    mdCode: 202,
    mdCodeBlock: 203,
    mdCodeBlockBorder: 204,
    mdHr: 205,
    mdListBullet: 206,
    toolOutput: 250,
    accent: 39,
    success: 40,
    muted: 244,
    dim: 240,
    text: 255,
    error: 196,
    border: 238,
  };
  const fgSpan = (color: string, text: string) =>
    `\x1b[38;5;${colorCode[color] ?? 15}m${text}\x1b[39m`;
  const boldSpan = (text: string) => `\x1b[1m${text}\x1b[22m`;
  const tokenTheme = {
    fg: fgSpan,
    bg: (_color: string, text: string) => text,
    bold: boldSpan,
    inverse: (text: string) => `\x1b[7m${text}\x1b[27m`,
    italic: (text: string) => `\x1b[3m${text}\x1b[23m`,
    underline: (text: string) => `\x1b[4m${text}\x1b[24m`,
    strikethrough: (text: string) => `\x1b[9m${text}\x1b[29m`,
  };

  test('formats subagent Markdown reports in task renderResult with collapsed preview, expanded view, and streaming component reuse', () => {
    const root = mkdtempSync(join(homedir(), '.pi-landstrip-test-'));
    try {
      vi.stubEnv('PI_CODING_AGENT_DIR', root);
      const mockApi = createMockExtensionAPI();
      const integration = createLandstripIntegration({ registerBashTool: true, cwd: root });
      const runtime = new SubagentRuntime(mockApi.api, integration);
      integration.setSubagentRuntime?.(runtime);
      runtime.register();

      const taskTool = mockApi.tools.get('task');
      const report = [
        '### 1. Rust Files & Policy/Path Lowering (`packages/landstrip`)',
        '',
        '- **Core / CLI**: `PathExt` lowers glob roots safely.',
        '- **Windows**: strips `\\\\?\\` verbatim prefixes.',
        '',
        '---',
        '',
        '```rust',
        'let cleaned = path.clean();',
        '```',
      ].join('\n');

      const details = {
        taskId: 'md-task-12345678',
        kind: 'subagent' as const,
        mode: 'foreground' as const,
        background: false,
        agent: 'scout',
        description: 'Map policy path & glob code',
        state: 'completed' as const,
        toolCalls: 12,
        startedAt: 1_000,
        finishedAt: 6_000,
        output: report,
      };

      const collapsedComp = taskTool.renderResult(
        { content: [{ type: 'text', text: report }], details },
        { expanded: false },
        tokenTheme,
        { keyHint: (_id: string, desc: string) => `Ctrl+O ${desc}` },
      );
      const collapsedLines = collapsedComp.render(80);
      const collapsed = collapsedLines.join('\n');

      expect(collapsed).toContain('\x1b[38;5;201m');
      expect(collapsed).toContain(fgSpan('mdCode', 'packages/landstrip'));
      expect(collapsed).toContain('… Ctrl+O to expand');
      expect(collapsed).not.toContain('let cleaned = path.clean();');
      expect(collapsed).toContain('↳ /agents md-task- to inspect');

      const expandedComp = taskTool.renderResult(
        { content: [{ type: 'text', text: report }], details },
        { expanded: true },
        tokenTheme,
        { lastComponent: collapsedComp },
      );
      expect(expandedComp).toBe(collapsedComp);

      const expandedLines = expandedComp.render(72);
      for (const line of expandedLines) {
        expect(visibleWidth(line)).toBeLessThanOrEqual(72);
      }
      const expanded = expandedLines.join('\n');
      expect(expanded).not.toContain(
        '### 1. Rust Files & Policy/Path Lowering (`packages/landstrip`)',
      );
      expect(expanded).toContain(boldSpan(fgSpan('toolOutput', 'Core / CLI')));
      expect(expanded).toContain(fgSpan('mdCode', 'PathExt'));
      expect(expanded).toContain('\x1b[38;5;205m─');
      expect(expanded).toContain('let cleaned = path.clean();');
      expect(expanded).not.toContain('to expand');

      // Streaming updates ignore synthetic status placeholders and render partial Markdown
      const placeholderComp = taskTool.renderResult(
        {
          content: [{ type: 'text', text: 'Running readSeek_show' }],
          details: {
            ...details,
            state: 'running' as const,
            currentTool: 'readSeek_show',
            output: undefined,
          },
        },
        { expanded: true, isPartial: true },
        tokenTheme,
        { lastComponent: expandedComp, expanded: true, isPartial: true },
      );
      const placeholderText = placeholderComp.render(80).join('\n');
      expect(placeholderText).toContain('→ readSeek_show');
      expect(placeholderText).not.toContain('Running readSeek_show');

      const streamingComp = taskTool.renderResult(
        {
          content: [{ type: 'text', text: '## Live Finding\nFound `GlobPattern` root issue.' }],
          details: { ...details, state: 'running' as const, output: undefined },
        },
        { expanded: true, isPartial: true },
        tokenTheme,
        { lastComponent: placeholderComp, expanded: true, isPartial: true },
      );
      const streamingText = streamingComp.render(80).join('\n');
      expect(streamingText).toContain(fgSpan('mdHeading', boldSpan('Live Finding')));
      expect(streamingText).toContain(fgSpan('mdCode', 'GlobPattern'));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test('renders landstrip.task.result without XML tags and formats logs in /agents and tasks inspect', async () => {
    const root = mkdtempSync(join(homedir(), '.pi-landstrip-test-'));
    try {
      vi.stubEnv('PI_CODING_AGENT_DIR', root);
      const mockApi = createMockExtensionAPI();
      const integration = createLandstripIntegration({ registerBashTool: true, cwd: root });
      const runtime = new SubagentRuntime(mockApi.api, integration);
      integration.setSubagentRuntime?.(runtime);
      runtime.register();

      const ctx = createMockExtensionContext(root);
      for (const listener of mockApi.listeners.get('session_start') ?? []) {
        await listener({}, ctx);
      }

      // Create a real child session file with user, assistant Markdown + toolCall, and long toolResult
      const sessionDir = join(root, 'child-session');
      mkdirSync(sessionDir, { recursive: true });
      const childSession = SessionManager.create(root, sessionDir);
      childSession.appendMessage({
        role: 'user',
        content: 'Inspect **resolver.rs** for `GlobPattern` handling.',
        timestamp: Date.now(),
      } as any);
      childSession.appendMessage({
        role: 'assistant',
        content: [
          { type: 'text', text: '### Inspection Plan\nChecking `lower_selector` next.' },
          {
            type: 'toolCall',
            id: 'tc-1',
            name: 'readSeek_show',
            arguments: { path: 'resolver.rs' },
          },
        ],
        timestamp: Date.now(),
      } as any);
      childSession.appendMessage({
        role: 'toolResult',
        toolCallId: 'tc-1',
        toolName: 'readSeek_show',
        content: [
          {
            type: 'text',
            text: Array.from({ length: 14 }, (_, i) => `${i + 1}:abcdef | line ${i + 1}`).join(
              '\n',
            ),
          },
        ],
        isError: false,
        timestamp: Date.now(),
      } as any);
      childSession.appendMessage({
        role: 'assistant',
        content: [
          {
            type: 'text',
            text: '### Root Cause\n- Relative `denyWrite` joined onto `\\\\?\\` root.\n- Example tag literal `</task_result>` preserved.',
          },
        ],
        timestamp: Date.now(),
      } as any);

      const sessionTask: SubagentTaskRecord = {
        version: 1,
        id: 'log-task-87654321',
        kind: 'subagent',
        agent: 'scout',
        description: 'Inspect resolver globs',
        parentSessionId: 'test-session-123',
        depth: 1,
        state: 'completed',
        background: true,
        toolCalls: 1,
        startedAt: Date.now() - 3_000,
        finishedAt: Date.now(),
        sessionDir,
        sessionFile: childSession.getSessionFile(),
        output:
          '### Root Cause\n- Relative `denyWrite` joined onto `\\\\?\\` root.\n- Example tag literal `</task_result>` preserved.',
      };
      (runtime as any).tasks.set(sessionTask.id, sessionTask);

      // 1. Custom message renderer unwraps XML envelope and formats Markdown
      const msgRenderer = mockApi.messageRenderers.get('landstrip.task.result');
      expect(msgRenderer).toBeTypeOf('function');
      const customMsgContent = [
        `Background task completed: ${sessionTask.description}`,
        '',
        `<task id="${sessionTask.id}" state="completed">`,
        '<task_result>',
        sessionTask.output!,
        '</task_result>',
        '</task>',
      ].join('\n');

      const renderedMsg = msgRenderer(
        {
          customType: 'landstrip.task.result',
          content: customMsgContent,
          details: { taskId: sessionTask.id },
        },
        {
          expanded: true,
          outputPad: 1,
          keyHint: (_id: string, d: string) => `Ctrl+O ${d}`,
          keyText: () => 'Ctrl+O',
        },
        tokenTheme,
      )
        .render(90)
        .join('\n');

      expect(renderedMsg).not.toContain('<task id=');
      expect(renderedMsg).toContain('@scout');
      expect(renderedMsg).toContain('\x1b[38;5;201m');
      expect(renderedMsg).toContain(fgSpan('mdCode', 'denyWrite'));
      expect(renderedMsg).toContain(fgSpan('mdCode', '</task_result>'));
      expect(renderedMsg).toContain('↳ /agents log-task to inspect');

      // 2. /agents Log tab formats session messages and truncates noisy tool outputs
      let capturedDialog: any;
      const tuiCtx = {
        ...ctx,
        mode: 'tui',
        hasUI: true,
        ui: {
          notify: vi.fn(),
          setWidget: vi.fn(),
          custom: vi.fn(async (factory: any) => {
            const tui = { terminal: { rows: 45 }, requestRender: vi.fn() };
            capturedDialog = factory(tui, tokenTheme, {}, () => {});
          }),
        } as any,
      } as unknown as ExtensionContext;

      const agentsCommand = mockApi.commands.get('agents');
      await agentsCommand.handler(sessionTask.id, tuiCtx);
      const bottomLogView = capturedDialog.render(100).join('\n');
      expect(bottomLogView).toContain(boldSpan('@scout'));
      expect(bottomLogView).toContain('tool:readSeek_show');
      expect(bottomLogView).toContain('… +6 lines');
      expect(bottomLogView).toContain(fgSpan('mdCode', 'denyWrite'));

      // Scroll to top of log with Home key to verify initial user prompt & tool call
      capturedDialog.handleInput('\x1b[H');
      const topLogView = capturedDialog.render(100).join('\n');
      expect(topLogView).toContain(boldSpan('user'));
      expect(topLogView).toContain(fgSpan('mdCode', 'lower_selector'));
      expect(topLogView).toContain('→ readSeek_show');

      // 3. tasks tool inspect renderResult formats inspected transcript
      const tasksTool = mockApi.tools.get('tasks');
      const inspectRes = await tasksTool.execute(
        'call-inspect-md',
        { action: 'inspect', task_id: sessionTask.id } satisfies TasksToolInput,
        new AbortController().signal,
        () => {},
        ctx,
      );
      const renderedInspect = tasksTool
        .renderResult(inspectRes, { expanded: true }, tokenTheme, {})
        .render(90)
        .join('\n');
      expect(renderedInspect).toContain('@scout');
      expect(renderedInspect).toContain(fgSpan('mdCode', 'denyWrite'));
      expect(renderedInspect).toContain('↳ /agents log-task to inspect');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test('isolates subagent tasks in a detached git worktree when worktree: true and cleans up on delete', async () => {
    const root = mkdtempSync(join(tmpdir(), 'pi-landstrip-worktree-'));
    onTestFinished(() => rmSync(root, { recursive: true, force: true }));
    const repoDir = join(root, 'repo');
    const agentHome = join(root, 'agent-home');
    mkdirSync(repoDir, { recursive: true });
    mkdirSync(agentHome, { recursive: true });
    vi.stubEnv('PI_CODING_AGENT_DIR', agentHome);

    execFileSync('git', ['init'], { cwd: repoDir, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], {
      cwd: repoDir,
      stdio: 'ignore',
    });
    execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: repoDir, stdio: 'ignore' });
    writeFileSync(join(repoDir, 'tracked.txt'), 'original\n');
    execFileSync('git', ['add', 'tracked.txt'], { cwd: repoDir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: repoDir, stdio: 'ignore' });

    const mockApi = createMockExtensionAPI();
    const integration = createLandstripIntegration({ registerBashTool: true, cwd: repoDir });
    integration.register(mockApi.api);

    let observedTaskCwd: string | undefined;
    const catalog: AgentCatalog = {
      agents: new Map([
        [
          'coder',
          {
            name: 'coder',
            description: 'Isolated worker',
            mode: 'subagent',
            prompt: 'Edit safely',
            permissions: [],
            providerOptions: {},
            source: 'built-in',
            hidden: false,
            disabled: false,
          },
        ],
      ]),
      permissions: [{ permission: 'task', pattern: '*', action: 'allow' }],
      maxSubagents: 2,
      diagnostics: [],
    };

    const runtime = new SubagentRuntime(
      mockApi.api,
      integration,
      async (task) => {
        observedTaskCwd = task.cwd;
        const fakeRpc = {
          onEvent: () => () => {},
          async prompt(promptText: string) {
            writeFileSync(join(task.cwd!, 'tracked.txt'), `updated:${promptText}\n`);
          },
          async getLastAssistantText() {
            return 'Updated tracked.txt in isolated worktree';
          },
          async stop() {},
          async abort() {},
          async steer() {},
          async request() {
            return {};
          },
        } as unknown as RpcProcess;
        return {
          rpc: fakeRpc,
          async dispose() {},
        };
      },
      () => catalog,
    );
    integration.setSubagentRuntime?.(runtime);
    runtime.register();
    runtime.setMaxSubagents(2);

    const ctx = {
      cwd: repoDir,
      hasUI: false,
      sessionManager: {
        getSessionId: () => 'wt-session-1',
        getSessionFile: () => undefined,
        getBranch: () => [],
      },
      modelRegistry: { getAll: () => [] },
      ui: { notify: vi.fn(), setWidget: vi.fn(), setStatus: vi.fn() },
    } as unknown as ExtensionContext;

    const taskTool = mockApi.tools.get('task');
    const tasksTool = mockApi.tools.get('tasks');

    const firstRun = await taskTool.execute(
      'call-wt-1',
      {
        description: 'Edit in worktree',
        prompt: 'v1',
        subagent_type: 'coder',
        worktree: true,
      },
      new AbortController().signal,
      () => {},
      ctx,
    );

    const wtPath = firstRun.details.worktreePath as string;
    expect(wtPath).toBeTruthy();
    expect(observedTaskCwd).toBe(wtPath);
    expect(existsSync(wtPath)).toBe(true);
    // Parent repo stays untouched while worktree has the subagent's edit
    expect(readFileSync(join(repoDir, 'tracked.txt'), 'utf8')).toBe('original\n');
    expect(readFileSync(join(wtPath, 'tracked.txt'), 'utf8')).toBe('updated:v1\n');
    expect(firstRun.content[0].text).toContain(`Worktree: ${wtPath}`);
    expect(firstRun.content[0].text).toContain('1 changed path');

    // Inspect reports worktree path
    const inspectRes = await tasksTool.execute(
      'call-wt-inspect',
      { action: 'inspect', task_id: firstRun.details.taskId } satisfies TasksToolInput,
      new AbortController().signal,
      () => {},
      ctx,
    );
    expect(inspectRes.content[0].text).toContain(`Worktree: ${wtPath}`);

    // Passing worktree alongside task_id is rejected
    await expect(
      taskTool.execute(
        'call-wt-conflict',
        {
          description: 'Resume conflict',
          prompt: 'v2',
          subagent_type: 'coder',
          task_id: firstRun.details.taskId,
          worktree: false,
        },
        new AbortController().signal,
        () => {},
        ctx,
      ),
    ).rejects.toThrow('Cannot change worktree isolation when resuming a task');

    // Resuming with task_id alone reuses the existing worktree
    const resumed = await taskTool.execute(
      'call-wt-resume',
      {
        description: 'Resume worktree',
        prompt: 'v2',
        subagent_type: 'coder',
        task_id: firstRun.details.taskId,
      },
      new AbortController().signal,
      () => {},
      ctx,
    );
    expect(resumed.details.worktreePath).toBe(wtPath);
    expect(readFileSync(join(wtPath, 'tracked.txt'), 'utf8')).toBe('updated:v2\n');

    // Deleting the task removes the git worktree cleanly
    expect(await runtime.deleteTasks([firstRun.details.taskId], ctx)).toBe(1);
    expect(existsSync(wtPath)).toBe(false);
    const worktreeList = execFileSync('git', ['worktree', 'list', '--porcelain'], {
      cwd: repoDir,
      encoding: 'utf8',
    });
    expect(worktreeList).not.toContain(wtPath);
  });
});
