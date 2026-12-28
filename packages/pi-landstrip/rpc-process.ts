// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import type { ChildProcess, SpawnOptions } from 'node:child_process';
import { Duplex, Readable, Stream, Writable } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';

import type { ManagedJob } from '@landstrip/landstrip-api/jobs';

import { DiagnosticTail, DIAGNOSTIC_LIMIT_BYTES, formatError, isRecord } from './util.ts';
import type { LandstripRpcChildProcess, LandstripSpawnOptions } from './api.ts';
import { WORKER_AUTH_FD } from './worker-auth-channel.ts';

export type RpcRecord = Readonly<Record<string, unknown>>;

type RpcRequest =
  | [type: 'abort' | 'get_commands' | 'get_last_assistant_text' | 'get_state']
  | [type: 'follow_up' | 'prompt' | 'steer', fields: { readonly message: string }];

export type RpcResponse = RpcRecord & {
  readonly type: 'response';
  readonly id: string;
  readonly command: string;
} & (
    | { readonly success: true; readonly data?: unknown }
    | { readonly success: false; readonly error?: string }
  );

function isRpcResponse(value: RpcRecord): value is RpcResponse {
  return (
    value.type === 'response' &&
    typeof value.id === 'string' &&
    typeof value.command === 'string' &&
    typeof value.success === 'boolean' &&
    (value.success || value.error === undefined || typeof value.error === 'string')
  );
}

export interface ExtensionUiRequest extends RpcRecord {
  readonly type: 'extension_ui_request';
  readonly id: string;
  readonly method: string;
}

function isExtensionUiRequest(event: RpcRecord): event is ExtensionUiRequest {
  return (
    event.type === 'extension_ui_request' &&
    typeof event.id === 'string' &&
    typeof event.method === 'string'
  );
}

export type ExtensionUiResult =
  | { readonly value: string }
  | { readonly confirmed: boolean }
  | { readonly cancelled: true }
  | void;

export type RpcChildProcess = LandstripRpcChildProcess;

export type RpcSpawn = (
  command: string,
  args: readonly string[],
  options: Omit<LandstripSpawnOptions, 'signal'> & Pick<SpawnOptions, 'cwd' | 'env'>,
) => ManagedJob;

export interface RpcProcessOptions {
  readonly command: string;
  readonly args?: readonly string[];
  readonly cwd?: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly spawn: RpcSpawn;
  /** Private auth transport on fd 4; never part of the public RPC protocol. */
  readonly onAuthPipe?: (pipe: Duplex) => () => void;
  readonly onExtensionUiRequest?: (
    request: ExtensionUiRequest,
  ) => ExtensionUiResult | Promise<ExtensionUiResult>;
  readonly requestTimeoutMs?: number;
  readonly settleTimeoutMs?: number;
  readonly stopTimeoutMs?: number;
  readonly stderrLimitBytes?: number;
  readonly stdoutFrameLimitBytes?: number;
}

interface PendingRequest {
  readonly command: RpcRequest[0];
  readonly resolve: (response: RpcResponse) => void;
  readonly reject: (error: Error) => void;
  readonly timer: NodeJS.Timeout;
}

interface SettledWaiter {
  readonly resolve: () => void;
  readonly reject: (error: Error) => void;
}

interface ChildSession {
  readonly job: ManagedJob;
  readonly child: RpcChildProcess;
  readonly started: Promise<void>;
  readonly exited: Promise<void>;
  readonly settled: Promise<Error>;
  readonly abort: (error: Error) => void;
  phase: 'starting' | 'running' | 'draining' | 'settled';
  promptQueue: Promise<void>;
  settledWaiter?: SettledWaiter;
  disposeAuthPipe?: () => void;
}

const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
const DEFAULT_SETTLE_TIMEOUT_MS = 60_000;
const DEFAULT_STOP_TIMEOUT_MS = 1_000;
const DEFAULT_DRAIN_TIMEOUT_MS = 100;
const DEFAULT_STDOUT_FRAME_LIMIT_BYTES = 64 * 1024 * 1024;

// A late pipe error must not crash Node or keep the finished session alive.
function ignoreLateError(): void {}

function hasRpcPipes(child: ChildProcess): child is ChildProcess & RpcChildProcess {
  return (
    child.stdin instanceof Writable &&
    child.stdout instanceof Readable &&
    child.stderr instanceof Readable
  );
}

async function failStartup(error: unknown, cleanup: () => Promise<void>): Promise<never> {
  try {
    await cleanup();
  } catch (cleanupError) {
    throw new AggregateError(
      [error, cleanupError],
      `RPC startup failed: ${formatError(error)}; cleanup failed: ${formatError(cleanupError)}`,
      { cause: error },
    );
  }
  throw error;
}

export class RpcProcess {
  private readonly options: RpcProcessOptions;
  private session: ChildSession | null = null;
  private nextRequestId = 0;
  private readonly pending = new Map<string, PendingRequest>();
  private readonly eventListeners = new Set<(event: RpcRecord) => void>();
  private readonly errorListeners = new Set<(error: Error) => void>();
  private stderr: DiagnosticTail;
  private fatalError: Error | null = null;
  // Teardown must still observe a failed stop after the abort listener returns.
  private stopResult: Promise<void> | null = null;

  public constructor(options: RpcProcessOptions) {
    if (!options.command) throw new Error('RPC command must not be empty');
    const stderrLimit = options.stderrLimitBytes ?? DIAGNOSTIC_LIMIT_BYTES;
    if (!Number.isSafeInteger(stderrLimit) || stderrLimit < 0) {
      throw new RangeError('stderrLimitBytes must be a non-negative integer');
    }
    this.stderr = new DiagnosticTail(stderrLimit);
    const frameLimit = options.stdoutFrameLimitBytes ?? DEFAULT_STDOUT_FRAME_LIMIT_BYTES;
    if (!Number.isSafeInteger(frameLimit) || frameLimit <= 0) {
      throw new RangeError('stdoutFrameLimitBytes must be a positive integer');
    }
    this.options = options;
  }

  public async start(): Promise<void> {
    if (this.session) {
      throw new Error(
        this.stopResult ? 'RPC process is stopping' : 'RPC process is already started',
      );
    }
    if (this.options.onAuthPipe && process.platform === 'win32') {
      throw new Error('Authenticated subagent workers require inherited Unix file descriptors');
    }

    let job: ManagedJob;
    try {
      job = this.options.spawn(this.options.command, this.options.args ?? [], {
        cwd: this.options.cwd,
        env: this.options.env,
        stdio: this.options.onAuthPipe
          ? ['pipe', 'pipe', 'pipe', 'ignore', 'pipe']
          : ['pipe', 'pipe', 'pipe'],
      });
    } catch (error) {
      throw this.asError(error, 'Failed to spawn RPC process');
    }

    this.fatalError = null;
    this.stopResult = null;
    this.stderr = new DiagnosticTail(this.options.stderrLimitBytes);
    let session: ChildSession;
    try {
      session = this.createSession(job);
    } catch (error) {
      const { child } = job;
      // A rejected child can still emit errors before or after stop() settles.
      child.on('error', ignoreLateError);
      const pipes = [child.stdin, child.stdout, child.stderr, ...(child.stdio ?? [])];
      for (const pipe of new Set(pipes)) {
        if (pipe instanceof Stream) pipe.on('error', ignoreLateError);
      }
      return failStartup(error, () => job.stop());
    }
    this.session = session;

    await session.started;
    const stopResult = this.session === session ? this.stopResult : null;
    if (stopResult || session.phase !== 'running') {
      const error = await session.settled;
      const stop = stopResult ?? (this.session === session ? this.stopResult : null);
      if (stop) {
        await stop;
        throw this.fatalError ?? new Error('RPC process stopped during startup');
      }
      return failStartup(error, () => job.stop());
    }
    if (this.fatalError) return failStartup(this.fatalError, () => this.stop());
    if (this.options.onAuthPipe) {
      try {
        const pipe = this.authPipe(session.child);
        if (!(pipe instanceof Duplex)) {
          throw new Error('Worker launcher does not support private authentication pipes');
        }
        session.disposeAuthPipe = this.options.onAuthPipe(pipe);
      } catch (error) {
        return failStartup(error, () => this.stop());
      }
    }
  }

  public onEvent(listener: (event: RpcRecord) => void): () => void {
    this.eventListeners.add(listener);
    return () => this.eventListeners.delete(listener);
  }

  public onError(listener: (error: Error) => void): () => void {
    this.errorListeners.add(listener);
    return () => this.errorListeners.delete(listener);
  }

  public getStderr(): string {
    return this.stderr.toString();
  }

  public async request(...request: RpcRequest): Promise<unknown> {
    if (!request[0]) throw new Error('RPC request type must not be empty');
    const session = this.session;
    if (!this.acceptsRequests(session)) throw this.notRunningError();
    return this.sendRequest(session, request);
  }

  private async sendRequest(session: ChildSession, [type, fields]: RpcRequest): Promise<unknown> {
    const id = `rpc-${++this.nextRequestId}`;
    const record = { ...fields, id, type };
    const response = await new Promise<RpcResponse>((resolve, reject) => {
      let writing = true;
      const timer = setTimeout(() => {
        const error = this.withStderr(
          writing ? `Timed out writing ${type} request` : `Timed out waiting for ${type} response`,
        );
        this.takePending(id)?.reject(error);
        if (writing && this.acceptsRequests(session)) {
          // A request timeout does not cancel its buffered write. Close the
          // pipe to discard queued data and reject further writes.
          session.child.stdin.destroy();
          this.fail(error);
        }
      }, this.options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS);
      this.pending.set(id, { command: type, resolve, reject, timer });
      this.write(session, record, (error) => {
        writing = false;
        if (!error) return;
        this.takePending(id)?.reject(this.asError(error, `Failed to write ${type} request`));
      });
    });

    if (!response.success) throw new Error(response.error ?? `${type} request failed`);
    return response.data;
  }

  public async getState() {
    const data = await this.request('get_state');
    if (
      !isRecord(data) ||
      typeof data.isStreaming !== 'boolean' ||
      typeof data.sessionId !== 'string' ||
      (data.sessionFile !== undefined && typeof data.sessionFile !== 'string')
    ) {
      throw new Error('Invalid get_state response');
    }
    return {
      isStreaming: data.isStreaming,
      sessionId: data.sessionId,
      sessionFile: data.sessionFile,
    };
  }

  public prompt(message: string): Promise<void> {
    const session = this.session;
    if (!this.acceptsRequests(session)) return Promise.reject(this.notRunningError());
    const prompt = session.promptQueue.then(() => {
      if (!this.acceptsRequests(session)) throw this.notRunningError();
      return this.runPrompt(session, message);
    });
    session.promptQueue = prompt.catch(() => undefined);
    return prompt;
  }

  public async steer(message: string): Promise<void> {
    await this.request('steer', { message });
  }

  private async runPrompt(session: ChildSession, message: string): Promise<void> {
    // promptQueue serializes prompts. Arm the session's one waiter before the
    // write, since agent_settled can arrive before the prompt response.
    const settled = new Promise<void>((resolve, reject) => {
      session.settledWaiter = { resolve, reject };
    });
    void settled.catch(() => undefined);
    const timer = setTimeout(() => {
      session.settledWaiter?.reject(this.withStderr('Timed out waiting for agent_settled'));
    }, this.options.settleTimeoutMs ?? DEFAULT_SETTLE_TIMEOUT_MS);
    try {
      await this.request('prompt', { message });
      if (!this.acceptsRequests(session)) throw this.notRunningError();
      const state = await this.getState();
      if (state.isStreaming) await settled;
    } finally {
      clearTimeout(timer);
      session.settledWaiter = undefined;
    }
  }

  public async getLastAssistantText(): Promise<string | null> {
    const data = await this.request('get_last_assistant_text');
    if (!isRecord(data) || (data.text != null && typeof data.text !== 'string')) {
      throw new Error('Invalid get_last_assistant_text response');
    }
    return data.text ?? null;
  }

  public async abort(): Promise<void> {
    await this.request('abort');
  }

  public async stop(): Promise<void> {
    if (this.stopResult) return this.stopResult;
    const session = this.session;
    if (!session) return;

    // Close ordinary writes before disposing auth or attempting the shutdown abort.
    this.stopResult = Promise.resolve()
      .then(() => this.stopChild(session))
      .finally(() => {
        this.session = null;
      });
    this.disposeAuthPipe(session);
    return this.stopResult;
  }

  private async stopChild(session: ChildSession): Promise<void> {
    const stopTimeout = this.options.stopTimeoutMs ?? DEFAULT_STOP_TIMEOUT_MS;

    if (session.phase === 'starting' || session.phase === 'running') {
      const abort = this.sendRequest(session, ['abort']).catch(() => undefined);
      await this.waitWithin(abort, stopTimeout);
      session.child.stdin.end();
    }
    if (!(await this.waitWithin(session.exited, stopTimeout))) {
      try {
        await session.job.stop();
      } catch (cause) {
        const error = this.asError(cause, 'Failed to stop RPC job');
        this.fatalError = error;
        session.abort(error);
        this.reportError(error);
        throw error;
      }
    }
    await session.settled;
  }

  private async waitWithin(promise: Promise<unknown>, timeoutMs: number): Promise<boolean> {
    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        promise.then(() => true),
        new Promise<boolean>((resolve) => {
          timer = setTimeout(() => resolve(false), timeoutMs);
        }),
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  private createSession(job: ManagedJob): ChildSession {
    const { child } = job;
    if (!hasRpcPipes(child)) {
      throw new Error('RPC process requires piped stdin, stdout, and stderr');
    }
    let resolveStarted!: () => void;
    let resolveExited!: () => void;
    let resolveSettled!: (error: Error) => void;
    let stdoutEnded = false;
    let stderrEnded = child.stderr.readableEnded || child.stderr.destroyed;
    let drainTimer: NodeJS.Timeout | undefined;
    let exitStatus: string;

    const session: ChildSession = {
      job,
      child,
      started: new Promise<void>((resolve) => {
        resolveStarted = resolve;
      }),
      exited: new Promise<void>((resolve) => {
        resolveExited = resolve;
      }),
      settled: new Promise<Error>((resolve) => {
        resolveSettled = resolve;
      }),
      phase: 'starting',
      promptQueue: Promise.resolve(),
      abort: (error) => {
        if (session.phase === 'settled') return;
        markExited();
        finalize(error);
        child.stdin.destroy();
        child.stdout.destroy();
        child.stderr.destroy();
      },
    };

    const finalize = (error: Error): void => {
      if (session.phase === 'settled') return;
      session.phase = 'settled';
      clearTimeout(drainTimer);
      detachStdout();
      child.off('exit', onExit);
      child.off('error', onError).on('error', ignoreLateError);
      child.stdin.off('error', onStdinError).on('error', ignoreLateError);
      child.stdout.off('error', onStdoutError).on('error', ignoreLateError);
      child.stdout.off('close', onStdoutClose);
      child.stderr.off('error', onStderrError).on('error', ignoreLateError);
      child.stderr.off('data', onStderrData);
      child.stderr.off('end', onStderrEnd);
      child.stderr.off('close', onStderrEnd);
      if (this.session === session) {
        this.failAll(error);
        if (!this.stopResult) this.session = null;
      }
      resolveSettled(error);
    };
    const finishDrain = (): void => {
      if (session.phase === 'draining' && stdoutEnded && stderrEnded) {
        finalize(this.fatalError ?? this.withStderr(`RPC process exited with ${exitStatus}`));
      }
    };
    const onSpawn = (): void => {
      session.phase = 'running';
      resolveStarted();
    };
    const markExited = (): void => {
      // Unblock start() even if the child never emitted spawn.
      if (session.phase === 'starting') resolveStarted();
      child.off('spawn', onSpawn);
      session.phase = 'draining';
      this.disposeAuthPipe(session);
      resolveExited();
    };
    const onExit = (code: number | null, signal: NodeJS.Signals | null): void => {
      clearTimeout(drainTimer);
      exitStatus = signal ? `signal ${signal}` : `code ${code ?? 'unknown'}`;
      markExited();
      if (stdoutEnded && stderrEnded) {
        finishDrain();
        return;
      }
      drainTimer = setTimeout(() => {
        child.stdout.destroy();
        child.stderr.destroy();
        stdoutEnded = stderrEnded = true;
        finishDrain();
      }, DEFAULT_DRAIN_TIMEOUT_MS);
    };
    const onError = (error: Error): void => {
      if (session.phase === 'starting') {
        session.abort(this.asError(error, 'Failed to spawn RPC process'));
      } else {
        this.handleChildError(session, error, 'RPC process error');
      }
    };
    const onStdinError = (error: Error): void =>
      this.handleChildError(session, error, 'RPC stdin error');
    const onStdoutClose = (): void => {
      if (stdoutEnded) return;
      stdoutEnded = true;
      if (session.phase === 'draining') {
        finishDrain();
      } else {
        // EOF can arrive before exit. Give exit a chance to supply its status,
        // but keep the session attached so stop() can reap a live worker.
        drainTimer = setTimeout(() => {
          if (!this.fatalError) this.fail(this.withStderr('RPC stdout closed before process exit'));
        }, DEFAULT_DRAIN_TIMEOUT_MS);
      }
    };
    const onStdoutError = (error: Error): void => {
      this.handleChildError(session, error, 'RPC stdout error');
      onStdoutClose();
    };
    const onStderrData = (chunk: Buffer | string): void => {
      this.stderr.append(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
    };
    const onStderrEnd = (): void => {
      stderrEnded = true;
      finishDrain();
    };
    const onStderrError = (error: Error): void => {
      this.handleChildError(session, error, 'RPC stderr error');
      onStderrEnd();
    };

    const detachStdout = this.attachStdout(session, onStdoutClose);
    child.stdout.on('close', onStdoutClose);
    child.stdout.on('error', onStdoutError);
    child.stderr.on('data', onStderrData);
    child.stderr.on('end', onStderrEnd);
    child.stderr.on('close', onStderrEnd);
    child.stderr.on('error', onStderrError);
    child.stdin.on('error', onStdinError);
    child.on('error', onError);
    child.once('spawn', onSpawn);
    child.once('exit', onExit);
    if (child.stdout.readableEnded || child.stdout.destroyed) onStdoutClose();
    if (this.options.onAuthPipe) {
      const pipe = this.authPipe(child);
      if (pipe instanceof Duplex) pipe.on('error', ignoreLateError);
    }
    return session;
  }

  private attachStdout(session: ChildSession, onEnded: () => void): () => void {
    const { stdout } = session.child;
    const decoder = new StringDecoder('utf8');
    const limit = this.options.stdoutFrameLimitBytes ?? DEFAULT_STDOUT_FRAME_LIMIT_BYTES;
    let buffer = '';
    let frameBytes = 0;
    const finishLine = (tail: string): void => {
      const line = buffer + tail;
      buffer = '';
      frameBytes = 0;
      this.handleLine(session, line.endsWith('\r') ? line.slice(0, -1) : line);
    };
    const onData = (chunk: Buffer | string): void => {
      if (this.session !== session || this.fatalError) return;
      const bytes = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
      // Scan only new bytes, even when a large JSON line spans many chunks.
      let start = 0;
      while (start < bytes.length) {
        const newline = bytes.indexOf(10, start);
        const part = bytes.subarray(start, newline < 0 ? bytes.length : newline);
        frameBytes += part.length;
        if (frameBytes > limit) {
          buffer = '';
          this.fail(this.withStderr(`RPC stdout frame exceeds ${limit} bytes`));
          return;
        }
        if (newline < 0) {
          buffer += decoder.write(part);
          return;
        }
        finishLine(decoder.end(part));
        if (this.fatalError) return;
        start = newline + 1;
      }
    };
    const onEnd = (): void => {
      if (this.session === session && !this.fatalError && frameBytes) {
        finishLine(decoder.end());
      }
      onEnded();
    };
    stdout.on('data', onData);
    stdout.on('end', onEnd);
    return () => {
      stdout.off('data', onData);
      buffer = '';
      stdout.off('end', onEnd);
    };
  }

  private handleLine(session: ChildSession, line: string): void {
    if (this.fatalError) return;
    let value: unknown;
    try {
      value = JSON.parse(line);
    } catch {
      // stdout is a JSONL control channel. A stray non-JSON line (e.g. a plugin
      // printing to the worker's stdout) is treated as noise rather than a
      // protocol break, so one stray line cannot fail all in-flight work.
      return;
    }
    if (!isRecord(value) || typeof value.type !== 'string') return;

    if (value.type === 'response') {
      this.handleResponse(value);
      return;
    }

    const event: RpcRecord = value;
    try {
      for (const listener of this.eventListeners) listener(event);
    } catch (error) {
      this.fail(this.asError(error, 'RPC event listener failed'));
      return;
    }
    if (event.type === 'agent_settled') session.settledWaiter?.resolve();
    if (event.type === 'extension_ui_request') {
      void this.handleExtensionUiRequest(session, event);
    }
  }

  private takePending(id: string): PendingRequest | undefined {
    const pending = this.pending.get(id);
    if (pending) {
      this.pending.delete(id);
      clearTimeout(pending.timer);
    }
    return pending;
  }

  private handleResponse(value: RpcRecord): void {
    if (!isRpcResponse(value)) {
      this.fail(this.withStderr('Invalid RPC response'));
      return;
    }
    const pending = this.takePending(value.id);
    if (!pending) return;
    if (value.command !== pending.command) {
      pending.reject(
        new Error(
          `RPC response command mismatch: expected ${pending.command}, got ${value.command}`,
        ),
      );
      return;
    }
    pending.resolve(value);
  }

  private async handleExtensionUiRequest(session: ChildSession, event: RpcRecord): Promise<void> {
    if (!this.acceptsRequests(session)) return;
    if (!isExtensionUiRequest(event)) {
      this.fail(this.withStderr('Invalid extension_ui_request'));
      return;
    }
    let result: ExtensionUiResult;
    try {
      result = await this.options.onExtensionUiRequest?.(event);
    } catch (error) {
      this.reportError(this.asError(error, 'Extension UI callback failed'));
      result = { cancelled: true };
    }
    if (result === undefined) {
      if (!['select', 'confirm', 'input', 'editor'].includes(event.method)) return;
      result = { cancelled: true };
    }
    if (!this.acceptsRequests(session)) return;
    this.write(session, { ...result, type: 'extension_ui_response', id: event.id }, (error) => {
      if (error && this.acceptsRequests(session)) {
        this.handleChildError(session, error, 'Failed to write extension UI response');
      }
    });
  }

  private authPipe(child: RpcChildProcess): unknown {
    const stdio = 'stdio' in child ? child.stdio : undefined;
    return Array.isArray(stdio) ? stdio[WORKER_AUTH_FD] : undefined;
  }

  private disposeAuthPipe(session: ChildSession): void {
    const dispose = session.disposeAuthPipe;
    if (dispose) {
      session.disposeAuthPipe = undefined;
      try {
        dispose();
        return;
      } catch (error) {
        this.reportError(this.asError(error, 'Failed to dispose worker authentication pipe'));
      }
    }
    if (!this.options.onAuthPipe) return;
    const pipe = this.authPipe(session.child);
    if (pipe instanceof Duplex) pipe.destroy();
  }

  private acceptsRequests(session: ChildSession | null): session is ChildSession {
    return (
      this.session === session && !this.stopResult && !this.fatalError && this.canWrite(session)
    );
  }

  private canWrite(session: ChildSession | null): session is ChildSession {
    return (
      !!session &&
      (session.phase === 'starting' || session.phase === 'running') &&
      !session.child.stdout.readableEnded &&
      !session.child.stdout.destroyed &&
      !session.child.stdin.destroyed &&
      !session.child.stdin.writableEnded
    );
  }

  private write(
    session: ChildSession,
    record: RpcRecord,
    callback: (error?: Error | null) => void,
  ): void {
    if (!this.canWrite(session) || this.fatalError) {
      callback(this.notRunningError());
      return;
    }
    const { stdin } = session.child;
    // Once a write crosses the high-water mark, do not enqueue more frames.
    if (stdin.writableNeedDrain) {
      callback(this.withStderr('RPC stdin is backpressured'));
      return;
    }
    try {
      stdin.write(`${JSON.stringify(record)}\n`, callback);
    } catch (error) {
      callback(error instanceof Error ? error : this.asError(error, 'RPC write failed'));
    }
  }

  private handleChildError(session: ChildSession, error: Error, prefix: string): void {
    if (this.session !== session || session.phase !== 'running') return;
    this.fail(this.asError(error, prefix));
  }

  private fail(error: Error): void {
    this.fatalError = error;
    this.failAll(error);
    this.reportError(error);
  }

  private failAll(error: Error): void {
    for (const pending of this.pending.values()) {
      clearTimeout(pending.timer);
      pending.reject(error);
    }
    this.pending.clear();
    this.session?.settledWaiter?.reject(error);
  }

  private reportError(error: Error): void {
    for (const listener of this.errorListeners) {
      try {
        listener(error);
      } catch (cause) {
        console.error(`pi-landstrip: RPC error listener failed: ${formatError(cause)}`);
      }
    }
  }

  private notRunningError(): Error {
    return this.fatalError ?? new Error('RPC process is not running');
  }

  private withStderr(message: string): Error {
    const stderr = this.getStderr();
    return new Error(stderr ? `${message}. Stderr: ${stderr}` : message);
  }

  private asError(error: unknown, prefix: string): Error {
    const detail = formatError(error);
    return new Error(`${prefix}: ${detail}`, { cause: error });
  }
}
