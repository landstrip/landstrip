// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import type { Duplex } from 'node:stream';

import type { WorkerAuthSnapshot } from './worker-auth.ts';

// fd 3 belongs to the sandbox trap. This channel is never RPC stdin/stdout.
export const WORKER_AUTH_FD = 4;
const MAX_FRAME_BYTES = 256 * 1024;
const MAX_PENDING = 16;
const channelError = () => new Error('Subagent authentication channel failed');

// A late EPIPE must not retain the channel or crash the host.
function ignoreLateError(): void {}

function isRequestId(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function snapshot(value: unknown): value is WorkerAuthSnapshot {
  if (
    !isRecord(value) ||
    !isRecord(value.auth) ||
    !isRecord(value.auth.auth) ||
    !isRecord(value.model)
  ) {
    return false;
  }
  const { model } = value;
  const { cost } = model;
  const { auth, env } = value.auth;
  return (
    typeof model.provider === 'string' &&
    typeof model.id === 'string' &&
    typeof model.api === 'string' &&
    typeof model.baseUrl === 'string' &&
    typeof model.name === 'string' &&
    typeof model.reasoning === 'boolean' &&
    Array.isArray(model.input) &&
    model.input.every((modality) => modality === 'text' || modality === 'image') &&
    isRecord(cost) &&
    Number.isFinite(cost.input) &&
    Number.isFinite(cost.output) &&
    Number.isFinite(cost.cacheRead) &&
    Number.isFinite(cost.cacheWrite) &&
    Number.isFinite(model.contextWindow) &&
    Number.isFinite(model.maxTokens) &&
    (auth.apiKey === undefined || typeof auth.apiKey === 'string') &&
    (auth.baseUrl === undefined || typeof auth.baseUrl === 'string') &&
    (auth.headers === undefined ||
      (isRecord(auth.headers) &&
        Object.values(auth.headers).every((v) => v === null || typeof v === 'string'))) &&
    (env === undefined || (isRecord(env) && Object.values(env).every((v) => typeof v === 'string')))
  );
}

/** Owns framing and its listeners, but does not own the supplied pipe. */
function frames(pipe: Duplex, receive: (value: Record<string, unknown>) => void, fail: () => void) {
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  let frameBytes = 0;
  let buffer = '';
  let closed = false;
  const bad = () => {
    if (closed) return;
    closed = true;
    buffer = '';
    fail();
  };
  const data = (chunk: Buffer) => {
    // Count wire bytes and scan only the new chunk, even for fragmented frames.
    let start = 0;
    while (!closed && start < chunk.length) {
      const newline = chunk.indexOf(0x0a, start);
      const end = newline < 0 ? chunk.length : newline;
      frameBytes += end - start;
      if (frameBytes > MAX_FRAME_BYTES) return bad();
      let value: unknown;
      try {
        buffer += decoder.decode(chunk.subarray(start, end), { stream: newline < 0 });
        if (newline < 0) return;
        value = JSON.parse(buffer);
      } catch {
        return bad();
      }
      if (!isRecord(value)) return bad();
      buffer = '';
      frameBytes = 0;
      start = end + 1;
      receive(value);
    }
  };
  pipe.on('data', data);
  pipe.on('error', bad);
  pipe.on('end', bad);
  pipe.on('close', bad);
  return {
    send(value: unknown) {
      if (closed || pipe.destroyed || pipe.writableNeedDrain) throw channelError();
      const line = JSON.stringify(value);
      if (Buffer.byteLength(line) > MAX_FRAME_BYTES) throw channelError();
      pipe.write(`${line}\n`, (error) => {
        if (error) bad();
      });
    },
    dispose() {
      closed = true;
      buffer = '';
      pipe.off('data', data);
      pipe.off('end', bad);
      pipe.off('close', bad);
      pipe.off('error', bad).on('error', ignoreLateError);
    },
  };
}

/** Only the pinned resolver is callable; requests cannot select another provider. */
export function serveWorkerAuth(
  pipe: Duplex,
  resolve: (signal: AbortSignal) => Promise<WorkerAuthSnapshot>,
): () => void {
  const pending = new Map<number, AbortController>();
  let disposed = false;
  const dispose = () => {
    if (disposed) return;
    disposed = true;
    for (const controller of pending.values()) controller.abort();
    pending.clear();
    protocol.dispose();
    pipe.destroy();
  };
  const protocol = frames(
    pipe,
    (request) => {
      const { id, type } = request;
      if (!isRequestId(id) || (type !== 'auth' && type !== 'cancel')) return dispose();
      if (type === 'cancel') {
        pending.get(id)?.abort();
        pending.delete(id);
        return;
      }
      if (pending.has(id) || pending.size >= MAX_PENDING) return dispose();
      const controller = new AbortController();
      pending.set(id, controller);
      void (async () => {
        try {
          const result = await resolve(controller.signal);
          if (!controller.signal.aborted && !disposed) protocol.send({ id, result });
        } catch {
          // Neither exceptions nor their causes cross this boundary.
          if (!controller.signal.aborted && !disposed) {
            try {
              protocol.send({ id, failed: true });
            } catch {
              dispose();
            }
          }
        } finally {
          if (pending.get(id) === controller) pending.delete(id);
        }
      })();
    },
    dispose,
  );
  return dispose;
}

export class WorkerAuthClient {
  private nextId = 0;
  private closed = false;
  private readonly pending = new Map<
    number,
    {
      resolve: (value: WorkerAuthSnapshot) => void;
      reject: () => void;
      cleanup: () => void;
    }
  >();
  private readonly protocol: ReturnType<typeof frames>;
  private readonly pipe: Duplex;

  constructor(pipe: Duplex) {
    this.pipe = pipe;
    this.protocol = frames(
      pipe,
      (response) => {
        const { id } = response;
        if (!isRequestId(id)) return this.dispose();
        const pending = this.pending.get(id);
        if (!pending) return; // Late reply to a cancelled request.
        this.pending.delete(id);
        pending.cleanup();
        if (response.failed === true || !snapshot(response.result)) pending.reject();
        else pending.resolve(response.result);
      },
      () => this.dispose(),
    );
  }

  request(signal?: AbortSignal): Promise<WorkerAuthSnapshot> {
    if (this.closed || signal?.aborted || this.pending.size >= MAX_PENDING) {
      return Promise.reject(channelError());
    }
    const id = ++this.nextId;
    return new Promise((resolve, reject) => {
      const abort = () => {
        const pending = this.pending.get(id);
        if (!pending) return;
        this.pending.delete(id);
        pending.cleanup();
        pending.reject();
        try {
          this.protocol.send({ type: 'cancel', id });
        } catch {
          this.dispose();
        }
      };
      const timer = setTimeout(abort, 30_000);
      const cleanup = () => {
        clearTimeout(timer);
        signal?.removeEventListener('abort', abort);
      };
      this.pending.set(id, { resolve, reject: () => reject(channelError()), cleanup });
      signal?.addEventListener('abort', abort, { once: true });
      try {
        this.protocol.send({ type: 'auth', id });
      } catch {
        this.dispose();
      }
    });
  }

  dispose(): void {
    if (this.closed) return;
    this.closed = true;
    for (const pending of this.pending.values()) {
      pending.cleanup();
      pending.reject();
    }
    this.pending.clear();
    this.protocol.dispose();
    this.pipe.destroy();
  }
}
