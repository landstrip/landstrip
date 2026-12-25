// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';

import type { Theme } from '@earendil-works/pi-coding-agent';
export { expandHomePath, isRecord } from '@landstrip/landstrip-api/shared';

export function ensureFinalNewline(content: string): string {
  return content.endsWith('\n') ? content : `${content}\n`;
}

export function pruneUndefined(record: Record<string, unknown>): Record<string, unknown> {
  for (const key of Object.keys(record)) {
    if (record[key] === undefined) delete record[key];
  }
  return record;
}

/** Expand OpenCode-style `{file:path}` tokens. Relative paths use baseDir. */
export function expandFileReferences(text: string, baseDir: string): string {
  if (!text.includes('{file:')) return text;
  return text.replace(/\{file:([^}]+)\}/g, (token, filePath: string) => {
    if (filePath.startsWith('~/')) filePath = join(homedir(), filePath.slice(2));
    const resolved = isAbsolute(filePath) ? filePath : resolve(baseDir, filePath);
    try {
      return readFileSync(resolved, 'utf8').trim();
    } catch (error) {
      const detail =
        error instanceof Error && 'code' in error && error.code === 'ENOENT'
          ? `${resolved} does not exist`
          : formatError(error);
      throw new Error(`bad file reference: "${token}" ${detail}`, { cause: error });
    }
  });
}

export function formatError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export const DIAGNOSTIC_LIMIT_BYTES = 64 * 1024;

// Grow on demand, then overwrite the oldest bytes without copying the entire
// diagnostic history for every small write. Never retain the producer's buffer.
export class DiagnosticTail {
  private buffer = Buffer.alloc(0);
  private written = 0;

  constructor(private readonly limit = DIAGNOSTIC_LIMIT_BYTES) {}

  append(data: Buffer): void {
    if (!this.limit || !data.length) return;
    if (data.length >= this.limit) {
      data = data.subarray(-this.limit);
      this.written = 0;
    }
    const end = this.written + data.length;
    if (this.buffer.length < this.limit && end > this.buffer.length) {
      const capacity = Math.min(this.limit, Math.max(end, this.buffer.length * 2, 1024));
      const next = Buffer.allocUnsafe(capacity);
      this.buffer.copy(next, 0, 0, this.written);
      this.buffer = next;
    }
    const copied = data.copy(this.buffer, this.written % this.limit);
    if (copied < data.length) data.copy(this.buffer, 0, copied);
    this.written = end;
  }

  toString(): string {
    if (this.written <= this.limit) return this.buffer.toString('utf8', 0, this.written);
    const start = this.written % this.limit;
    // Decode after joining so a multibyte character can straddle the wrap.
    return Buffer.concat([this.buffer.subarray(start), this.buffer.subarray(0, start)]).toString(
      'utf8',
    );
  }
}

const AGENT_COLORS = {
  primary: { theme: 'accent', ansi: 36 },
  secondary: { theme: 'customMessageLabel', ansi: 35 },
  accent: { theme: 'accent', ansi: 36 },
  success: { theme: 'success', ansi: 32 },
  warning: { theme: 'warning', ansi: 33 },
  error: { theme: 'error', ansi: 31 },
  info: { theme: 'accent', ansi: 36 },
} as const satisfies Record<string, { theme: Parameters<Theme['fg']>[0]; ansi: number }>;

export type AgentColor = keyof typeof AGENT_COLORS | `#${string}`;

function isHexColor(value: string): value is `#${string}` {
  return /^#[0-9a-fA-F]{6}$/.test(value);
}

export function isAgentColor(value: unknown): value is AgentColor {
  return typeof value === 'string' && (isHexColor(value) || Object.hasOwn(AGENT_COLORS, value));
}

/** Color text with an agent color (hex or OpenCode theme name). */
export function colorizeAgentText(
  color: AgentColor | undefined,
  text: string,
  themeFg?: Theme['fg'],
): string {
  if (!color) return themeFg ? themeFg('accent', text) : text;
  if (isHexColor(color)) {
    const r = Number.parseInt(color.slice(1, 3), 16);
    const g = Number.parseInt(color.slice(3, 5), 16);
    const b = Number.parseInt(color.slice(5, 7), 16);
    return `\x1b[38;2;${r};${g};${b}m${text}\x1b[39m`;
  }
  const { theme, ansi } = AGENT_COLORS[color];
  return themeFg ? themeFg(theme, text) : `\x1b[${ansi}m${text}\x1b[39m`;
}

export class AsyncQueue {
  private owner?: () => void;
  private readonly waiters = new Set<{ start(): void; cancel(): void }>();

  async acquire(
    signal?: AbortSignal,
    cancellationMessage = 'Request cancelled',
  ): Promise<() => void> {
    if (signal?.aborted) throw new Error(cancellationMessage);
    // A stale release after reset must not wake a waiter in the next session.
    const release = () => {
      if (this.owner !== release) return;
      this.owner = undefined;
      this.waiters.values().next().value?.start();
    };
    if (this.owner) {
      await new Promise<void>((resolve, reject) => {
        const cancel = () => {
          this.waiters.delete(waiter);
          signal?.removeEventListener('abort', cancel);
          reject(new Error(cancellationMessage));
        };
        const waiter = {
          cancel,
          start: () => {
            this.waiters.delete(waiter);
            signal?.removeEventListener('abort', cancel);
            this.owner = release;
            resolve();
          },
        };
        this.waiters.add(waiter);
        signal?.addEventListener('abort', cancel, { once: true });
      });
    } else {
      this.owner = release;
    }
    if (this.owner !== release || signal?.aborted) {
      release();
      throw new Error(cancellationMessage);
    }
    return release;
  }

  reset(): void {
    this.owner = undefined;
    for (const waiter of this.waiters) waiter.cancel();
  }
}

export class PermissionPromptCoordinator {
  private readonly queue = new AsyncQueue();
  private resetController = new AbortController();

  async resolve<T>(
    current: () => T | undefined,
    request: (signal: AbortSignal) => Promise<T>,
    signal?: AbortSignal,
  ): Promise<T> {
    const immediate = current();
    if (immediate !== undefined) return immediate;

    const combined = signal
      ? AbortSignal.any([signal, this.resetController.signal])
      : this.resetController.signal;
    let release: (() => void) | undefined;
    try {
      release = await this.queue.acquire(combined, 'Permission request cancelled');
      const resolved = current();
      if (resolved !== undefined) return resolved;
      if (combined.aborted) throw new Error('Permission request cancelled');
      const result = await request(combined);
      if (combined.aborted) throw new Error('Permission request cancelled');
      return result;
    } finally {
      release?.();
    }
  }

  reset(): void {
    const controller = this.resetController;
    this.resetController = new AbortController();
    this.queue.reset();
    controller.abort();
  }
}
