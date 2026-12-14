// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';

export { expandHomePath, isRecord } from '@landstrip/landstrip-api/shared';

/** Expand OpenCode-style `{file:path}` tokens. Relative paths use baseDir. */
export function expandFileReferences(text: string, baseDir: string): string {
  if (!text.includes('{file:')) return text;
  const matches = Array.from(text.matchAll(/\{file:[^}]+\}/g));
  if (matches.length === 0) return text;

  let out = '';
  let cursor = 0;
  for (const match of matches) {
    const token = match[0];
    const index = match.index ?? 0;
    out += text.slice(cursor, index);

    let filePath = token.slice('{file:'.length, -1);
    if (filePath.startsWith('~/')) filePath = join(homedir(), filePath.slice(2));
    const resolved = isAbsolute(filePath) ? filePath : resolve(baseDir, filePath);
    try {
      out += readFileSync(resolved, 'utf8').trim();
    } catch (error) {
      const detail =
        error instanceof Error && 'code' in error && error.code === 'ENOENT'
          ? `${resolved} does not exist`
          : error instanceof Error
            ? error.message
            : String(error);
      throw new Error(`bad file reference: "${token}" ${detail}`);
    }
    cursor = index + token.length;
  }
  out += text.slice(cursor);
  return out;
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

const OPENCODE_THEME_COLORS = new Set([
  'primary',
  'secondary',
  'accent',
  'success',
  'warning',
  'error',
  'info',
]);

/** Map OpenCode theme color names onto Pi ThemeColor keys. */
const THEME_COLOR_ALIASES: Record<string, string> = {
  primary: 'accent',
  // OpenCode TUI secondary is magenta; Pi has no secondary slot.
  secondary: 'customMessageLabel',
  accent: 'accent',
  success: 'success',
  warning: 'warning',
  error: 'error',
  info: 'accent',
};

/** ANSI fallbacks when no theme is available (e.g. status line). */
const NAMED_COLOR_ANSI: Record<string, string> = {
  primary: '\x1b[36m',
  secondary: '\x1b[35m',
  accent: '\x1b[36m',
  success: '\x1b[32m',
  warning: '\x1b[33m',
  error: '\x1b[31m',
  info: '\x1b[36m',
};

export function isAgentColor(value: string): boolean {
  if (/^#[0-9a-fA-F]{6}$/.test(value)) return true;
  return OPENCODE_THEME_COLORS.has(value);
}

/** Color text with an agent color (hex or OpenCode theme name). */
export function colorizeAgentText(
  color: string | undefined,
  text: string,
  themeFg?: (name: string, value: string) => string,
  fallback = 'accent',
): string {
  if (!color) return themeFg ? themeFg(fallback, text) : text;
  if (color.startsWith('#')) {
    const r = Number.parseInt(color.slice(1, 3), 16);
    const g = Number.parseInt(color.slice(3, 5), 16);
    const b = Number.parseInt(color.slice(5, 7), 16);
    return `\x1b[38;2;${r};${g};${b}m${text}\x1b[39m`;
  }
  if (themeFg) return themeFg(THEME_COLOR_ALIASES[color] ?? fallback, text);
  const ansi = NAMED_COLOR_ANSI[color];
  return ansi ? `${ansi}${text}\x1b[39m` : text;
}

export class AsyncQueue {
  private tail = Promise.resolve();
  private generation = 0;
  private resetWaiters: Array<() => void> = [];

  async acquire(
    signal?: AbortSignal,
    cancellationMessage = 'Request cancelled',
  ): Promise<() => void> {
    if (signal?.aborted) throw new Error(cancellationMessage);
    const generation = this.generation;
    let release: (() => void) | undefined;
    const previous = this.tail;
    this.tail = new Promise<void>((resolve) => {
      release = resolve;
    });

    const finish = (): void => {
      release?.();
    };

    let wakeReset: (() => void) | undefined;
    const resetSignal = new Promise<void>((resolve) => {
      wakeReset = resolve;
      this.resetWaiters.push(resolve);
    });

    const dropResetWaiter = (): void => {
      if (!wakeReset) return;
      const index = this.resetWaiters.indexOf(wakeReset);
      if (index >= 0) this.resetWaiters.splice(index, 1);
      wakeReset = undefined;
    };

    try {
      if (!signal) {
        await Promise.race([previous, resetSignal]);
      } else {
        let abort: (() => void) | undefined;
        try {
          await Promise.race([
            previous,
            resetSignal,
            new Promise<never>((_resolve, reject) => {
              abort = () => reject(new Error(cancellationMessage));
              signal.addEventListener('abort', abort, { once: true });
            }),
          ]);
        } finally {
          if (abort) signal.removeEventListener('abort', abort);
        }
      }
      if (this.generation !== generation) {
        throw new Error(cancellationMessage);
      }
      return finish;
    } catch (error) {
      // Advance the abandoned chain so later waiters still make progress.
      void previous.finally(finish);
      throw error;
    } finally {
      dropResetWaiter();
    }
  }

  reset(): void {
    this.generation += 1;
    this.tail = Promise.resolve();
    const waiters = this.resetWaiters.splice(0);
    for (const wake of waiters) wake();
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
