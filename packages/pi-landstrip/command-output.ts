// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { closeSync, fstatSync, openSync, readSync, type Stats } from 'node:fs';
import { StringDecoder } from 'node:string_decoder';
import type { Theme } from '@earendil-works/pi-coding-agent';
import { wrapTextWithAnsi } from '@earendil-works/pi-tui';
import { clampLineToWidth, normalizeRenderWidth } from './markdown-view.ts';

const CHUNK_BYTES = 64 * 1024;
const MAX_CHECKPOINTS = 256;
const PAGE_PADDING = 32;

class TaskFileEndError extends Error {}

// Split only on LF, like renderPlainLines. Pi itself handles CR and ANSI
// state within each themed line. LF cannot be part of a UTF-8 sequence.
function* readLines(fd: number, offset: number, size: number, scratch: Buffer) {
  const decoder = new StringDecoder('utf8');
  let start = offset;
  let partial = '';
  for (let position = offset; position < size;) {
    const count = readSync(fd, scratch, 0, Math.min(scratch.length, size - position), position);
    if (!count) throw new TaskFileEndError('Unexpected end of task file');
    const chunk = scratch.subarray(0, count);
    let index = 0;
    while (index < chunk.length) {
      const newline = chunk.indexOf(0x0a, index);
      if (newline < 0) {
        partial += decoder.write(chunk.subarray(index));
        break;
      }
      const text =
        start < position
          ? partial + decoder.end(chunk.subarray(index, newline))
          : chunk.toString('utf8', index, newline);
      yield { offset: start, text };
      partial = '';
      index = newline + 1;
      start = position + index;
    }
    position += count;
  }
  if (start < size) {
    yield { offset: start, text: partial + decoder.end() };
  }
}

interface Position {
  offset: number;
  row: number;
}

interface LastLine extends Position {
  // Row count after applying trimEnd when this is the last nonblank line.
  total: number;
}

// Keep a viewport and sparse line-boundary checkpoints, not the wrapped transcript.
// A single long line still needs O(line length) space for the terminal wrapper.
export class CommandLogPager {
  private readonly scratch = Buffer.allocUnsafe(CHUNK_BYTES);
  private readonly renderWidth: number;
  private stamp?: Stats;
  private checkpoints: Position[] = [];
  private lastLine?: LastLine;
  private window?: { start: number; rows: string[] };

  constructor(
    readonly taskId: string,
    readonly path: string,
    readonly width: number,
    private readonly theme: Theme,
  ) {
    this.renderWidth = normalizeRenderWidth(width);
  }

  private wrap(text: string): string[] {
    return wrapTextWithAnsi(this.theme.fg('toolOutput', text), this.renderWidth);
  }

  private update(fd: number, stamp: Stats): void {
    const old = this.stamp;
    if (
      old &&
      old.dev === stamp.dev &&
      old.ino === stamp.ino &&
      old.birthtimeMs === stamp.birthtimeMs &&
      old.size === stamp.size &&
      old.mtimeMs === stamp.mtimeMs &&
      old.ctimeMs === stamp.ctimeMs
    )
      return;

    // Growth alone cannot distinguish an append from a truncate-and-rewrite.
    let checkpoints: Position[] = [{ offset: 0, row: 0 }];
    let stride = 256;
    let last: LastLine | undefined;
    let trimmedLast: string | undefined;
    let row = 0;
    for (const { offset, text } of readLines(fd, 0, stamp.size, this.scratch)) {
      if (row - checkpoints[checkpoints.length - 1]!.row >= stride) {
        checkpoints.push({ offset, row });
        if (checkpoints.length > MAX_CHECKPOINTS) {
          checkpoints = checkpoints.filter((_, i) => i % 2 === 0);
          stride *= 2;
        }
      }
      const next = row + this.wrap(text).length;
      const trimmed = text.trimEnd();
      if (trimmed) {
        last = { offset, row, total: next };
        trimmedLast = text === trimmed ? undefined : trimmed;
      }
      row = next;
    }
    // Only the last nonblank line is trimmed; all earlier rows retain their whitespace.
    if (last && trimmedLast !== undefined) last.total = last.row + this.wrap(trimmedLast).length;
    this.lastLine = last;
    this.checkpoints = checkpoints;
    this.window = undefined;
    this.stamp = stamp;
  }

  private readPage(fd: number, select: (total: number) => { start: number; count: number }) {
    const stamp = fstatSync(fd);
    this.update(fd, stamp);
    const last = this.lastLine;
    if (!last) return undefined;

    const { start, count } = select(last.total);
    const end = Math.min(start + count, last.total);
    let window = this.window;
    if (!window || start < window.start || end > window.start + window.rows.length) {
      const from = Math.max(0, start - PAGE_PADDING);
      const to = Math.min(last.total, end + PAGE_PADDING);
      // Checkpoint pruning keeps row 0, so the scan stops before running out.
      let i = this.checkpoints.length - 1;
      let checkpoint = this.checkpoints[i]!;
      while (checkpoint.row > from) checkpoint = this.checkpoints[--i]!;
      let { offset, row } = checkpoint;
      const rows: string[] = [];
      for (const line of readLines(fd, offset, stamp.size, this.scratch)) {
        const wrapped = this.wrap(line.offset === last.offset ? line.text.trimEnd() : line.text);
        const first = Math.max(0, from - row);
        const limit = Math.min(wrapped.length, to - row);
        for (let j = first; j < limit; j++) {
          const text = clampLineToWidth(wrapped[j]!, this.renderWidth);
          // Do not keep slices of a potentially very long source line alive.
          rows.push(Buffer.from(text, 'utf16le').toString('utf16le'));
        }
        row += wrapped.length;
        if (row >= to) break;
      }
      if (rows.length !== to - from) throw new TaskFileEndError('Task file changed during paging');
      window = this.window = { start: from, rows };
    }
    return {
      total: last.total,
      start,
      count,
      rows: window.rows.slice(start - window.start, end - window.start),
    };
  }

  page(select: (total: number) => { start: number; count: number }) {
    try {
      const fd = openSync(this.path, 'r');
      try {
        return this.readPage(fd, select);
      } finally {
        closeSync(fd);
      }
    } catch (error) {
      this.stamp = undefined;
      this.window = undefined;
      if (error instanceof TaskFileEndError || (error instanceof Error && 'syscall' in error)) {
        return undefined;
      }
      throw error;
    }
  }
}
