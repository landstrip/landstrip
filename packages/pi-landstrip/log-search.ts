// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import type { Theme } from '@earendil-works/pi-coding-agent';
import {
  Input,
  replaceControlCharacters,
  stripTerminalSequences,
  truncateToWidth,
  visibleWidth,
  wrapTextWithAnsi,
} from '@earendil-works/pi-tui';

export class LogSearch {
  readonly input = new Input({ prompt: '/ ' });
  private key?: string;
  private width?: number;
  private text = '';
  private rows: string[] = [];
  private offsets = new Int32Array(0);
  private query = '';
  private hits: number[] = [];
  private selected = 0;
  private reveal = false;
  private height = 0;

  constructor(
    readonly previousFollow: boolean,
    readonly previousScroll: number,
    clear: () => void,
  ) {
    this.input.focused = true;
    this.input.onEscape = clear;
    this.input.onSubmit = (value) => {
      if (!value.trim()) clear();
      else this.input.focused = false;
    };
  }

  update(key: string, width: number, load: () => string): readonly string[] {
    const query = this.input.getValue().trim();
    const reload = key !== this.key;
    const changed = query !== this.query;
    if (!reload && !changed && width === this.width) return this.rows;
    const previous = this.currentRow();
    if (reload || changed) this.hits = [];
    if (reload || width !== this.width) {
      this.rows = [];
      this.offsets = new Int32Array(0);
    }
    if (reload) {
      this.key = undefined;
      this.text = '';
      const lines = stripTerminalSequences(load()).split(/\r\n?|\n/);
      for (let i = 0; i < lines.length; i++) lines[i] = replaceControlCharacters(lines[i]!);
      this.text = lines.join('\n');
      this.key = key;
    }
    if (reload || width !== this.width) {
      this.rows = wrapTextWithAnsi(this.text, width);
      let offset = 0;
      this.offsets = new Int32Array(this.rows.length);
      for (const [index, row] of this.rows.entries()) {
        const start = this.text.indexOf(row, offset);
        this.offsets[index] = start;
        offset = start + row.length;
      }
      this.width = width;
    }
    if (changed) this.selected = 0;
    this.query = query;
    if (query && (reload || changed)) {
      const literal = new RegExp(query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'giu');
      for (const match of this.text.matchAll(literal)) this.hits.push(match.index);
    }
    this.selected = Math.max(0, Math.min(this.selected, this.hits.length - 1));
    this.reveal =
      this.hits.length > 0 && (changed || this.currentRow() !== previous || this.reveal);
    return this.rows;
  }

  move(delta: number): void {
    const count = this.hits.length;
    if (!count) return;
    this.selected = (this.selected + delta + count) % count;
    this.reveal = true;
  }

  private upperBound(offsets: ArrayLike<number>, value: number): number {
    let low = 0;
    let high = offsets.length;
    while (low < high) {
      const mid = Math.floor((low + high) / 2);
      if (offsets[mid]! <= value) low = mid + 1;
      else high = mid;
    }
    return low;
  }

  private currentRow(): number {
    return this.upperBound(this.offsets, this.hits[this.selected] ?? -1) - 1;
  }

  position(scroll: number, height: number): number {
    if (!this.reveal && height === this.height) return scroll;
    this.height = height;
    if (!this.hits.length) return scroll;
    this.reveal = false;
    return Math.max(0, this.currentRow() - Math.floor(height / 2));
  }

  highlight(theme: Theme, row: number): string {
    // The viewport supplies an index into the rows returned by update().
    const line = this.rows[row]!;
    const start = this.offsets[row]!;
    let hit = this.upperBound(this.hits, start - this.query.length);
    let result = '';
    let cursor = 0;
    while (hit < this.hits.length) {
      const offset = this.hits[hit]!;
      if (offset >= start + line.length) break;
      const from = offset - start;
      const to = from + this.query.length;
      const left = Math.max(0, from);
      const match = line.slice(left, to);
      result += line.slice(cursor, left);
      result +=
        hit === this.selected ? theme.inverse(match) : theme.fg('accent', theme.bold(match));
      cursor = to;
      hit++;
    }
    return result + line.slice(cursor);
  }

  prompt(theme: Theme, width: number): string {
    const count = !this.query
      ? ''
      : this.hits.length
        ? `${this.selected + 1} of ${this.hits.length}`
        : 'No matches';
    const available = Math.max(4, width - visibleWidth(count) - 1);
    const field = this.input.focused
      ? this.input.render(available)[0]!
      : truncateToWidth(`/ ${this.query}`, available);
    return `${field}${' '.repeat(Math.max(1, available - visibleWidth(field) + 1))}${theme.fg('accent', count)}`;
  }
}
