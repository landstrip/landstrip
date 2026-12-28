// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import type { Theme } from '@earendil-works/pi-coding-agent';
import {
  Input,
  matchesKey,
  truncateToWidth,
  visibleWidth,
  wrapTextWithAnsi,
} from '@earendil-works/pi-tui';
import type { SandboxConfigFile } from '@landstrip/landstrip-api';
import type { SandboxOverview } from './index.ts';
import { PermissionPanel } from './permission-panel.ts';

interface Rule {
  value: string;
  origin: string;
}

interface Group {
  heading?: string;
  label: string;
  rules: Rule[];
}

export class PolicyInspector {
  private readonly groups: Group[];
  private readonly filter = new Input({ prompt: '/ ' });
  private selected = 0;
  private expanded = false;
  private scroll = 0;
  private pageSize = 1;

  constructor(overview: SandboxOverview, shellReads: string) {
    const sources = Object.entries(overview.sources);
    const rules = (read: (file: SandboxConfigFile) => string[] | undefined): Rule[] => {
      const origins = new Map<string, Set<string>>();
      for (const [source, file] of sources) {
        for (const value of read(file) ?? []) {
          const names = origins.get(value) ?? new Set<string>();
          names.add(source);
          origins.set(value, names);
        }
      }
      return Array.from(origins, ([value, names]) => ({
        value: PermissionPanel.display(value),
        origin: [...names].join(', '),
      }));
    };
    const session = (values: readonly string[]): Rule[] =>
      values.map((value) => ({ value: PermissionPanel.display(value), origin: 'Session' }));
    const sockets = rules((file) => file.network?.allowUnixSockets);
    if (overview.config.network.allowAllUnixSockets) {
      const source = [...sources].reverse().find(([, file]) => file.network?.allowAllUnixSockets);
      if (source) sockets.unshift({ value: 'All Unix sockets', origin: source[0] });
    }
    this.groups = [
      {
        heading: `Network · ${overview.networkMode}`,
        label: 'Allowed domains',
        rules: rules((file) => file.network?.allowedDomains),
      },
      { label: 'Denied domains', rules: rules((file) => file.network?.deniedDomains) },
      { label: 'Unix sockets', rules: sockets },
      {
        heading: `Filesystem · Shell reads: ${shellReads} · ${overview.readRuleScope}`,
        label: 'Denied reads',
        rules: rules((file) => file.filesystem?.denyRead),
      },
      { label: 'Always denied reads', rules: rules((file) => file.filesystem?.denyReadAlways) },
      { label: 'Allowed reads', rules: rules((file) => file.filesystem?.allowRead) },
      { label: 'Allowed writes', rules: rules((file) => file.filesystem?.allowWrite) },
      { label: 'Denied writes', rules: rules((file) => file.filesystem?.denyWrite) },
      { label: 'Always denied writes', rules: rules((file) => file.filesystem?.denyWriteAlways) },
    ];
    if (overview.config.macos?.allowMachLookup.length) {
      this.groups.push({
        heading: 'macOS',
        label: 'Mach lookup',
        rules: rules((file) => file.macos?.allowMachLookup),
      });
    }
    this.groups.push(
      { heading: 'Session grants', label: 'Domains', rules: session(overview.sessionDomains) },
      { label: 'Read paths', rules: session(overview.sessionReadPaths) },
      { label: 'Write paths', rules: session(overview.sessionWritePaths) },
      { label: 'Unix sockets', rules: session(overview.sessionUnixSockets) },
      { label: 'Endpoints', rules: session(overview.sessionEndpoints) },
    );
    this.filter.onSubmit = (value) => {
      this.filter.setValue(value.trim());
      this.filter.focused = false;
    };
    this.filter.onEscape = () => this.reset();
  }

  private reset(): void {
    this.filter.focused = false;
    this.filter.setValue('');
    this.expanded = false;
    this.scroll = 0;
  }

  private get searching(): boolean {
    return this.filter.focused || !!this.filter.getValue();
  }

  handleInput(data: string, close: () => void): void {
    if (this.filter.focused) {
      this.filter.handleInput(data);
      this.scroll = 0;
    } else if (matchesKey(data, 'escape')) {
      if (this.searching || this.expanded) this.reset();
      else close();
    } else if (data === '/') {
      this.filter.focused = true;
      this.expanded = false;
      this.scroll = 0;
    } else if (matchesKey(data, 'return') && !this.searching) {
      this.expanded = !this.expanded;
      this.scroll = 0;
    } else {
      const detail = this.expanded || this.searching;
      let position = detail ? this.scroll : this.selected;
      if (matchesKey(data, 'up')) position--;
      else if (matchesKey(data, 'down')) position++;
      else if (matchesKey(data, 'pageUp')) position -= this.pageSize;
      else if (matchesKey(data, 'pageDown')) position += this.pageSize;
      else if (matchesKey(data, 'home')) position = 0;
      else if (matchesKey(data, 'end')) position = Number.MAX_SAFE_INTEGER;
      else return;
      if (detail) this.scroll = Math.max(0, position);
      else this.selected = Math.max(0, Math.min(position, this.groups.length - 1));
    }
  }

  private preview(rules: Rule[], width: number): string {
    if (!rules.length) return 'none';
    let preview = '';
    for (const [index, { value, origin }] of rules.entries()) {
      const next = `${preview}${index ? ', ' : ''}${value} [${origin}]`;
      const remaining = rules.length - index - 1;
      const suffix = remaining ? ` · ${remaining} more` : '';
      if (visibleWidth(next + suffix) > width) {
        if (!index) return `${rules.length} ${rules.length === 1 ? 'rule' : 'rules'}`;
        return `${preview} · ${remaining + 1} more`;
      }
      preview = next;
    }
    return preview;
  }
  render(theme: Theme, width: number, height: number): string[] {
    const lines: string[] = [];
    const header: string[] = [];
    const detail = this.expanded || this.searching;
    const query = this.filter.getValue().trim().toLowerCase();
    let matches = 0;
    let cursor = 0;
    for (const [index, group] of this.groups.entries()) {
      const { heading, label, rules } = group;
      if (!detail) {
        if (heading) lines.push(theme.fg('accent', heading));
        const selected = this.selected === index;
        if (selected) cursor = lines.length;
        const prefix = selected ? theme.fg('accent', '› ') : '  ';
        const name = theme.fg(selected ? 'accent' : 'dim', label.padEnd(20));
        lines.push(`${prefix}${name} ${this.preview(rules, width - 23)}`);
        continue;
      }
      if (this.expanded && index !== this.selected) continue;
      for (const { value, origin } of rules) {
        if (query && !`${label} ${value} ${origin}`.toLowerCase().includes(query)) continue;
        matches++;
        const source = this.searching ? `${label} · ${origin}` : origin;
        lines.push(...wrapTextWithAnsi(`${theme.fg('accent', source)}  ${value}`, width));
      }
    }
    if (this.searching) {
      if (this.filter.focused) header.push(...this.filter.render(Math.max(4, width)));
      else header.push(theme.fg('accent', `/ ${this.filter.getValue()}`));
      header.push(theme.fg('dim', `${matches} ${matches === 1 ? 'match' : 'matches'}`));
    } else if (this.expanded) {
      header.push(theme.bold(`${this.groups[this.selected]!.label} · ${matches}`));
    }
    if (!lines.length)
      lines.push(theme.fg('muted', this.searching ? 'No matching rules.' : 'No rules.'));
    this.pageSize = Math.max(1, height - header.length - 2);
    const maxScroll = Math.max(0, lines.length - this.pageSize);
    if (!detail) this.scroll = Math.max(0, cursor - Math.floor(this.pageSize / 2));
    this.scroll = Math.min(this.scroll, maxScroll);
    const shown = lines.slice(this.scroll, this.scroll + this.pageSize);
    const range = maxScroll
      ? `${this.scroll + 1}–${this.scroll + shown.length} of ${lines.length}`
      : '';
    const hint = this.filter.focused
      ? 'Enter apply  ·  Esc clear filter'
      : this.searching
        ? '/ edit filter  ·  Esc clear filter'
        : this.expanded
          ? 'Esc back  ·  / filter'
          : '/ filter  ·  Enter details  ·  Esc close';
    const navigation =
      maxScroll && !this.filter.focused
        ? '↑ / ↓ scroll  ·  '
        : !detail
          ? 'Up / Down select  ·  '
          : '';
    return [...header, ...shown, theme.fg('dim', range), theme.fg('muted', navigation + hint)].map(
      (line) => truncateToWidth(line, width),
    );
  }
}
