// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import type { Theme } from '@earendil-works/pi-coding-agent';
import { matchesKey, wrapTextWithAnsi } from '@earendil-works/pi-tui';
import type { AgentCatalog, AgentDefinition } from './agents.ts';
import { PermissionPanel } from './permission-panel.ts';

export class AgentInspector {
  private readonly content: string[] = [];
  private rows: string[] = [];
  private width = 0;
  private scroll = 0;
  private pageSize = 1;

  constructor(
    private readonly theme: Theme,
    agent: AgentDefinition | undefined,
    catalog: AgentCatalog,
    currentModel: string,
    thinkingLevels: ReadonlySet<string>,
  ) {
    const display = PermissionPanel.display;
    const heading = (label: string) => theme.fg('accent', theme.bold(label));
    const lines = this.content;
    if (agent) {
      const { origin, variant } = agent;
      lines.push(
        heading(`@${display(agent.name)}`) + (agent.disabled ? ' · Disabled' : ' · Enabled'),
        display(agent.description ?? 'No description'),
        '',
        `Mode     ${agent.mode}`,
        `Model    ${agent.model ? display(agent.model) : `${display(currentModel)} (inherited)`}`,
        `Source   ${agent.source === 'local' ? 'project' : agent.source}`,
      );
      if (origin?.path) {
        const label = origin.kind === 'pi-markdown' ? 'Markdown' : 'Config';
        lines.push(`${label.padEnd(9)}${display(origin.path)}`);
      }
      if (origin?.overridePath) lines.push(`Override ${display(origin.overridePath)}`);
      if (variant) {
        lines.push(
          thinkingLevels.has(variant)
            ? `Thinking ${display(variant)}`
            : theme.fg('warning', `Unsupported thinking level: ${display(variant)}`),
        );
      }
      if (agent.steps) lines.push(`Worker turn limit: ${agent.steps}`);
      const options = Object.keys(agent.providerOptions);
      if (options.length) {
        lines.push(
          theme.fg('warning', `Unsupported provider options: ${options.map(display).join(', ')}`),
        );
      }
      const count = catalog.permissions.length + agent.permissions.length;
      lines.push(
        '',
        heading(`Permissions · ${count}`),
        theme.fg('dim', 'Last matching rule wins. Default: ask.'),
      );
      for (const [label, rules] of [
        ['Catalog', catalog.permissions],
        ['Agent', agent.permissions],
      ] as const) {
        if (!rules.length) continue;
        lines.push(theme.bold(`${label} · ${rules.length}`));
        for (const { permission, pattern, action } of rules) {
          const color = action === 'deny' ? 'error' : action === 'allow' ? 'success' : 'warning';
          lines.push(
            `  ${theme.fg(color, action.padEnd(5))}  ${display(permission)}  ${display(pattern)}`,
          );
        }
      }
      lines.push('', heading('Prompt'));
      if (!agent.prompt) lines.push(theme.fg('muted', 'No agent prompt.'));
      else for (const line of agent.prompt.split(/\r?\n/)) lines.push(display(line));
    }
    if (catalog.diagnostics.length) {
      if (agent) lines.push('');
      lines.push(heading(`Catalog diagnostics · ${catalog.diagnostics.length}`));
      for (const diagnostic of catalog.diagnostics)
        lines.push(theme.fg('error', display(diagnostic)));
    }
  }

  handleInput(data: string): void {
    if (matchesKey(data, 'up')) this.scroll--;
    else if (matchesKey(data, 'down')) this.scroll++;
    else if (matchesKey(data, 'pageUp')) this.scroll -= this.pageSize;
    else if (matchesKey(data, 'pageDown')) this.scroll += this.pageSize;
    else if (matchesKey(data, 'home')) this.scroll = 0;
    else if (matchesKey(data, 'end')) this.scroll = this.rows.length;
  }

  render(width: number, height: number): string[] {
    if (width !== this.width) {
      this.rows = this.content.flatMap((line) => wrapTextWithAnsi(line, width));
      this.width = width;
    }
    this.pageSize = Math.max(1, height - 1);
    this.scroll = Math.max(0, Math.min(this.scroll, this.rows.length - this.pageSize));
    const shown = this.rows.slice(this.scroll, this.scroll + this.pageSize);
    const footer =
      this.rows.length > this.pageSize
        ? `Esc back  ·  ${this.scroll + 1}–${this.scroll + shown.length} of ${this.rows.length}  ·  Page Up / Down scroll`
        : 'Esc back';
    return [...shown, this.theme.fg('muted', footer)];
  }
}
