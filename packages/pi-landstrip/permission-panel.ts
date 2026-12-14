// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import {
  type ExtensionContext,
  getSelectListTheme,
  keyText,
  type Theme,
} from '@earendil-works/pi-coding-agent';
import { SelectList, truncateToWidth, wrapTextWithAnsi } from '@earendil-works/pi-tui';
import { isProjectTrusted } from './config.ts';

export type GrantChoice = 'once' | 'session' | 'project' | 'global';
type Choice = GrantChoice | 'abort';

interface PermissionRequest {
  title: string;
  label?: string;
  note?: string;
  retryCommand?: string;
  once: 'call' | 'run';
  limit: 'once' | 'session' | { globalPath: string; projectPath: string };
  requests: readonly {
    permission: string;
    resource: string;
    scopes?: readonly string[];
  }[];
}

interface Option {
  value: Choice;
  label: string;
  effect: string;
  hint?: string;
}

export class PermissionPanel {
  constructor(private readonly request: PermissionRequest) {}

  static display(value: string): string {
    return value.replace(
      /[\p{Cc}\p{Bidi_Control}\p{Zl}\p{Zp}]/gu,
      (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`,
    );
  }

  private options(ctx: ExtensionContext): Option[] {
    const { limit, once } = this.request;
    const options: Option[] = [
      {
        value: 'once',
        label: 'Allow once',
        effect: once === 'run' ? 'This run only' : 'This call only',
      },
    ];
    if (limit !== 'once') {
      options.push({
        value: 'session',
        label: 'Allow for this session',
        effect: 'Until this session ends',
      });
    }
    if (typeof limit === 'object') {
      if (isProjectTrusted(ctx)) {
        options.push({
          value: 'project',
          label: 'Allow for this project',
          effect: `Save to ${PermissionPanel.display(limit.projectPath)}`,
          hint: 'save to .pi/sandbox.json',
        });
      }
      options.push({
        value: 'global',
        label: 'Allow for all projects',
        effect: `Save to ${PermissionPanel.display(limit.globalPath)}`,
        hint: 'save to ~/.pi/agent/sandbox.json',
      });
    }
    options.push({ value: 'abort', label: 'Keep blocked', effect: 'No access granted' });
    return options;
  }

  private details(choice?: Choice, theme?: Theme): string[] {
    const { requests, note, once, label, retryCommand } = this.request;
    const lines: string[] = [];
    const muted = (text: string) => (theme ? theme.fg('muted', text) : text);
    const warning = (text: string) => (theme ? theme.fg('warning', text) : text);
    if (label) lines.push(muted(PermissionPanel.display(label)));
    if (retryCommand !== undefined) {
      lines.push(warning('Approval reruns the entire command. Earlier steps may run twice.'));
      lines.push(`${muted('Command')}    ${PermissionPanel.display(retryCommand)}`);
    }
    const preview = choice !== 'abort' && !(choice === 'once' && once === 'call');
    let widened = false;
    for (const { permission, resource, scopes } of requests) {
      const operation = PermissionPanel.display(permission);
      lines.push(`${muted('Requested')}  ${operation}: ${PermissionPanel.display(resource)}`);
      if (preview && scopes && (scopes.length !== 1 || scopes[0] !== resource)) {
        widened = true;
        const prefix = !choice && once === 'call' ? 'Session or saved grant' : 'Grants   ';
        for (const scope of scopes) {
          const grant = `${prefix}  ${operation}: ${PermissionPanel.display(scope)}`;
          lines.push(warning(grant));
        }
      }
    }
    if (widened) lines.push(warning('The grant can cover other paths too.'));
    if (note) lines.push(muted(PermissionPanel.display(note)));
    return lines;
  }

  async ask(ctx: ExtensionContext, signal: AbortSignal): Promise<Choice> {
    if (!ctx.hasUI || signal.aborted) return 'abort';
    const options = this.options(ctx);
    const { title } = this.request;
    let option: Option | undefined;
    if (ctx.mode === 'tui') {
      option = await this.select(ctx, options, signal);
    } else {
      const labels = options.map(({ label, hint }) => (hint ? `${label} — ${hint}` : label));
      const selected = await ctx.ui.select([title, ...this.details()].join('\n'), labels, {
        signal,
      });
      if (selected !== undefined) option = options[labels.indexOf(selected)];
    }
    if (!option || signal.aborted) return 'abort';
    if (option.value === 'project' || option.value === 'global') {
      const confirmed = await ctx.ui.confirm(
        'Save this permission?',
        [title, ...this.details(option.value), '', option.effect].join('\n'),
        { signal },
      );
      if (!confirmed || signal.aborted) return 'abort';
    }
    return option.value;
  }

  private select(
    ctx: ExtensionContext,
    options: Option[],
    signal: AbortSignal,
  ): Promise<Option | undefined> {
    const { title } = this.request;
    return ctx.ui.custom<Option | undefined>(
      (tui, theme, keys, done) => {
        const list = new SelectList(options, options.length, getSelectListTheme(), {
          truncatePrimary: ({ text, maxWidth, item }) =>
            text.length <= maxWidth ? text : item.value === 'abort' ? 'Deny' : item.value,
        });
        let selected = options[0];
        let page = 0;
        let pages = 1;
        let renderedPage = -1;
        let closed = false;
        const finish = (answer?: Option) => {
          if (closed) return;
          closed = true;
          signal.removeEventListener('abort', cancel);
          done(answer);
        };
        const cancel = () => finish();
        list.onCancel = cancel;
        list.onSelect = () => {
          if (selected.value === 'abort') return cancel();
          if (renderedPage !== page) return;
          if (page === pages - 1) return finish(selected);
          page++;
          tui.requestRender();
        };
        list.onSelectionChange = (item) => {
          const option = options.find(({ value }) => value === item.value);
          if (!option) return cancel();
          selected = option;
          renderedPage = -1;
          page = 0;
          tui.requestRender();
        };
        if (signal.aborted) cancel();
        else signal.addEventListener('abort', cancel, { once: true });

        return {
          capturesViewportInput: true,
          dispose: () => signal.removeEventListener('abort', cancel),
          invalidate: () => list.invalidate(),
          handleInput(data: string) {
            if (closed) return;
            if (keys.matches(data, 'tui.select.pageDown')) {
              if (renderedPage !== page) return;
              page = Math.min(page + 1, pages - 1);
            } else if (keys.matches(data, 'tui.select.pageUp')) page = Math.max(page - 1, 0);
            else return list.handleInput(data);
            tui.requestRender();
          },
          render: (width: number) => {
            if (width < 1) return [];
            const menu = list.render(width);
            const effect = theme.fg(
              selected.hint ? 'warning' : 'muted',
              `Scope      ${selected.effect}`,
            );
            const details = [...this.details(selected.value, theme), effect].flatMap((line) =>
              wrapTextWithAnsi(line, width),
            );
            const size = Math.max(1, tui.terminal.rows - menu.length - 6);
            pages = Math.ceil(details.length / size);
            page = Math.min(page, pages - 1);
            renderedPage = page;
            const paging =
              pages > 1
                ? `  ${page + 1}/${pages} · ${keyText('tui.select.pageUp')}/${keyText('tui.select.pageDown')}`
                : '';
            const action =
              page < pages - 1 && selected.value !== 'abort'
                ? 'next'
                : selected.value === 'abort'
                  ? 'deny'
                  : this.request.retryCommand !== undefined
                    ? 'allow & rerun'
                    : 'select';
            const hint = `${keyText('tui.select.confirm')} ${action}  ·  ${keyText('tui.select.cancel')} deny  ·  ${keyText('tui.select.up')}/${keyText('tui.select.down')} move`;
            return [
              theme.fg('accent', theme.bold(title)) + theme.fg('dim', paging),
              ...details.slice(page * size, (page + 1) * size),
              '',
              ...menu,
              '',
              theme.fg('dim', hint),
            ].map((line) => truncateToWidth(line, width));
          },
        };
      },
      { blocked: { kind: 'permission', message: title } },
    );
  }
}
