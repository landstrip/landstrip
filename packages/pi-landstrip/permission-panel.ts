// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { type ExtensionContext, keyText, type Theme } from '@earendil-works/pi-coding-agent';
import {
  matchesKey,
  truncateToWidth,
  visibleWidth,
  wrapTextWithAnsi,
} from '@earendil-works/pi-tui';
import { isProjectTrusted } from './config.ts';
import { PANEL_INSET, panelRow } from './panel.ts';

export type GrantChoice = 'once' | 'session' | 'project' | 'global';
type Choice = GrantChoice | 'abort';

const buttons: Record<Choice, string> = {
  once: 'Allow once',
  session: 'Allow for session',
  project: 'Allow for project',
  global: 'Allow globally',
  abort: 'Deny',
};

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

const deny: Option = { value: 'abort', label: 'Keep blocked', effect: 'No access granted' };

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
    options.push(deny);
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
      const confirmed =
        ctx.mode === 'tui'
          ? (await this.select(ctx, [deny, option], signal, option)) === option
          : await ctx.ui.confirm(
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
    saving?: Option,
  ): Promise<Option | undefined> {
    const title = saving ? 'Save this permission?' : this.request.title;
    return ctx.ui.custom<Option | undefined>(
      (tui, theme, keys, done) => {
        const labels = options.map(({ value }) =>
          saving && value !== 'abort' ? 'Save permission' : buttons[value],
        );
        let index = 0;
        let lastWidth = 0;
        let lastRows = 0;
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
        const move = (delta: number) => {
          index = (index + delta + options.length) % options.length;
          renderedPage = -1;
          page = 0;
          tui.requestRender();
        };
        if (signal.aborted) cancel();
        else signal.addEventListener('abort', cancel, { once: true });

        return {
          capturesViewportInput: true,
          dispose: () => signal.removeEventListener('abort', cancel),
          invalidate() {
            renderedPage = -1;
          },
          handleInput(data: string) {
            if (closed) return;
            if (keys.matches(data, 'tui.select.cancel')) return cancel();
            if (keys.matches(data, 'tui.select.up') || matchesKey(data, 'left')) return move(-1);
            if (keys.matches(data, 'tui.select.down') || matchesKey(data, 'right')) return move(1);
            if (keys.matches(data, 'tui.select.pageUp')) page = Math.max(page - 1, 0);
            else if (keys.matches(data, 'tui.select.pageDown')) {
              if (renderedPage !== page) return;
              page = Math.min(page + 1, pages - 1);
            } else if (keys.matches(data, 'tui.select.confirm')) {
              const selected = options[index]!;
              if (selected.value === 'abort') return cancel();
              if (renderedPage !== page) return;
              if (page === pages - 1) return finish(selected);
              page++;
            } else return;
            tui.requestRender();
          },
          render: (width: number) => {
            const rows = tui.terminal.rows;
            const inner = width - PANEL_INSET;
            if (width !== lastWidth || rows !== lastRows) {
              page = 0;
              renderedPage = -1;
              lastWidth = width;
              lastRows = rows;
            }
            // Never approve a request with its scope or selected action clipped.
            if (inner < 24 || rows < 5) {
              return [truncateToWidth('Resize or Esc to deny', Math.max(0, width))];
            }
            const selected = options[index]!;
            const preview = saving ?? selected;
            const effect = theme.fg(
              preview.hint ? 'warning' : 'muted',
              `Scope      ${preview.effect}`,
            );
            const details = [...this.details(preview.value, theme), effect].flatMap((line) =>
              wrapTextWithAnsi(line, inner),
            );
            const choices = labels.map((label, i) =>
              i === index
                ? theme.inverse(theme.fg('warning', ` ${label} `))
                : theme.fg('muted', ` ${label} `),
            );
            const bar = choices.join(' ');
            const menu =
              visibleWidth(bar) <= inner
                ? [bar]
                : rows >= choices.length + 5
                  ? choices
                  : [`‹ ${choices[index]} ›`];
            const spacious = rows >= menu.length + 12;
            const size = rows - menu.length - (spacious ? 8 : 2);
            pages = Math.ceil(details.length / size);
            page = Math.min(page, pages - 1);
            renderedPage = page;
            const paging =
              pages > 1
                ? theme.fg(
                    'accent',
                    `${page + 1}/${pages} · ${keyText('tui.select.pageUp')}/${keyText('tui.select.pageDown')}  `,
                  )
                : '';
            let action = 'confirm';
            if (selected.value === 'abort') action = 'deny';
            else if (page < pages - 1) action = 'next';
            else if (saving) action = 'save';
            else if (this.request.retryCommand !== undefined) action = 'allow & rerun';
            const direction = menu.length > 1 ? '↑ ↓' : '← →';
            const confirm = keyText('tui.select.confirm');
            const cancelKey = keyText('tui.select.cancel');
            const hint = `${confirm} ${action}   ${cancelKey} deny   ${direction} select`;
            const compactHint = `${direction}  ${confirm} ${action}  ${cancelKey.split('/')[0]} deny`;
            const header =
              theme.fg('warning', '△ ') + theme.bold(saving ? title : 'Permission required');
            const subtitle = theme.fg('muted', this.request.title);
            const body = [
              ...(spacious ? [''] : []),
              paging + header,
              ...(spacious ? [subtitle, ''] : []),
              ...details.slice(page * size, (page + 1) * size),
              ...(spacious ? [''] : []),
            ];
            const footer = [
              ...menu,
              theme.fg('muted', visibleWidth(hint) <= inner ? hint : compactHint),
            ];
            if (spacious) {
              footer.unshift('');
              footer.push('');
            }
            return [
              ...body.map((line) => panelRow(theme, width, line, false, 'warning')),
              ...footer.map((line) => panelRow(theme, width, line, true, 'warning')),
            ];
          },
        };
      },
      {
        overlay: true,
        overlayOptions: { anchor: 'center', width: 88 },
        blocked: { kind: 'permission', message: title },
      },
    );
  }
}
