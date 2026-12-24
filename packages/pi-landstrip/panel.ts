// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import type { Theme } from '@earendil-works/pi-coding-agent';
import { truncateToWidth, visibleWidth } from '@earendil-works/pi-tui';

// One column for the keyline and one space on each side of the content.
export const PANEL_INSET = 3;

export function panelRow(
  theme: Theme,
  width: number,
  content: string,
  raised: boolean,
  accent: 'accent' | 'warning',
): string {
  if (width <= PANEL_INSET) return ' '.repeat(Math.max(0, width));
  const line = truncateToWidth(content, width - PANEL_INSET);
  const padding = ' '.repeat(width - 2 - visibleWidth(line));
  return (
    theme.fg(accent, '┃') +
    theme.bg(raised ? 'userMessageBg' : 'customMessageBg', ` ${line}${padding}`)
  );
}
