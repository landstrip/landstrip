// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { execFileSync } from 'node:child_process';
import project from '../../package.json' with { type: 'json' };
import checkLinks from './check-links.js';

export default function (config) {
  const fontFaces = [
    {
      family: 'IBM Plex Sans',
      url: 'fonts/IBMPlexSans-Regular-Latin1.woff2',
      weight: 400,
    },
    {
      family: 'IBM Plex Sans',
      url: 'fonts/IBMPlexSans-SemiBold-Latin1.woff2',
      weight: 600,
    },
    {
      family: 'IBM Plex Mono',
      url: 'fonts/IBMPlexMono-Regular-Latin1.woff2',
    },
  ];
  config.addPlugin(checkLinks, { requiredAssets: fontFaces.map(({ url }) => `/${url}`) });
  config.addGlobalData('fontFaces', fontFaces);
  config.addGlobalData('version', project.version);
  config.addGlobalData('repo', 'https://github.com/landstrip/landstrip');
  config.addPassthroughCopy('src/landstrip.png');
  config.addPassthroughCopy('src/landstrip-mokkivieras.svg');
  config.addPassthroughCopy({ '../../artwork/landstrip-shield.png': 'landstrip-shield.png' });
  config.addPassthroughCopy('src/landstrip.ico');
  config.addPassthroughCopy('src/fonts');
  config.addPassthroughCopy('logo.png');

  const source = '../landstrip/man/man1/landstrip.1';
  config.addWatchTarget(source);
  config.addShortcode('manual', () => {
    const args = ['-Thtml', '-Ofragment', '-Werror', source];
    const html = execFileSync(process.env.MANDOC || 'mandoc', args, { encoding: 'utf8' });
    return html.replace(/<pre>.*?<\/pre>/gs, (block) => block.replaceAll('\n<br/>\n', '\n'));
  });
  return { dir: { input: 'src', output: 'dist' } };
}
