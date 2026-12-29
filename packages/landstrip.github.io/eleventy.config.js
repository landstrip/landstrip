// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { execFileSync } from 'node:child_process';
import { isAbsolute, relative, sep } from 'node:path';
import checkLinks from './check-links.js';

export default function (config) {
  for (const name of ['LANDSTRIP_VERSION', 'LANDSTRIP_MANPAGE', 'LANDSTRIP_SHIELD']) {
    const value = process.env[name];
    if (!value) {
      throw new Error(`${name} must be set and non-empty.`);
    }
    if (name !== 'LANDSTRIP_VERSION' && !isAbsolute(value)) {
      throw new Error(`${name} must be an absolute path.`);
    }
  }
  const { LANDSTRIP_VERSION, LANDSTRIP_MANPAGE, LANDSTRIP_SHIELD } = process.env;
  const cwd = process.cwd();
  const manpage = relative(cwd, LANDSTRIP_MANPAGE).split(sep).join('/');
  const shield = relative(cwd, LANDSTRIP_SHIELD).split(sep).join('/');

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
  config.addGlobalData('version', LANDSTRIP_VERSION);
  config.addGlobalData('repo', 'https://github.com/landstrip/landstrip');
  config.addPassthroughCopy('src/landstrip.png');
  config.addPassthroughCopy('src/landstrip-mokkivieras.svg');
  config.addPassthroughCopy({ [shield]: 'landstrip-shield.png' });
  config.addPassthroughCopy('src/landstrip.ico');
  config.addPassthroughCopy('src/fonts');
  config.addPassthroughCopy('logo.png');

  config.addWatchTarget(manpage);
  config.addShortcode('manual', () => {
    const args = ['-Thtml', '-Ofragment', '-Werror', LANDSTRIP_MANPAGE];
    const html = execFileSync(process.env.MANDOC || 'mandoc', args, { encoding: 'utf8' });
    return html.replace(/<pre>.*?<\/pre>/gs, (block) => block.replaceAll('\n<br/>\n', '\n'));
  });
  return { dir: { input: 'src', output: 'dist' } };
}
