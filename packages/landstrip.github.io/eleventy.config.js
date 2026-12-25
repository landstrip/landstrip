// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { execFileSync } from 'node:child_process';
import project from '../../package.json' with { type: 'json' };
import checkLinks from './check-links.js';

export default function (config) {
  config.addPlugin(checkLinks);
  config.addGlobalData('version', project.version);
  config.addGlobalData('repo', 'https://github.com/landstrip/landstrip');
  config.addPassthroughCopy('src/landstrip.png');
  config.addPassthroughCopy('src/landstrip-mokkivieras.svg');
  config.addPassthroughCopy('src/landstrip-shield.png');
  config.addPassthroughCopy('src/landstrip.ico');
  config.addPassthroughCopy('src/fonts');
  config.addPassthroughCopy('logo.png');

  const source = '../../crates/landstrip/man/man1/landstrip.1';
  config.addWatchTarget(source);
  config.addShortcode('manual', () => {
    const args = ['-Thtml', '-Ofragment', '-Werror', source];
    const html = execFileSync(process.env.MANDOC || 'mandoc', args, { encoding: 'utf8' });
    return html.replace(/<pre>.*?<\/pre>/gs, (block) => block.replaceAll('\n<br/>\n', '\n'));
  });
  return { dir: { input: 'src', output: 'dist' } };
}
