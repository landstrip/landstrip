// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) Jarkko Sakkinen 2026

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const manifest = 'ARTWORK.md';
const extensions = new Set([
  '.ai', '.apng', '.avif', '.bmp', '.cur', '.eps', '.gif', '.heic', '.heif',
  '.ico', '.jfif', '.jpeg', '.jpg', '.jxl', '.png', '.psd', '.svg', '.svgz',
  '.tif', '.tiff', '.webp', '.xbm', '.xcf', '.xpm',
]);
const files = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], {
  cwd: root,
  encoding: 'utf8',
}).split('\0');
const artwork = new Set(files.filter((path) => {
  if (path === 'README.md') {
    const readme = join(root, path);
    return existsSync(readme) && /^```mermaid[ \t]*\r?$/m.test(readFileSync(readme, 'utf8'));
  }
  return extensions.has(extname(path).toLowerCase()) && existsSync(join(root, path));
}));

function report(message) {
  console.error(`${manifest}: ${message}`);
  process.exitCode = 1;
}

const lines = readFileSync(join(root, manifest), 'utf8').split(/\r?\n/);
const heading = '## Artwork notices';
const start = lines.indexOf(heading);
const notices = new Set();

if (start < 0 || lines.lastIndexOf(heading) !== start) {
  report(`expected exactly one "${heading}" section`);
} else {
  let header = start + 1;
  while (lines[header]?.trim() === '') header++;
  let end = header;
  while (end < lines.length && !/^#{1,2} /.test(lines[end])) end++;
  while (end > header && lines[end - 1].trim() === '') end--;

  if (!/^\| *Artwork *\| *Copyright *\| *License *\| *Scope *\| *$/.test(lines[header] ?? '') ||
      !/^\|(?: *-{3,} *\|){4} *$/.test(lines[header + 1])) {
    report(`${header + 1}: expected the Artwork, Copyright, License, and Scope table`);
  } else {
    for (let i = header + 2; i < end; i++) {
      const fields = lines[i].split('|').map((field) => field.trim());
      const [leading, link, copyright, license, scope, trailing] = fields;
      if (fields.length !== 6 || leading !== '' || trailing !== '') {
        report(`${i + 1}: malformed artwork row; expected four table cells`);
        continue;
      }
      const [, title, anglePath, barePath] =
        /^\[([^\[\]]+)\]\((?:<([^<>]+)>|([^\s()<>]+))\)$/.exec(link) ?? [];
      const path = anglePath ?? barePath;
      if (!title?.trim() || !path || /[\\#?%:\x00-\x1f]/.test(path) ||
          path.split('/').some((part) => !part || part === '.' || part === '..')) {
        report(`${i + 1}: malformed artwork row; expected an exact local Markdown link`);
        continue;
      }
      if (notices.has(path)) report(`${i + 1}: duplicate notice for ${JSON.stringify(path)}`);
      notices.add(path);
      if (!artwork.has(path)) report(`${i + 1}: stale notice for ${JSON.stringify(path)}`);
      if (!/^© \d{4} \S/.test(copyright) || license !== 'CC-BY-SA-4.0' || !scope) {
        report(`${i + 1}: expected © YEAR HOLDER, CC-BY-SA-4.0, and a license scope`);
      }
    }
  }
}

for (const path of artwork) {
  if (!notices.has(path)) report(`missing notice for ${JSON.stringify(path)}`);
}
