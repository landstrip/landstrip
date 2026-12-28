// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { relative, sep } from 'node:path';
import { Parser } from 'htmlparser2';
import parseSrcset from 'parse-srcset';

export default function checkLinks(config, { requiredAssets = [] } = {}) {
  const origin = 'https://landstrip.github.io';
  let assets = new Set();
  config.on('eleventy.passthrough', ({ map }) => {
    assets = new Set(Object.keys(map).map(decodeURIComponent));
  });

  config.on('eleventy.after', ({ directories, results, outputMode, incremental }) => {
    if (outputMode !== 'fs' || incremental) return;

    const files = new Map();
    const links = [];
    const broken = requiredAssets
      .filter((url) => !assets.has(decodeURIComponent(url)))
      .map((url) => `Missing required asset: ${url}`);
    for (const { outputPath, url, content } of results) {
      const path = '/' + relative(directories.output, outputPath).split(sep).join('/');
      const ids = new Set();
      files.set(path, ids);
      if (!path.endsWith('.html')) continue;

      const base = new URL(url, origin);
      const collect = (tag, ref) => {
        if (ref === undefined) return;
        const target = URL.parse(ref, base);
        if (!target || (!ref.trim() && tag !== 'a')) {
          broken.push(`${path}: invalid <${tag}> URL ${JSON.stringify(ref)}`);
          return;
        }
        if (target.origin !== origin) return;
        try {
          let file = decodeURIComponent(target.pathname);
          if (file.endsWith('/')) file += 'index.html';
          const id = decodeURIComponent(target.hash.slice(1));
          links.push({ path, ref, file, id });
        } catch (error) {
          if (!(error instanceof URIError)) throw error;
          broken.push(`${path}: ${ref} (${error.message})`);
        }
      };
      const parser = new Parser({
        onopentag(tag, attrs) {
          if (attrs.id) ids.add(attrs.id);
          if (tag === 'a' && attrs.name) ids.add(attrs.name);
          collect(tag, attrs.href);
          collect(tag, attrs.src);
          collect(tag, attrs.poster);
          if (tag === 'object') collect(tag, attrs.data);
          if (attrs.srcset) {
            for (const candidate of parseSrcset(attrs.srcset)) collect(tag, candidate.url);
          }
        },
      });
      parser.end(content);
    }

    for (const { path, ref, file, id } of links) {
      const ids = files.get(file);
      if (id ? !ids?.has(id) : !ids && !assets.has(file)) broken.push(`${path}: ${ref}`);
    }
    if (broken.length) throw new Error(`Broken local links:\n${broken.join('\n')}`);
    console.log(`Checked ${links.length} local references.`);
  });
}
