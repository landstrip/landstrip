// SPDX-License-Identifier: Apache-2.0
// Copyright (C) Jarkko Sakkinen 2026

import { once } from 'node:events';
import { mkdirSync, realpathSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { expect, it } from 'vitest';

import { withPiRpc } from './test-support/pi-rpc.ts';
import { temporaryDirectory } from './test-util.ts';

it.runIf(process.platform === 'darwin' || process.platform === 'linux')(
  'enforces loopback domain policy on proxied Pi shell requests',
  async () => {
    const root = realpathSync(temporaryDirectory('landstrip-pi-proxy-'));
    const cwd = join(root, 'work');
    const home = join(root, 'home');
    const agentDir = join(root, 'agent');
    const tempDir = join(root, 'temp');
    for (const dir of [cwd, home, agentDir, tempDir]) mkdirSync(dir);
    const config = join(agentDir, 'sandbox.json');

    const requests: (string | undefined)[] = [];
    const server = createServer((request, response) => {
      requests.push(request.headers['proxy-authorization']);
      response.end('loopback-fixture');
    });
    const listening = once(server, 'listening');
    server.listen(0, '127.0.0.1');
    await listening;
    try {
      const address = server.address();
      if (!address || typeof address === 'string') throw new Error('Expected a TCP fixture');
      const command = [
        'test -n "$http_proxy"',
        'test "$http_proxy" = "$HTTP_PROXY"',
        'test "$http_proxy" = "$HTTPS_PROXY"',
        'test -z "$no_proxy"',
        `curl -fsS --max-time 5 http://127.0.0.1:${address.port}/`,
      ].join(' && ');
      await withPiRpc({ cwd, home, agentDir, tempDir }, async (pi) => {
        for (const deniedDomains of [[], ['127.0.0.1']]) {
          writeFileSync(
            config,
            JSON.stringify({ network: { allowLocalBinding: true, deniedDomains } }),
          );
          const { data } = await pi.request(
            { type: 'bash', command, excludeFromContext: true },
            (event) => {
              if (event.type === 'extension_ui_request' && event.method === 'select') {
                throw new Error(`Unexpected proxy permission prompt: ${event.title}`);
              }
            },
          );
          if (deniedDomains.length === 0) {
            expect(data.exitCode, data.output).toBe(0);
            expect(data.output).toBe('loopback-fixture');
          } else {
            expect(data.exitCode, data.output).toBe(22);
            expect(data.output).toMatch(/\b403\b/);
          }
          expect(requests).toEqual([undefined]);
        }
      });
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  },
  35_000,
);
