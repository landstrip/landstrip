import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import test from 'node:test';

import { withOpenCode } from './open-code-client.mjs';

// OpenCode configures domain filtering and generated proxy credentials. Its
// shell API does not expose method allowlists, per-host token substitution
// (including rejection on other hosts), or gateway rewrites/header injection.
// Fixed or omitted tokens, alternate proxy hosts, and base-env preservation,
// mutation and inactive-copy behavior are helper-only contracts.
test(
  'OpenCode shells receive an authenticated proxy and can forward loopback HTTP',
  { skip: process.platform !== 'darwin' && process.platform !== 'linux' },
  async (t) => {
    const requests = [];
    const upstream = createServer((req, res) => {
      requests.push({
        method: req.method,
        url: req.url,
        hasProxyAuth: req.headers['proxy-authorization'] !== undefined,
      });
      res.end('loopback fixture\n');
    });
    await once(upstream.listen(0, '127.0.0.1'), 'listening');
    try {
      const url = `http://127.0.0.1:${upstream.address().port}/fixture?format=text`;
      await withOpenCode(
        t,
        { sandbox: { network: { allowNetwork: false, allowedDomains: ['127.0.0.1'] } } },
        async ({ shell }) => {
          const job = await shell(
            [
              'set -eu',
              'for name in HTTP_PROXY HTTPS_PROXY ALL_PROXY https_proxy all_proxy; do',
              '  test "${!name}" = "$http_proxy"',
              'done',
              'test -z "$NO_PROXY$no_proxy"',
              '[[ $http_proxy =~ ^http://landstrip:[^@]+@127[.]0[.]0[.]1:[0-9]+$ ]]',
              `curl -fsS --max-time 2 --proxy "$http_proxy" '${url}'`,
              'curl -sS --max-time 2 --proxy "${http_proxy##*@}" --output /dev/null ' +
                `--write-out '%{http_code}\\n' '${url}'`,
            ].join('\n'),
          );
          assert.equal(job.exit, 0, job.output);
          assert.equal(job.output, 'loopback fixture\n407\n');
          assert.deepEqual(requests, [
            { method: 'GET', url: '/fixture?format=text', hasProxyAuth: false },
          ]);
        },
      );
    } finally {
      upstream.close();
      upstream.closeAllConnections();
      await once(upstream, 'close');
    }
  },
);
