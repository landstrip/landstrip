import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

import { OpenCode } from '@opencode/client';

const packageRoot = fileURLToPath(new URL('../', import.meta.url));

async function waitFor(description, check) {
  const signal = AbortSignal.timeout(15_000);
  try {
    for (;;) {
      const result = await check(signal);
      if (result !== undefined) return result;
      await delay(50, undefined, { signal });
    }
  } catch (error) {
    if (!signal.aborted) throw error;
    throw new Error(`Timed out waiting for ${description}`, { cause: error });
  }
}

export async function withOpenCode(t, { sandbox, launch, plugin = packageRoot }, run) {
  const root = await mkdtemp(join(await realpath(tmpdir()), 'opencode-landstrip-test-'));
  try {
    const configPath = join(root, 'opencode.json');
    const password = randomUUID();
    const env = {
      PATH: process.env.PATH,
      SHELL: '/bin/bash',
      HOME: join(root, 'home'),
      TMPDIR: join(root, 'tmp'),
      XDG_CONFIG_HOME: join(root, 'config'),
      XDG_DATA_HOME: join(root, 'data'),
      XDG_CACHE_HOME: join(root, 'cache'),
      XDG_STATE_HOME: join(root, 'state'),
      XDG_RUNTIME_DIR: join(root, 'run'),
      OPENCODE_CONFIG: configPath,
      OPENCODE_CONFIG_PROJECT_DISABLE: '1',
      OPENCODE_SERVER_PASSWORD: password,
      OPENCODE_DISABLE_AUTOUPDATE: '1',
      OPENCODE_DISABLE_MODELS_FETCH: '1',
    };
    for (const dir of [env.HOME, env.TMPDIR, env.XDG_RUNTIME_DIR])
      await mkdir(dir, { mode: 0o700 });
    await writeFile(
      configPath,
      JSON.stringify({
        plugins: [plugin],
        update: 'disable',
        share: 'disabled',
        automations: false,
        warming: false,
        policies: [{ action: 'provider.use', resource: '*', effect: 'deny' }],
      }),
    );

    const server = spawn('opencode', ['serve', '--hostname', '127.0.0.1', '--port', '0'], {
      cwd: root,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let spawnError;
    let logs = '';
    server.on('error', (error) => {
      spawnError = error;
    });
    const closed = new Promise((resolve) => server.once('close', resolve));
    for (const stream of [server.stdout, server.stderr]) {
      stream.setEncoding('utf8');
      stream.on('data', (chunk) => {
        logs = (logs + chunk).slice(-32_768);
      });
    }

    try {
      const base = await waitFor('the OpenCode server', () => {
        if (spawnError) {
          throw new Error('Cannot start opencode from PATH; install @opencode/cli@2.6.7.', {
            cause: spawnError,
          });
        }
        if (server.exitCode !== null || server.signalCode !== null) {
          throw new Error(`OpenCode exited at startup (${server.exitCode ?? server.signalCode})`);
        }
        return /^server listening on (http:\/\/127\.0\.0\.1:\d+)\r?$/m.exec(logs)?.[1];
      });

      const client = OpenCode.make({
        baseUrl: base,
        headers: {
          authorization: `Basic ${Buffer.from(`opencode:${password}`).toString('base64')}`,
        },
      });
      async function project(name = 'project') {
        const cwd = join(root, name);
        const configDir = join(cwd, '.opencode');
        await mkdir(configDir, { recursive: true });
        await writeFile(join(configDir, 'sandbox.json'), JSON.stringify(sandbox));
        if (launch) await writeFile(join(configDir, 'launch.json'), JSON.stringify(launch));
        const location = { directory: cwd };

        // The API can accept requests before the location's plugins are active.
        await waitFor('the local opencode-landstrip plugin to become active', async (signal) => {
          const { data: plugins } = await client.plugin.list({ location }, { signal });
          return plugins.find(
            ({ id, source, features, state }) =>
              id === 'opencode-landstrip' &&
              source.type === 'local' &&
              features.server &&
              state.status === 'active',
          );
        });

        async function shell(command) {
          const { data: job } = await client.shell.create(
            { location, command, cwd, timeout: 5_000 },
            { signal: AbortSignal.timeout(15_000) },
          );
          const ref = { location, id: job.id };
          const completed = await waitFor(`shell ${job.id} to exit`, async (signal) => {
            const { data } = await client.shell.get(ref, { signal });
            if (data.status !== 'running') return data;
          });
          assert.equal(completed.status, 'exited');
          const { data } = await client.shell.output(ref, { signal: AbortSignal.timeout(15_000) });
          assert.equal(data.truncated, false);
          return { ...completed, output: data.output };
        }
        return { cwd, shell, client, location };
      }

      function waitForLog(text) {
        return waitFor(`OpenCode to log ${text}`, () => (logs.includes(text) ? true : undefined));
      }

      await run({ ...(await project()), project, waitForLog });
    } catch (error) {
      if (logs) t.diagnostic(logs.trim());
      throw error;
    } finally {
      server.kill();
      const force = setTimeout(() => server.kill('SIGKILL'), 3_000).unref();
      try {
        await closed;
      } finally {
        clearTimeout(force);
      }
    }
  } finally {
    await rm(root, { force: true, recursive: true });
  }
}
