// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen
'use strict';

const { execFile, spawn } = require('node:child_process');
const { randomBytes } = require('node:crypto');
const { once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');
const { promisify } = require('node:util');
const { binaryPath } = require('./index.js');
const { parseCommandReply, VarlinkError } = require('./protocol.js');

const execFileAsync = promisify(execFile);
const states = new Set(['running', 'exited', 'stopped', 'timedOut', 'failed']);

function jobId(id) {
  if (typeof id !== 'string' || !/^[0-9a-f]{32}$/.test(id)) {
    throw new TypeError('Expected a 32-digit lowercase hexadecimal job ID');
  }
  return id;
}

function parseJob(job, id) {
  if (
    !job ||
    typeof job.program !== 'string' ||
    !states.has(job.state) ||
    !Number.isSafeInteger(job.startedUsec) ||
    job.startedUsec < 0 ||
    (job.exitCode !== undefined && !Number.isSafeInteger(job.exitCode)) ||
    (job.ownerPid !== undefined && (!Number.isSafeInteger(job.ownerPid) || job.ownerPid <= 0)) ||
    (job.output !== undefined && typeof job.output !== 'string') ||
    (id !== undefined && job.id !== id)
  ) {
    throw new TypeError('Invalid Landstrip job reply');
  }
  jobId(job.id);
  return job;
}

function launchArgs(command, args, id, options) {
  const { timeoutMs, graceMs } = options;
  const ownerPid =
    command === 'start' ? options.ownerPid : options.detached ? undefined : process.pid;
  if (!Array.isArray(args) || args[0] !== command) {
    throw new TypeError(`Expected Landstrip ${command} arguments`);
  }
  const flags = id === undefined ? [command] : [command, '--job-id', id];
  if (ownerPid !== undefined) {
    if (!Number.isSafeInteger(ownerPid) || ownerPid <= 0) {
      throw new RangeError('ownerPid must be a positive integer');
    }
    flags.push('--owner-pid', String(ownerPid));
  } else if (command === 'run') {
    flags.push('--detached');
  }
  if (timeoutMs !== undefined) {
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) {
      throw new RangeError('timeoutMs must be a positive integer');
    }
    flags.push('--timeout-ms', String(timeoutMs));
  }
  if (graceMs !== undefined) {
    if (!Number.isSafeInteger(graceMs) || graceMs < 0) {
      throw new RangeError('graceMs must be a non-negative integer');
    }
    flags.push('--grace-ms', String(graceMs));
  }
  return flags;
}

async function command(args, { cwd, env, uid, gid } = {}) {
  let stdout;
  try {
    ({ stdout } = await execFileAsync(binaryPath(), args, {
      cwd,
      env,
      uid,
      gid,
      encoding: 'buffer',
      windowsHide: true,
    }));
  } catch (error) {
    if (typeof error.code === 'number' && error.stdout?.length) parseCommandReply(error.stdout);
    throw error;
  }
  return parseCommandReply(stdout);
}

async function jobInfo(id, context) {
  const { job } = await command(['info', jobId(id)], context);
  return parseJob(job, id);
}

async function waitJob(id, context) {
  const { job } = await command(['wait', jobId(id)], context);
  return parseJob(job, id);
}

async function stopJob(id, context) {
  await command(['stop', jobId(id)], context);
}

async function listJobs(context) {
  const { jobs } = await command(['list'], context);
  if (!Array.isArray(jobs)) throw new TypeError('Invalid Landstrip job list');
  return jobs.map((job) => parseJob(job));
}

async function startJob(args, options = {}) {
  const flags = launchArgs('start', args, undefined, options);
  if (options.output !== undefined) {
    if (typeof options.output !== 'string' || !options.output) {
      throw new TypeError('output must be a nonempty path');
    }
    flags.push('--output', options.output);
  }
  const { job } = await command([...flags, ...args.slice(1)], options);
  return parseJob(job);
}

function runJob(args, options = {}) {
  const id = randomBytes(16).toString('hex');
  if (options.detached !== undefined && typeof options.detached !== 'boolean') {
    throw new TypeError('detached must be a boolean');
  }
  const flags = launchArgs('run', args, id, options);
  const { cwd, uid, gid, payloadEnv, windowsHide } = options;
  let { stdio } = options;
  let payload;
  let envFd;
  if (payloadEnv !== undefined) {
    if (process.platform !== 'linux') throw new Error('payloadEnv requires Linux');
    if (payloadEnv === null || typeof payloadEnv !== 'object' || Array.isArray(payloadEnv)) {
      throw new TypeError('Expected an environment object for payloadEnv');
    }
    const entries = [];
    for (const [name, value] of Object.entries(payloadEnv)) {
      if (value === undefined) continue;
      if (
        !name ||
        name.includes('=') ||
        name.includes('\0') ||
        typeof value !== 'string' ||
        value.includes('\0')
      ) {
        throw new TypeError('Invalid payload environment name or value');
      }
      entries.push([name, value]);
    }
    const json = JSON.stringify(entries);
    if (Buffer.byteLength(json) > 1024 * 1024) {
      throw new RangeError('Payload environment exceeds 1 MiB');
    }
    payload = json;
    stdio = typeof stdio === 'string' ? [stdio, stdio, stdio] : [...(stdio ?? [])];
    while (stdio.length < 3) stdio.push('pipe');
    envFd = stdio.push('pipe') - 1;
    flags.push('--env-fd', String(envFd));
  }
  const context = { cwd, uid, gid, env: { ...(options.env ?? process.env) } };
  const child = spawn(binaryPath(), [...flags, ...args.slice(1)], {
    ...context,
    stdio,
    windowsHide,
  });
  if (envFd !== undefined) {
    const pipe = child.stdio[envFd];
    if (pipe) {
      pipe.once('error', () => pipe.destroy());
      pipe.end(payload);
    }
  }
  const running = () =>
    child.pid !== undefined && child.exitCode === null && child.signalCode === null;

  async function control(operation) {
    for (let attempt = 0; ; attempt++) {
      const live = running();
      if (!live && operation === stopJob) return;
      try {
        return await operation(id, context);
      } catch (error) {
        if (
          !live ||
          attempt >= 20 ||
          !(error instanceof VarlinkError) ||
          error.error !== 'io.github.landstrip.Jobs.NoSuchJob'
        ) {
          throw error;
        }
        if (running()) await delay(50);
      }
    }
  }

  let stopping;
  async function stop() {
    await control(stopJob);
    if (running()) await once(child, 'exit');
  }

  return {
    id,
    child,
    info: () => control(jobInfo),
    wait: () => control(waitJob),
    stop() {
      stopping ??= stop().catch((error) => {
        stopping = undefined;
        throw error;
      });
      return stopping;
    },
  };
}

module.exports = { runJob, startJob, jobInfo, waitJob, stopJob, listJobs };
