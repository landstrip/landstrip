// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen
'use strict';

const { spawn } = require('node:child_process');
const { randomBytes } = require('node:crypto');
const { once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');
const { exchange } = require('./client.js');
const { binaryPath } = require('./index.js');
const { parseCommandReply, VarlinkError } = require('./protocol.js');

const INTERFACE = 'io.github.landstrip.Jobs';
const launchFields = new Set([
  'program',
  'args',
  'cwd',
  'shields',
  'policy',
  'timeoutMs',
  'graceMs',
  'ownerPid',
  'output',
]);
const jobFields = new Set([
  'id',
  'program',
  'state',
  'exitCode',
  'startedUsec',
  'ownerPid',
  'output',
]);
const contextFields = new Set(['endpoint', 'cwd', 'env', 'uid', 'gid']);
const jobErrors = new Set([
  `${INTERFACE}.NotFound`,
  `${INTERFACE}.WaitTimeout`,
  `${INTERFACE}.Failed`,
]);
const object = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const text = (value) => typeof value === 'string' && !value.includes('\0');
const pid = (value) => Number.isInteger(value) && value > 0 && value <= 0xffffffff;

function jobId(id) {
  if (typeof id !== 'string' || !/^[0-9a-f]{32}$/.test(id)) {
    throw new TypeError('Expected a 32-digit lowercase hexadecimal job ID');
  }
  return id;
}

function validExitCode({ state, exitCode }) {
  switch (state) {
    case 'running':
      return exitCode === undefined;
    case 'failed':
      return exitCode === undefined || Number.isSafeInteger(exitCode);
    case 'exited':
    case 'stopped':
    case 'timedOut':
      return Number.isSafeInteger(exitCode);
    default:
      return false;
  }
}

function parseJob(job, id) {
  if (
    !object(job) ||
    Object.keys(job).some((key) => !jobFields.has(key)) ||
    !text(job.program) ||
    !job.program ||
    !validExitCode(job) ||
    !Number.isSafeInteger(job.startedUsec) ||
    job.startedUsec < 0 ||
    (job.ownerPid !== undefined && !pid(job.ownerPid)) ||
    (job.output !== undefined && !text(job.output)) ||
    (id !== undefined && job.id !== id)
  ) {
    throw new TypeError('Invalid Landstrip job reply');
  }
  jobId(job.id);
  return job;
}

function checkTimeout(name, value, minimum) {
  if (value !== undefined && (!Number.isSafeInteger(value) || value < minimum)) {
    const range = minimum === 0 ? 'non-negative' : 'positive';
    throw new RangeError(`${name} must be a ${range} integer`);
  }
}

async function call(method, parameters, context = {}) {
  if (!object(context) || Object.keys(context).some((key) => !contextFields.has(key))) {
    throw new TypeError('Expected a Landstrip job context');
  }
  const frame = await exchange(`${INTERFACE}.${method}`, parameters, context);
  let reply;
  try {
    reply = parseCommandReply(frame);
  } catch (error) {
    if (
      error instanceof VarlinkError &&
      jobErrors.has(error.error) &&
      typeof error.parameters.message !== 'string'
    ) {
      throw new TypeError('Invalid Landstrip job error');
    }
    throw error;
  }
  const keys = Object.keys(reply);
  if (method === 'Stop') {
    if (keys.length) throw new TypeError('Invalid Landstrip Stop reply');
    return;
  }
  if (keys.length !== 1) throw new TypeError('Invalid Landstrip job reply');
  if (method === 'List') {
    if (!Array.isArray(reply.jobs)) throw new TypeError('Invalid Landstrip job list');
    for (const job of reply.jobs) {
      if (parseJob(job).state !== 'running') {
        throw new TypeError('Expected a running job from List');
      }
    }
    return reply.jobs;
  }
  const job = parseJob(reply.job, parameters.id);
  if (method === 'Wait' && job.state === 'running') {
    throw new TypeError('Expected a terminal job from Wait');
  }
  return job;
}

async function getJob(id, context) {
  return call('Get', { id: jobId(id) }, context);
}

async function waitJob(id, timeoutMs, context) {
  checkTimeout('timeoutMs', timeoutMs, 0);
  return call('Wait', { id: jobId(id), timeoutMs }, context);
}

async function stopJob(id, context) {
  return call('Stop', { id: jobId(id) }, context);
}

function listJobs(context) {
  return call('List', {}, context);
}

async function startJob(launch, context) {
  if (!object(launch) || Object.keys(launch).some((key) => !launchFields.has(key))) {
    throw new TypeError('Expected a Landstrip job launch object');
  }
  if (!text(launch.program) || !launch.program) throw new TypeError('Expected a nonempty program');
  for (const key of ['args', 'shields']) {
    const values = launch[key];
    if (values === undefined) continue;
    if (!Array.isArray(values) || values.includes(undefined) || !values.every(text)) {
      throw new TypeError(`${key} must be an array of strings`);
    }
  }
  for (const key of ['cwd', 'policy', 'output']) {
    if (launch[key] !== undefined && (!text(launch[key]) || !launch[key])) {
      throw new TypeError(`${key} must be a nonempty path`);
    }
  }
  if (launch.ownerPid !== undefined && !pid(launch.ownerPid)) {
    throw new RangeError('ownerPid must be a positive 32-bit integer');
  }
  checkTimeout('timeoutMs', launch.timeoutMs, 1);
  checkTimeout('graceMs', launch.graceMs, 0);
  return call('Start', launch, context);
}

function runJob(args, options = {}) {
  const id = randomBytes(16).toString('hex');
  if (options.detached !== undefined && typeof options.detached !== 'boolean') {
    throw new TypeError('detached must be a boolean');
  }
  if (options.endpoint !== undefined) throw new TypeError('runJob does not accept an endpoint');
  if (!Array.isArray(args) || args[0] !== 'run') {
    throw new TypeError('Expected Landstrip run arguments');
  }
  const { timeoutMs, graceMs } = options;
  checkTimeout('timeoutMs', timeoutMs, 1);
  checkTimeout('graceMs', graceMs, 0);
  const flags = ['run', '--job-id', id];
  if (options.detached) flags.push('--detached');
  else flags.push('--owner-pid', String(process.pid));
  if (timeoutMs !== undefined) flags.push('--timeout-ms', String(timeoutMs));
  if (graceMs !== undefined) flags.push('--grace-ms', String(graceMs));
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

  async function control(operation, ...args) {
    for (let attempt = 0; ; attempt++) {
      const live = running();
      if (!live && operation === stopJob) return;
      try {
        return await operation(id, ...args, context);
      } catch (error) {
        if (
          !live ||
          attempt >= 20 ||
          !(error instanceof VarlinkError) ||
          error.error !== `${INTERFACE}.NotFound`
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
    get: () => control(getJob),
    wait: (timeoutMs) => control(waitJob, timeoutMs),
    stop() {
      stopping ??= stop().catch((error) => {
        stopping = undefined;
        throw error;
      });
      return stopping;
    },
  };
}

module.exports = { runJob, startJob, getJob, waitJob, stopJob, listJobs };
