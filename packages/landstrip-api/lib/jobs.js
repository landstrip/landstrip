// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen
'use strict';

const { spawn } = require('node:child_process');
const { randomBytes } = require('node:crypto');
const { once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');
const { exchange } = require('./client.js');
const { binaryPath } = require('./index.js');
const { isRecord, parseCommandReply, VarlinkError } = require('./protocol.js');
const { parseLaunch } = require('./shared.js');

const INTERFACE = 'io.github.landstrip.Jobs';
const STOP_TIMEOUT_MS = 5_000;
const MAX_PAYLOAD_ENV_BYTES = 1024 * 1024;
const startFields = new Set(['program', 'args', 'shields', 'policy', 'launch']);
const runFields = new Set([
  'launch',
  'cwd',
  'env',
  'uid',
  'gid',
  'payloadEnv',
  'stdio',
  'windowsHide',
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
const text = (value) => typeof value === 'string' && !value.includes('\0');
const textArray = (values) =>
  Array.isArray(values) && !values.includes(undefined) && values.every(text);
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
    !isRecord(job) ||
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

async function call(method, parameters, context = {}, signal) {
  if (!isRecord(context) || Object.keys(context).some((key) => !contextFields.has(key))) {
    throw new TypeError('Expected a Landstrip job context');
  }
  const frame = await exchange(`${INTERFACE}.${method}`, parameters, context, { signal });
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
  if (timeoutMs !== undefined && (!Number.isSafeInteger(timeoutMs) || timeoutMs < 0)) {
    throw new RangeError('timeoutMs must be a non-negative integer');
  }
  return call('Wait', { id: jobId(id), timeoutMs }, context);
}

async function stopJob(id, context) {
  return call('Stop', { id: jobId(id) }, context);
}

function listJobs(context) {
  return call('List', {}, context);
}

async function startJob(request, context) {
  if (!isRecord(request) || Object.keys(request).some((key) => !startFields.has(key))) {
    throw new TypeError('Expected a Landstrip job start request');
  }
  const { program, args, shields, policy, launch } = request;
  if (!text(program) || !program) throw new TypeError('Expected a nonempty program');
  for (const [key, values] of Object.entries({ args, shields })) {
    if (values === undefined) continue;
    if (!textArray(values)) {
      throw new TypeError(`${key} must be an array of strings`);
    }
  }
  if (policy !== undefined && (!text(policy) || !policy)) {
    throw new TypeError('policy must be a nonempty path');
  }
  return call(
    'Start',
    {
      program,
      args,
      shields,
      policy,
      launch: launch === undefined ? undefined : parseLaunch(launch, 'start'),
    },
    context,
  );
}

function runJob(args, options = {}) {
  if (!isRecord(options)) throw new TypeError('Expected Landstrip run options');
  for (const key of Object.keys(options)) {
    if (!runFields.has(key)) throw new TypeError(`runJob does not accept ${key}`);
  }
  if (!textArray(args) || args[0] !== 'run') {
    throw new TypeError('Expected Landstrip run arguments');
  }
  const id = randomBytes(16).toString('hex');
  const flags = ['run', '--job-id', id];
  if (options.launch !== undefined) {
    const launch = parseLaunch(options.launch, 'run');
    if (Object.keys(launch).length) flags.push('--launch', `json:${JSON.stringify(launch)}`);
  }
  const { cwd, uid, gid, payloadEnv, windowsHide } = options;
  let { stdio } = options;
  let payload;
  let envFd;
  if (payloadEnv !== undefined) {
    if (process.platform !== 'linux') throw new Error('payloadEnv requires Linux');
    if (!isRecord(payloadEnv)) {
      throw new TypeError('Expected an environment object for payloadEnv');
    }
    const entries = [];
    const tooLarge = () => new RangeError('Payload environment exceeds 1 MiB');
    let minimum = 2; // Outer brackets
    for (const name in payloadEnv) {
      if (!Object.hasOwn(payloadEnv, name)) continue;
      const value = payloadEnv[name];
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
      // Each pair adds brackets, four quotes, and a comma before escaping.
      minimum += name.length + value.length + 7 + (entries.length ? 1 : 0);
      if (minimum > MAX_PAYLOAD_ENV_BYTES) throw tooLarge();
      entries.push([name, value]);
    }
    const json = JSON.stringify(entries);
    if (Buffer.byteLength(json) > MAX_PAYLOAD_ENV_BYTES) throw tooLarge();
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

  async function callWithStartupRetry(request, signal) {
    for (let attempt = 0; ; attempt++) {
      const live = running();
      try {
        return await request(live);
      } catch (error) {
        if (
          !live ||
          attempt >= 20 ||
          !(error instanceof VarlinkError) ||
          error.error !== `${INTERFACE}.NotFound`
        ) {
          throw error;
        }
        if (running()) await delay(50, undefined, { signal });
      }
    }
  }

  let stopping;
  async function stop() {
    const signal = AbortSignal.timeout(STOP_TIMEOUT_MS);
    try {
      await callWithStartupRetry((live) => {
        if (live) return call('Stop', { id }, context, signal);
      }, signal);
      if (running()) await once(child, 'exit', { signal });
    } catch (error) {
      if (signal.aborted && (error === signal.reason || error?.cause === signal.reason)) {
        throw new Error(
          `Landstrip job ${id} stop timed out after ${STOP_TIMEOUT_MS} ms; launcher exit not confirmed`,
          { cause: error },
        );
      }
      throw error;
    }
  }

  return {
    id,
    child,
    get: () => callWithStartupRetry(() => getJob(id, context)),
    wait: (timeoutMs) => callWithStartupRetry(() => waitJob(id, timeoutMs, context)),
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
