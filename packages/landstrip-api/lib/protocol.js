// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen
'use strict';

const MAX_PROBE_REPLY = 64 * 1024;
const probeFields = new Set([
  'platform',
  'shields',
  'ok',
  'error',
  'supported',
  'available',
  'placement',
]);
const selections = new Map([
  ['linux', [['container'], ['machine'], ['container', 'machine'], ['machine', 'container'], []]],
  ['macos', [['seatbelt'], []]],
  ['windows', [['appcontainer'], ['restricted-user'], []]],
]);
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const filesystemTiers = new Set([
  'allowWrite',
  'denyWrite',
  'allowRead',
  'denyRead',
  'denyReadAlways',
  'denyWriteAlways',
]);
const placementTiers = new Set(['systemd', 'cgroup', 'pid']);
const controllers = new Set(['cpu', 'memory', 'pids']);

function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function allowedShields(platform) {
  const allowed = selections.get(platform);
  if (!allowed) throw new TypeError(`Unknown sandbox platform: ${platform}`);
  return allowed;
}

function shieldChoices(platform) {
  return allowedShields(platform).map((shields) => [...shields]);
}

function checkShields(platform, shields) {
  const allowed = allowedShields(platform);
  if (
    !Array.isArray(shields) ||
    !allowed.some(
      (choice) =>
        choice.length === shields.length && choice.every((name, index) => name === shields[index]),
    )
  ) {
    throw new TypeError(`${platform}.shields must be an ordered array of distinct shield names`);
  }
}

function validateShields(platform, shields) {
  checkShields(platform, shields);
  return [...shields];
}

function resolveShields(platform, shields) {
  return shields === undefined
    ? [...allowedShields(platform)[0]]
    : validateShields(platform, shields);
}

class VarlinkError extends Error {
  constructor(error, parameters) {
    const detail = parameters.diagnostic?.message ?? parameters.message;
    super(typeof detail === 'string' ? `${error}: ${detail}` : error);
    this.name = 'VarlinkError';
    this.error = error;
    this.parameters = parameters;
  }
}

function decodeJson(bytes) {
  return JSON.parse(utf8.decode(bytes));
}

function decodeFrame(bytes, maxPayload = Infinity) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 2 || bytes.indexOf(0) !== bytes.length - 1) {
    throw new TypeError('Expected exactly one NUL-terminated Varlink frame');
  }
  if (bytes.length - 1 > maxPayload) throw new RangeError('Varlink frame is too large');
  return decodeJson(bytes.subarray(0, -1));
}

/** Decode exactly one final Varlink reply, as emitted by a CLI command. */
function parseCommandReply(output) {
  const reply = decodeFrame(output);
  if (
    !isRecord(reply) ||
    Object.keys(reply).some((key) => !['parameters', 'error', 'continues'].includes(key))
  ) {
    throw new TypeError('Invalid Varlink reply');
  }
  if ('continues' in reply && reply.continues !== false) {
    throw new TypeError('Expected a final Varlink reply');
  }
  const parameters = reply.parameters ?? {};
  if (!isRecord(parameters) || reply.parameters === null) {
    throw new TypeError('Varlink parameters must be an object');
  }
  if ('error' in reply) {
    if (
      typeof reply.error !== 'string' ||
      !/^[A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z][A-Za-z0-9_-]*)+$/.test(reply.error)
    ) {
      throw new TypeError('Invalid Varlink error name');
    }
    throw new VarlinkError(reply.error, parameters);
  }
  return parameters;
}

function capabilities(value) {
  return (
    isRecord(value) &&
    Object.keys(value).length === 4 &&
    Array.isArray(value.filesystemTiers) &&
    value.filesystemTiers.every((tier) => filesystemTiers.has(tier)) &&
    typeof value.networkMediation === 'boolean' &&
    typeof value.unixSocketFiltering === 'boolean' &&
    typeof value.processIsolation === 'boolean'
  );
}

/** Validate the parameters shared by CLI and service Probe replies. */
function parseProbeReply(output) {
  if (output?.byteLength > MAX_PROBE_REPLY) throw new RangeError('Probe reply exceeds 64 KiB');
  let report;
  try {
    report = parseCommandReply(output);
  } catch (error) {
    if (
      error instanceof VarlinkError &&
      error.error === 'io.github.landstrip.Diagnostics.ProbeFailed' &&
      typeof error.parameters.message !== 'string'
    ) {
      throw new TypeError('Invalid Landstrip probe error');
    }
    throw error;
  }
  const { platform, shields, ok, error, supported, available, placement } = report;
  checkShields(platform, shields);
  if (
    Object.keys(report).some((key) => !probeFields.has(key)) ||
    (ok !== true && ok !== false) ||
    (ok ? error !== undefined : typeof error !== 'string' || error.length === 0) ||
    !capabilities(supported) ||
    !capabilities(available)
  ) {
    throw new TypeError('Invalid Probe health or capabilities');
  }
  if (
    platform === 'linux'
      ? !isRecord(placement) ||
        Object.keys(placement).length !== 2 ||
        !placementTiers.has(placement.tier) ||
        !Array.isArray(placement.controllers) ||
        new Set(placement.controllers).size !== placement.controllers.length ||
        !placement.controllers.every((controller) => controllers.has(controller))
      : placement !== undefined
  ) {
    throw new TypeError('Invalid Probe resource placement');
  }
  return report;
}

module.exports = {
  MAX_PROBE_REPLY,
  VarlinkError,
  decodeFrame,
  decodeJson,
  isRecord,
  parseCommandReply,
  parseProbeReply,
  shieldChoices,
  resolveShields,
  validateShields,
};
