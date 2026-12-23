// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen
'use strict';

const selections = new Map([
  ['linux', ['container', 'machine', 'container,machine', 'machine,container']],
  ['macos', ['seatbelt']],
  ['windows', ['appcontainer', 'restricted-user']],
]);

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const object = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

function validateShield(platform, shield) {
  const allowed = selections.get(platform);
  if (!allowed) throw new TypeError('Unknown sandbox platform');
  if (!allowed.includes(shield)) {
    throw new TypeError(`${platform}.shield must be ${allowed.join(' or ')}`);
  }
  return shield;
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
    !object(reply) ||
    Object.keys(reply).some((key) => !['parameters', 'error', 'continues'].includes(key))
  ) {
    throw new TypeError('Invalid Varlink reply');
  }
  if ('continues' in reply && reply.continues !== false) {
    throw new TypeError('Expected a final Varlink reply');
  }
  const parameters = reply.parameters ?? {};
  if (!object(parameters) || reply.parameters === null) {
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
  if ('platform' in parameters || 'shields' in parameters) {
    const { platform, shields } = parameters;
    if (
      !Array.isArray(shields) ||
      shields.length < 1 ||
      shields.length > 2 ||
      !shields.every((name) => typeof name === 'string' && !name.includes(','))
    ) {
      throw new TypeError('Expected an ordered list of shield names');
    }
    validateShield(platform, shields.join(','));
  }
  return parameters;
}

module.exports = { VarlinkError, decodeFrame, decodeJson, parseCommandReply, validateShield };
