// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen
'use strict';

const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { createConnection } = require('node:net');
const { addAbortSignal } = require('node:stream');
const { pipeline } = require('node:stream/promises');
const { binaryPath } = require('./index.js');

const MAX_REQUEST = 64 * 1024;
const MAX_REPLY = 16 * 1024 * 1024;

function endpointPath(endpoint) {
  if (process.platform === 'win32') {
    if (
      typeof endpoint !== 'string' ||
      !/^pipe:[a-zA-Z0-9_.-]{1,247}$/.test(endpoint) ||
      endpoint === 'pipe:.' ||
      endpoint === 'pipe:..'
    ) {
      throw new TypeError('Expected pipe:NAME');
    }
    return `\\\\.\\pipe\\${endpoint.slice(5)}`;
  }
  if (typeof endpoint !== 'string' || !endpoint.startsWith('unix:/') || endpoint.includes('\0')) {
    throw new TypeError('Expected unix:/absolute/path');
  }
  const path = endpoint.slice(5);
  if (Buffer.byteLength(path) > (process.platform === 'darwin' ? 103 : 107)) {
    throw new RangeError('Unix socket path is too long');
  }
  return path;
}

async function readReply(stream, requireEof, maxReply) {
  let frame;
  let length = 0;
  let complete = false;
  for await (const chunk of stream) {
    const end = chunk.indexOf(0);
    if (complete || (end !== -1 && end !== chunk.length - 1)) {
      throw new TypeError('Expected exactly one Varlink reply');
    }
    complete = end !== -1;
    const size = length + chunk.length;
    if (size > maxReply || (!complete && size === maxReply)) {
      throw new RangeError(`Varlink reply exceeds ${maxReply} bytes`);
    }
    if (!frame) {
      frame = chunk;
    } else {
      if (size > frame.length) {
        const capacity = complete ? size : Math.max(size, frame.length * 2);
        const next = Buffer.allocUnsafe(Math.min(capacity, maxReply));
        frame.copy(next, 0, 0, length);
        frame = next;
      }
      frame.set(chunk, length);
    }
    length = size;
    if (complete && !requireEof) break;
  }
  if (!complete) throw new TypeError('Missing or incomplete Varlink reply');
  return frame.subarray(0, length);
}

async function exchange(
  method,
  parameters,
  { endpoint, cwd, env, uid, gid } = {},
  { binary, signal, maxReply = MAX_REPLY } = {},
) {
  const tooLarge = () => new RangeError('Varlink request exceeds 64 KiB');
  // Count a lower bound before JSON expands strings with escapes.
  let minimum = 1; // NUL terminator
  const request =
    JSON.stringify({ method, parameters }, (_key, value) => {
      if (typeof value === 'string') {
        minimum += value.length + 2;
        if (minimum > MAX_REQUEST) throw tooLarge();
      }
      return value;
    }) + '\0';
  if (Buffer.byteLength(request) > MAX_REQUEST) throw tooLarge();
  signal?.throwIfAborted();
  if (endpoint !== undefined) {
    if (cwd !== undefined || env !== undefined || uid !== undefined || gid !== undefined) {
      throw new TypeError('endpoint cannot be combined with cwd, env, uid or gid');
    }
    const socket = createConnection(endpointPath(endpoint));
    try {
      if (signal) addAbortSignal(signal, socket);
      socket.write(request);
      return await readReply(socket, false, maxReply);
    } finally {
      socket.destroy();
    }
  }

  const child = spawn(binary ?? binaryPath(), ['serve', '--stdio'], {
    cwd,
    env,
    uid,
    gid,
    stdio: ['pipe', 'pipe', 'ignore'],
    windowsHide: true,
  });
  try {
    const [[code, exitSignal], reply] = await Promise.all([
      once(child, 'close', { signal }),
      readReply(child.stdout, true, maxReply),
      pipeline([request], child.stdin),
    ]);
    if (code !== 0) throw new Error(`landstrip serve --stdio exited with ${exitSignal ?? code}`);
    return reply;
  } finally {
    child.stdin?.destroy();
    child.stdout?.destroy();
    if (child.pid !== undefined && child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL');
    }
  }
}

module.exports = { exchange };
