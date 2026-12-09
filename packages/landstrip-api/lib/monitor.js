// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen
'use strict';

const { mkdtemp, rm } = require('node:fs/promises');
const { createServer, createConnection } = require('node:net');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const INTERFACE = 'io.github.landstrip.Monitor';
const MAX_FRAME_BYTES = 1024 * 1024;
const utf8 = new TextDecoder('utf-8', { fatal: true });
const object = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const optionalString = (value) => value === undefined || typeof value === 'string';

function isQueryId(value) {
  return (
    typeof value === 'string' &&
    /^[1-9][0-9]{0,19}$/.test(value) &&
    BigInt(value) <= 18446744073709551615n
  );
}

/** Decode a Varlink call into a domain event, not a second wire protocol. */
function decodeMonitorCall(call) {
  if (
    !object(call) ||
    !object(call.parameters) ||
    Object.keys(call).some((key) => !['method', 'parameters', 'oneway'].includes(key))
  ) {
    throw new TypeError('Invalid monitor call');
  }
  const { method, parameters } = call;
  if (method === `${INTERFACE}.Fail`) {
    if (
      call.oneway !== true ||
      typeof parameters.error !== 'string' ||
      !/^io\.github\.landstrip\.Sandbox\.[A-Za-z][A-Za-z0-9]*$/.test(parameters.error) ||
      !object(parameters.parameters)
    ) {
      throw new TypeError('Invalid monitor failure');
    }
    return { kind: 'failure', error: parameters.error, parameters: parameters.parameters };
  }
  const question = method === `${INTERFACE}.Ask`;
  if (
    (!question && method !== `${INTERFACE}.Report`) ||
    (question ? call.oneway !== undefined && call.oneway !== false : call.oneway !== true) ||
    (question ? !isQueryId(parameters.id) : parameters.id !== undefined)
  ) {
    throw new TypeError('Invalid monitor method or question ID');
  }
  const denial = parameters.denial;
  if (
    !object(denial) ||
    !object(denial.process) ||
    !Number.isInteger(denial.process.pid) ||
    denial.process.pid < 1 ||
    denial.process.pid > 0xffffffff ||
    !optionalString(denial.process.exe) ||
    !optionalString(denial.process.cwd)
  ) {
    throw new TypeError('Invalid monitor process');
  }
  const fs = denial.filesystem;
  const net = denial.network;
  if ((fs !== undefined) === (net !== undefined)) {
    throw new TypeError('Expected exactly one denial family');
  }
  let access;
  if (fs !== undefined) {
    if (
      !object(fs) ||
      !['read', 'write'].includes(fs.operation) ||
      typeof fs.path !== 'string' ||
      !optionalString(fs.requestedPath) ||
      typeof fs.syscall !== 'string' ||
      !Array.isArray(fs.flags) ||
      !fs.flags.every((flag) => typeof flag === 'string') ||
      !['deny_match', 'allow_miss'].includes(fs.reason)
    ) {
      throw new TypeError('Invalid filesystem denial');
    }
    access = {
      kind: 'filesystem',
      operation: fs.operation,
      path: fs.path,
      ...(fs.requestedPath === undefined ? {} : { requestedPath: fs.requestedPath }),
      syscall: fs.syscall,
      flags: fs.flags,
      reason: fs.reason,
    };
  } else {
    if (
      !object(net) ||
      !['connect', 'bind'].includes(net.operation) ||
      typeof net.target !== 'string' ||
      typeof net.syscall !== 'string'
    ) {
      throw new TypeError('Invalid network denial');
    }
    access = {
      kind: 'network',
      operation: net.operation,
      target: net.target,
      syscall: net.syscall,
    };
  }
  return { ...access, process: denial.process, ...(question ? { question: parameters.id } : {}) };
}

function serializeMonitorEvent(event) {
  let call;
  if (event.kind === 'failure') {
    call = {
      method: `${INTERFACE}.Fail`,
      oneway: true,
      parameters: { error: event.error, parameters: event.parameters },
    };
  } else {
    const { kind, process, question, ...access } = event;
    call = {
      method: `${INTERFACE}.${question === undefined ? 'Report' : 'Ask'}`,
      ...(question === undefined ? { oneway: true } : {}),
      parameters: {
        ...(question === undefined ? {} : { id: question }),
        denial: { [kind]: access, process },
      },
    };
  }
  decodeMonitorCall(call);
  return `${JSON.stringify(call)}\0`;
}

function decisionReply(id, verdict) {
  if (!isQueryId(id) || !['allow', 'deny'].includes(verdict)) {
    throw new TypeError('Invalid monitor decision');
  }
  return `${JSON.stringify({ parameters: { id, verdict } })}\0`;
}

/** Bounded byte framing; rejects invalid UTF-8 and unfinished final frames. */
class VarlinkDecoder {
  #parts = [];
  #length = 0;
  #failed = false;

  push(chunk) {
    if (this.#failed) throw new TypeError('Monitor decoder is closed');
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    const events = [];
    let start = 0;
    try {
      while (start < bytes.length) {
        const end = bytes.indexOf(0, start);
        const part = bytes.subarray(start, end < 0 ? bytes.length : end);
        this.#length += part.length;
        if (this.#length > MAX_FRAME_BYTES) throw new RangeError('Monitor frame is too large');
        this.#parts.push(Buffer.from(part));
        if (this.#parts.length >= 1024) {
          this.#parts = [Buffer.concat(this.#parts, this.#length)];
        }
        if (end < 0) break;
        const frame = Buffer.concat(this.#parts, this.#length);
        this.#parts = [];
        this.#length = 0;
        events.push(JSON.parse(utf8.decode(frame)));
        start = end + 1;
      }
      return events;
    } catch (error) {
      this.#failed = true;
      this.#parts = [];
      this.#length = 0;
      throw error;
    }
  }

  end() {
    this.#failed = true;
    if (this.#length !== 0) {
      this.#parts = [];
      this.#length = 0;
      throw new TypeError('Truncated monitor frame');
    }
  }
}

class MonitorDecoder extends VarlinkDecoder {
  push(chunk) {
    try {
      return super.push(chunk).map(decodeMonitorCall);
    } catch (error) {
      this.end();
      throw error;
    }
  }
}

/** Parse exactly one complete frame. Invalid protocol data must close the socket. */
function parseMonitorFrame(frame) {
  const decoder = new MonitorDecoder();
  const events = decoder.push(frame);
  decoder.end();
  if (events.length !== 1) throw new TypeError('Expected one monitor frame');
  return events[0];
}

function parseMonitorEvents(output) {
  if (typeof output !== 'string') return [];
  const events = [];
  const frames = output.split('\0');
  frames.pop(); // Never interpret an unterminated frame as a call.
  for (const frame of frames) {
    try {
      events.push(decodeMonitorCall(JSON.parse(frame)));
    } catch {
      // Diagnostic text is not a monitor call. Stream endpoints use the strict decoder.
    }
  }
  return events;
}

function isFilesystemDenial(event) {
  return event.kind === 'filesystem';
}
function isDenial(event) {
  return event.kind === 'filesystem' || event.kind === 'network';
}
function isQuestion(event) {
  return isDenial(event) && isQueryId(event.question);
}
function formatMonitorEvent(event) {
  switch (event.kind) {
    case 'filesystem':
      return `landstrip: filesystem ${event.operation} denied (${event.path})`;
    case 'network':
      return `landstrip: network ${event.operation} denied (${event.target})`;
    case 'failure': {
      const detail =
        event.parameters.diagnostic?.message ??
        event.parameters.message ??
        event.parameters.violation;
      return `landstrip: ${event.error}${typeof detail === 'string' ? `: ${detail}` : ''}`;
    }
    default:
      throw new TypeError('Invalid monitor event');
  }
}
function formatMonitorEvents(events) {
  return [...new Set(events.map(formatMonitorEvent))].join('\n');
}

/** Private Unix stream pair; no public TCP port or competing-client race. */
async function createMonitorPair() {
  const directory = await mkdtemp(join(tmpdir(), 'ls-monitor-'));
  const path = join(directory, 'socket');
  const server = createServer();
  let client;
  let peer;
  try {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(path, () => {
        server.removeListener('error', reject);
        resolve();
      });
    });
    await new Promise((resolve, reject) => {
      let connected = false;
      const complete = () => {
        if (connected && peer) resolve();
      };
      server.once('error', reject);
      server.once('connection', (socket) => {
        peer = socket;
        complete();
      });
      client = createConnection(path);
      client.once('error', reject);
      client.once('connect', () => {
        connected = true;
        complete();
      });
    });
    server.close();
    await rm(directory, { recursive: true, force: true });
    client.removeAllListeners('error');
    return [client, peer];
  } catch (error) {
    client?.destroy();
    peer?.destroy();
    server.close();
    await rm(directory, { recursive: true, force: true });
    throw error;
  }
}

module.exports = {
  VarlinkDecoder,
  decodeMonitorCall,
  serializeMonitorEvent,
  decisionReply,
  MonitorDecoder,
  parseMonitorFrame,
  parseMonitorEvents,
  isFilesystemDenial,
  isDenial,
  isQuestion,
  formatMonitorEvent,
  formatMonitorEvents,
  createMonitorPair,
};
