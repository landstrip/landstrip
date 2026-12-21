// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen
'use strict';

const { mkdtemp, rm } = require('node:fs/promises');
const { once } = require('node:events');
const { createServer, createConnection } = require('node:net');
const { randomBytes } = require('node:crypto');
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

function framePart(chunk, start, end, pending = 0) {
  if (end - start > MAX_FRAME_BYTES - pending) throw new RangeError('Monitor frame is too large');
  return typeof chunk === 'string' ? chunk.slice(start, end) : chunk.subarray(start, end);
}

function frameLength(part, pending = 0) {
  const length = pending + Buffer.byteLength(part);
  if (length > MAX_FRAME_BYTES) throw new RangeError('Monitor frame is too large');
  return length;
}

function frameBytes(part) {
  if (typeof part !== 'string') return part;
  frameLength(part);
  return Buffer.from(part);
}

/** Bounded byte framing; rejects invalid UTF-8 and unfinished final frames. */
class VarlinkDecoder {
  #pending;
  #highSurrogate = '';
  #length = 0;
  #closed = false;

  decodeFrame(frame) {
    return JSON.parse(utf8.decode(frame));
  }

  #append(part, final = false) {
    const length = frameLength(part, this.#length);
    if (!this.#pending || length > this.#pending.length) {
      const capacity = final ? length : Math.max(length, (this.#pending?.length ?? 0) * 2);
      const next = Buffer.allocUnsafe(Math.min(capacity, MAX_FRAME_BYTES));
      this.#pending?.copy(next, 0, 0, this.#length);
      this.#pending = next;
    }
    if (typeof part === 'string') this.#pending.write(part, this.#length);
    else this.#pending.set(part, this.#length);
    this.#length = length;
  }

  push(chunk) {
    return [...this.frames(chunk)];
  }

  *frames(chunk) {
    if (this.#closed) throw new TypeError('Monitor decoder is closed');
    const delimiter = typeof chunk === 'string' ? '\0' : 0;
    let start = 0;
    try {
      // String chunks may split a UTF-16 pair before UTF-8 encoding.
      if (this.#highSurrogate && chunk.length) {
        const first = typeof chunk === 'string' ? chunk.charCodeAt(0) : 0;
        if (first >= 0xdc00 && first <= 0xdfff) start = 1;
        this.#append(start ? this.#highSurrogate + chunk[0] : this.#highSurrogate);
        this.#highSurrogate = '';
      }
      if (typeof chunk === 'string') {
        const last = chunk.charCodeAt(chunk.length - 1);
        if (last >= 0xd800 && last <= 0xdbff) {
          this.#highSurrogate = chunk.slice(-1);
          chunk = chunk.slice(0, -1);
        }
      }
      while (start < chunk.length) {
        const end = chunk.indexOf(delimiter, start);
        const part = framePart(chunk, start, end < 0 ? chunk.length : end, this.#length);
        // Borrow complete frames; only fragments surviving this push need storage.
        if (end < 0) {
          this.#append(part);
          break;
        }
        if (this.#pending) {
          this.#append(part, true);
          const frame = this.#pending.subarray(0, this.#length);
          this.#pending = undefined;
          this.#length = 0;
          yield this.decodeFrame(frame);
        } else {
          yield this.decodeFrame(frameBytes(part));
        }
        start = end + 1;
      }
    } catch (error) {
      this.#closed = true;
      this.#highSurrogate = '';
      this.#pending = undefined;
      this.#length = 0;
      throw error;
    }
  }

  end() {
    this.#closed = true;
    if (this.#length !== 0 || this.#highSurrogate) {
      this.#highSurrogate = '';
      this.#pending = undefined;
      this.#length = 0;
      throw new TypeError('Truncated monitor frame');
    }
  }
}

class MonitorDecoder extends VarlinkDecoder {
  decodeFrame(frame) {
    return decodeMonitorCall(super.decodeFrame(frame));
  }
}

/** Parse exactly one complete frame. Invalid protocol data must close the socket. */
function parseMonitorFrame(frame) {
  const end = frame.indexOf(typeof frame === 'string' ? '\0' : 0);
  if (!frame.length || (end >= 0 && end !== frame.length - 1)) {
    throw new TypeError('Expected one monitor frame');
  }
  if (end < 0) throw new TypeError('Truncated monitor frame');
  const bytes = frameBytes(framePart(frame, 0, end));
  return decodeMonitorCall(JSON.parse(utf8.decode(bytes)));
}

function* monitorEvents(output) {
  if (typeof output !== 'string') return;
  let start = 0;
  for (;;) {
    const end = output.indexOf('\0', start);
    if (end < 0) break; // Ignore an unterminated final frame.
    const offset = start;
    start = end + 1;
    if (end - offset > MAX_FRAME_BYTES) continue;
    const frame = output.slice(offset, end);
    if (Buffer.byteLength(frame) > MAX_FRAME_BYTES) continue;
    let event;
    try {
      event = decodeMonitorCall(JSON.parse(frame));
    } catch {
      // Diagnostic text is not a monitor call. Stream endpoints use the strict decoder.
      continue;
    }
    yield event;
  }
}

function parseMonitorEvents(output) {
  return [...monitorEvents(output)];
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
  const lines = new Set();
  for (const event of events) lines.add(formatMonitorEvent(event));
  return [...lines].join('\n');
}

/** Private Unix stream pair; no public TCP port or competing-client race. */
async function createMonitorPair() {
  const directory = await mkdtemp(join(tmpdir(), 'ls-monitor-'));
  const path = join(directory, 'socket');
  const server = createServer();
  server.maxConnections = 1;
  let client;
  let peer;
  let failure;
  let onError;
  try {
    await once(server.listen(path), 'listening');
    await new Promise((resolve, reject) => {
      // Both sockets are ours until the directory has been removed.
      onError = (error) => {
        failure ??= error;
        reject(error);
      };
      let connected = false;
      const complete = () => {
        if (connected && peer) resolve();
      };
      server.once('error', onError);
      server.once('connection', (socket) => {
        peer = socket;
        peer.once('error', onError);
        complete();
      });
      client = createConnection(path);
      client.once('error', onError);
      client.once('connect', () => {
        connected = true;
        complete();
      });
    });
  } catch (error) {
    failure = error;
  }
  if (server.listening) server.close();
  try {
    await rm(directory, { recursive: true, force: true });
  } catch (error) {
    failure = failure ? new AggregateError([failure, error], 'Monitor pair setup failed') : error;
  }
  if (failure) {
    client?.destroy();
    peer?.destroy();
    throw failure;
  }
  server.off('error', onError);
  client.off('error', onError);
  peer.off('error', onError);
  return [client, peer];
}

/**
 * Windows named pipe for `run SHIELD --monitor pipe:NAME`. Landstrip connects as the
 * client before it starts the command; only that first connection is kept.
 *
 * Node creates the pipe with the default security descriptor, which lets
 * other users open it read-only. Such a client cannot send calls and the
 * caller never writes on Windows, so connecting first only makes the run fail.
 */
class MonitorPipe {
  #server;
  #accepted;

  constructor(name, server) {
    this.name = name;
    this.#server = server;
    this.#accepted = new Promise((resolve) => {
      const onClose = () => finish(undefined);
      function finish(socket) {
        server.off('connection', finish);
        server.off('close', onClose);
        server.off('error', onClose);
        if (server.listening) server.close();
        resolve(socket);
      }
      server.once('connection', finish);
      server.once('close', onClose);
      server.once('error', onClose);
    });
  }

  static async listen() {
    const name = `landstrip-monitor-${randomBytes(16).toString('hex')}`;
    const server = createServer();
    server.maxConnections = 1;
    await once(server.listen(`\\\\.\\pipe\\${name}`), 'listening');
    return new MonitorPipe(name, server);
  }

  get endpoint() {
    return `pipe:${this.name}`;
  }

  accepted() {
    return this.#accepted;
  }

  close() {
    this.#server.close();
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
  monitorEvents,
  isFilesystemDenial,
  isDenial,
  isQuestion,
  formatMonitorEvent,
  formatMonitorEvents,
  createMonitorPair,
  MonitorPipe,
};
