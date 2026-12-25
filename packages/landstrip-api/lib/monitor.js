// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen
'use strict';

const { mkdtemp, rm } = require('node:fs/promises');
const { once } = require('node:events');
const { createServer, createConnection } = require('node:net');
const { randomBytes } = require('node:crypto');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { decodeFrame, decodeJson, isRecord } = require('./protocol.js');

const INTERFACE = 'io.github.landstrip.Monitor';
const MAX_PAYLOAD_BYTES = 1024 * 1024 - 1; // Excludes the terminating NUL.
const MAX_PENDING_QUESTIONS = 1024;
const MAX_PENDING_QUESTION_BYTES = 4 * (MAX_PAYLOAD_BYTES + 1);
const optionalString = (value) => value == null || typeof value === 'string';

function isQueryId(value) {
  return (
    typeof value === 'string' &&
    /^[1-9][0-9]{0,19}$/.test(value) &&
    (value.length < 20 || value <= '18446744073709551615')
  );
}

function validateNativeText(text) {
  if (isRecord(text) && typeof text.value === 'string') {
    if (text.encoding === 'utf8') return;
    if (text.encoding === 'hex' && text.value.length % 2 === 0 && /^[0-9a-f]*$/.test(text.value)) {
      return;
    }
  }
  throw new TypeError('Invalid native text');
}

function decodeNativeText(text) {
  return text.encoding === 'hex' ? Buffer.from(text.value, 'hex').toString('utf8') : text.value;
}

function encodeNativeText(display, bytes) {
  if (typeof display !== 'string') throw new TypeError('Invalid native text');
  return bytes === undefined
    ? { encoding: 'utf8', value: display }
    : { encoding: 'hex', value: bytes };
}

function validateMonitorCall(call) {
  if (
    !isRecord(call) ||
    !isRecord(call.parameters) ||
    Object.keys(call).some((key) => key !== 'method' && key !== 'parameters' && key !== 'oneway')
  ) {
    throw new TypeError('Invalid monitor call');
  }
  const { method, parameters } = call;
  if (method === `${INTERFACE}.Fail`) {
    if (
      call.oneway !== true ||
      typeof parameters.error !== 'string' ||
      !/^io\.github\.landstrip\.Sandbox\.[A-Za-z][A-Za-z0-9]*$/.test(parameters.error) ||
      !isRecord(parameters.parameters)
    ) {
      throw new TypeError('Invalid monitor failure');
    }
    return 'failure';
  }

  const filesystem =
    method === `${INTERFACE}.AskFilesystem` || method === `${INTERFACE}.ReportFilesystem`;
  const network = method === `${INTERFACE}.AskNetwork` || method === `${INTERFACE}.ReportNetwork`;
  const question = method === `${INTERFACE}.AskFilesystem` || method === `${INTERFACE}.AskNetwork`;
  if (
    (!filesystem && !network) ||
    (question ? call.oneway !== undefined && call.oneway !== false : call.oneway !== true) ||
    (question ? !isQueryId(parameters.id) : parameters.id !== undefined)
  ) {
    throw new TypeError('Invalid monitor method or question ID');
  }

  const { process, operation } = parameters;
  if (
    !isRecord(process) ||
    !Number.isInteger(process.pid) ||
    process.pid < 1 ||
    process.pid > 0xffffffff ||
    !optionalString(process.exe) ||
    !optionalString(process.cwd)
  ) {
    throw new TypeError('Invalid monitor process');
  }

  if (filesystem) {
    const { path, requestedPath, syscall, flags, reason } = parameters;
    if (
      (operation !== 'read' && operation !== 'write') ||
      typeof syscall !== 'string' ||
      !Array.isArray(flags) ||
      flags.includes(undefined) ||
      flags.some((flag) => typeof flag !== 'string') ||
      (reason !== 'deny_match' && reason !== 'allow_miss')
    ) {
      throw new TypeError('Invalid filesystem denial');
    }
    validateNativeText(path);
    if (requestedPath != null) validateNativeText(requestedPath);
    return 'filesystem';
  }

  if (operation !== 'connect' && operation !== 'bind') {
    throw new TypeError('Invalid network denial');
  }
  validateNativeText(parameters.target);
  return 'network';
}

/** Decode a Varlink call into a domain event, not a second wire protocol. */
function decodeMonitorCall(call) {
  const kind = validateMonitorCall(call);
  const { parameters } = call;
  if (kind === 'failure') {
    return { kind, error: parameters.error, parameters: parameters.parameters };
  }

  const { process, operation } = parameters;
  // Project nullable process fields to optional strings in the public API.
  const origin = { pid: process.pid };
  if (process.exe != null) origin.exe = process.exe;
  if (process.cwd != null) origin.cwd = process.cwd;

  let event;
  if (kind === 'filesystem') {
    const { path, requestedPath, syscall, flags, reason } = parameters;
    event = {
      kind,
      operation,
      path: decodeNativeText(path),
      syscall,
      flags,
      reason,
      process: origin,
    };
    if (path.encoding === 'hex') event.pathBytes = path.value;
    if (requestedPath != null) {
      event.requestedPath = decodeNativeText(requestedPath);
      if (requestedPath.encoding === 'hex') event.requestedPathBytes = requestedPath.value;
    }
  } else {
    const { target } = parameters;
    event = {
      kind,
      operation,
      target: decodeNativeText(target),
      syscall: operation,
      process: origin,
    };
    if (target.encoding === 'hex') event.targetBytes = target.value;
  }
  if (call.oneway !== true) event.question = parameters.id;
  return event;
}

function serializeMonitorEvent(event) {
  const { kind, process, question } = event;
  const oneway = kind === 'failure' || question === undefined;
  const prefix = oneway ? 'Report' : 'Ask';
  let method;
  let parameters;
  switch (kind) {
    case 'failure':
      method = 'Fail';
      parameters = { error: event.error, parameters: event.parameters };
      break;
    case 'filesystem':
      method = `${prefix}Filesystem`;
      parameters = {
        operation: event.operation,
        path: encodeNativeText(event.path, event.pathBytes),
        syscall: event.syscall,
        flags: event.flags,
        reason: event.reason,
        process,
      };
      if (event.requestedPath !== undefined || event.requestedPathBytes !== undefined) {
        parameters.requestedPath = encodeNativeText(event.requestedPath, event.requestedPathBytes);
      }
      break;
    case 'network':
      method = `${prefix}Network`;
      parameters = {
        operation: event.operation,
        target: encodeNativeText(event.target, event.targetBytes),
        process,
      };
      if (event.syscall !== event.operation) throw new TypeError('Invalid network syscall');
      break;
    default:
      throw new TypeError('Invalid monitor event');
  }
  const call = { method: `${INTERFACE}.${method}`, parameters };
  if (oneway) call.oneway = true;
  else parameters.id = question;
  validateMonitorCall(call);
  const json = JSON.stringify(call);
  if (Buffer.byteLength(json) > MAX_PAYLOAD_BYTES)
    throw new RangeError('Varlink frame is too large');
  return `${json}\0`;
}

function encodeDecision(id, verdict) {
  if (verdict !== 'allow' && verdict !== 'deny') throw new TypeError('Invalid monitor decision');
  return `${JSON.stringify({ parameters: { id, verdict } })}\0`;
}

/** Bounded byte framing; rejects invalid UTF-8 and unfinished final frames. */
class VarlinkDecoder {
  #pending;
  #length = 0;
  #closed = false;

  decodeFrame(frame) {
    return decodeJson(frame);
  }

  #append(part, length, final) {
    if (!this.#pending || length > this.#pending.length) {
      const capacity = final ? length : Math.max(length, (this.#pending?.length ?? 0) * 2);
      const next = Buffer.allocUnsafe(Math.min(capacity, MAX_PAYLOAD_BYTES));
      this.#pending?.copy(next, 0, 0, this.#length);
      this.#pending = next;
    }
    this.#pending.set(part, this.#length);
    this.#length = length;
  }

  push(chunk) {
    return [...this.frames(chunk)];
  }

  *frames(chunk) {
    if (this.#closed) throw new TypeError('Varlink decoder is closed');
    try {
      if (!(chunk instanceof Uint8Array)) throw new TypeError('Expected Varlink bytes');
      let start = 0;
      while (start < chunk.length) {
        const end = chunk.indexOf(0, start);
        const limit = end < 0 ? chunk.length : end;
        const length = this.#length + limit - start;
        if (length > MAX_PAYLOAD_BYTES) throw new RangeError('Varlink frame is too large');
        const part = chunk.subarray(start, limit);
        // Borrow complete frames; only fragments surviving this push need storage.
        if (end < 0) {
          this.#append(part, length, false);
          break;
        }
        start = end + 1;
        if (this.#pending) {
          this.#append(part, length, true);
          const frame = this.#pending.subarray(0, length);
          this.#pending = undefined;
          this.#length = 0;
          yield this.decodeFrame(frame);
        } else {
          yield this.decodeFrame(part);
        }
      }
    } catch (error) {
      this.#closed = true;
      this.#pending = undefined;
      this.#length = 0;
      throw error;
    }
  }

  end() {
    this.#closed = true;
    if (this.#length !== 0) {
      this.#pending = undefined;
      this.#length = 0;
      throw new TypeError('Truncated Varlink frame');
    }
  }
}

class MonitorDecoder extends VarlinkDecoder {
  decodeFrame(frame) {
    return decodeMonitorCall(super.decodeFrame(frame));
  }
}

class SessionDecoder extends MonitorDecoder {
  decodeFrame(frame) {
    return { event: super.decodeFrame(frame), bytes: frame.byteLength + 1 };
  }
}

function attachMonitor(socket, { onQuestion, onReport, onError, onClose }) {
  const controller = new AbortController();
  const { signal } = controller;
  const pending = new Map();
  let decoder = new SessionDecoder();
  let pendingBytes = 0;
  let answering = false;

  function finish(failure) {
    if (signal.aborted) return;
    socket.off('data', read);
    socket.off('end', end);
    decoder = undefined;
    pending.clear();
    socket.destroy();
    controller.abort();
    try {
      if (failure) onError(failure.error);
    } finally {
      onClose?.();
    }
  }

  function fail(error) {
    finish({ error });
  }

  function end() {
    try {
      decoder.end();
    } catch (error) {
      fail(error);
      return;
    }
    finish();
  }

  async function answer() {
    if (answering || socket.destroyed || pending.size === 0) return;
    const [id, { event, bytes }] = pending.entries().next().value;
    answering = true;
    try {
      const verdict = onQuestion ? await onQuestion(event, signal) : 'deny';
      if (socket.destroyed) return;
      socket.write(encodeDecision(id, verdict), (error) => {
        if (error) return fail(error);
        if (socket.destroyed) return;
        pending.delete(id);
        pendingBytes -= bytes;
        answering = false;
        void answer();
      });
    } catch (error) {
      if (!socket.destroyed) fail(error);
    }
  }

  function read(chunk) {
    try {
      for (const { event, bytes } of decoder.frames(chunk)) {
        if (isQuestion(event)) {
          if (pending.has(event.question))
            throw new TypeError('Duplicate outstanding monitor question');
          if (
            pending.size >= MAX_PENDING_QUESTIONS ||
            pendingBytes + bytes > MAX_PENDING_QUESTION_BYTES
          ) {
            throw new RangeError('Too many pending monitor question bytes or frames');
          }
          pending.set(event.question, { event, bytes });
          pendingBytes += bytes;
        } else {
          const report = onReport?.(event);
          if (report !== undefined) void Promise.resolve(report).catch(fail);
        }
        if (socket.destroyed) return;
      }
      void answer();
    } catch (error) {
      fail(error);
    }
  }

  socket.on('error', fail);
  socket.once('close', () => {
    socket.off('error', fail);
    finish();
  });
  if (socket.destroyed) finish();
  else if (socket.readableEnded) end();
  else {
    socket.once('end', end);
    socket.on('data', read);
  }
}

/** Parse exactly one complete frame. Invalid protocol data must close the socket. */
function parseMonitorFrame(frame) {
  return decodeMonitorCall(decodeFrame(frame, MAX_PAYLOAD_BYTES));
}

function parseDiagnosticFrame(frame) {
  if (Buffer.byteLength(frame) > MAX_PAYLOAD_BYTES) return;
  try {
    return decodeMonitorCall(JSON.parse(frame));
  } catch {
    // Captured output is untrusted and may contain arbitrary text.
    return undefined;
  }
}

function* monitorEvents(output) {
  if (typeof output !== 'string') return;
  let start = 0;
  for (;;) {
    const end = output.indexOf('\0', start);
    if (end < 0) break; // Ignore an unterminated final frame.
    const spanLength = end - start;
    const tail = output.slice(Math.max(start, end - MAX_PAYLOAD_BYTES - 1), end);
    start = end + 1;
    let event = spanLength <= MAX_PAYLOAD_BYTES ? parseDiagnosticFrame(tail) : undefined;
    if (!event) {
      // Native calls occupy one line. Only retry after an LF in this span.
      const newline = tail.lastIndexOf('\n');
      if (newline >= 0) event = parseDiagnosticFrame(tail.slice(newline + 1));
    }
    if (event) yield event;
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
 * Windows named pipe for `run -s NAME --monitor pipe:NAME`. Landstrip connects
 * as the client before it starts the command; only that first connection is kept.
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
  attachMonitor,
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
