// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

import type { Socket } from 'node:net';

export interface MonitorProcess {
  pid: number;
  exe?: string;
  cwd?: string;
}

export interface FilesystemDenial {
  kind: 'filesystem';
  operation: 'read' | 'write';
  path: string;
  /** Exact resolved name as lowercase hex when it is not UTF-8. */
  pathBytes?: string;
  requestedPath?: string;
  /** Exact requested name as lowercase hex when it is not UTF-8. */
  requestedPathBytes?: string;
  syscall: string;
  flags: string[];
  reason: 'deny_match' | 'allow_miss';
  process: MonitorProcess;
  /** Nonzero decimal u64; present only for Ask calls. */
  question?: string;
}

export type NetworkDenial = {
  kind: 'network';
  target: string;
  /** Exact Unix socket path as lowercase hex when it is not UTF-8. */
  targetBytes?: string;
  process: MonitorProcess;
  question?: string;
} & (
  | { operation: 'connect'; syscall: 'connect' }
  | { operation: 'bind'; syscall: 'bind' }
);

export interface MonitorFailure {
  kind: 'failure';
  error: string;
  parameters: Record<string, unknown>;
}

export type Denial = FilesystemDenial | NetworkDenial;
export type Question = Denial & { question: string };
export type MonitorReport = MonitorFailure | (Denial & { question?: never });
export type MonitorEvent = Denial | MonitorFailure;
export type Verdict = 'allow' | 'deny';

export interface MonitorHandlers {
  onQuestion?(
    question: Question,
    signal: AbortSignal,
  ): Verdict | Promise<Verdict>;
  /**
   * Returned promises are not awaited. A throw or rejection fails an open
   * session through `onError`.
   */
  onReport?(report: MonitorReport): void;
  onError(error: unknown): void;
  onClose?(): void;
}

export function attachMonitor(socket: Socket, handlers: MonitorHandlers): void;

/** Validate a Varlink envelope and project its typed parameters. */
export function decodeMonitorCall(call: unknown): MonitorEvent;
/** Encode a domain event as one NUL-terminated Varlink call. */
export function serializeMonitorEvent(event: MonitorEvent): string;
/** Strict incremental byte framing with a 1 MiB per-frame limit, including NUL. */
export class VarlinkDecoder {
  push(chunk: Uint8Array): unknown[];
  /** Consume the iterator fully; valid frames precede any later framing error. */
  frames(chunk: Uint8Array): IterableIterator<unknown>;
  end(): void;
}
export class MonitorDecoder extends VarlinkDecoder {
  push(chunk: Uint8Array): MonitorEvent[];
  frames(chunk: Uint8Array): IterableIterator<MonitorEvent>;
}
export function parseMonitorFrame(frame: Uint8Array): MonitorEvent;
/** Iterate complete diagnostic calls without retaining previous events. */
export function monitorEvents(output: string): IterableIterator<MonitorEvent>;
/** Extract complete calls from captured diagnostic output. */
export function parseMonitorEvents(output: string): MonitorEvent[];
export function isFilesystemDenial(
  event: MonitorEvent,
): event is FilesystemDenial;
export function isDenial(event: MonitorEvent): event is Denial;
export function isQuestion(event: MonitorEvent): event is Question;
export function formatMonitorEvent(event: MonitorEvent): string;
export function formatMonitorEvents(events: Iterable<MonitorEvent>): string;
/** Both connected endpoints are caller-owned; destroy both after use. */
export function createMonitorPair(): Promise<[Socket, Socket]>;
/** Windows named pipe that Landstrip connects to through `--monitor`. */
export class MonitorPipe {
  private constructor();
  static listen(): Promise<MonitorPipe>;
  /** Bare pipe name under `\\.\pipe\`. */
  readonly name: string;
  /** The `--monitor` argument, `pipe:NAME`. */
  readonly endpoint: `pipe:${string}`;
  /** Caller-owned socket to destroy after use, or undefined if closed first. */
  accepted(): Promise<Socket | undefined>;
  /** Stops accepting; an accepted connection stays open. */
  close(): void;
}
