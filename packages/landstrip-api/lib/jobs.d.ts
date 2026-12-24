// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

import type { ChildProcess, SpawnOptions } from 'node:child_process';

export type JobState = 'running' | 'exited' | 'stopped' | 'timedOut' | 'failed';

export interface JobInfo {
  readonly id: string;
  readonly program: string;
  readonly state: JobState;
  readonly exitCode?: number;
  readonly startedUsec: number;
  readonly ownerPid?: number;
  readonly output?: string;
}

export interface ManagedJob {
  readonly id: string;
  readonly child: ChildProcess;
  info(): Promise<JobInfo>;
  wait(): Promise<JobInfo>;
  stop(): Promise<void>;
}

export type JobContext = Pick<SpawnOptions, 'cwd' | 'env' | 'uid' | 'gid'>;

interface JobOptions extends JobContext {
  timeoutMs?: number;
  graceMs?: number;
}

export interface RunJobOptions extends JobOptions {
  detached?: boolean;
  payloadEnv?: NodeJS.ProcessEnv;
  stdio?: SpawnOptions['stdio'];
  windowsHide?: boolean;
}

export interface StartJobOptions extends JobOptions {
  ownerPid?: number;
  output?: string;
}

export function runJob(
  args: readonly string[],
  options?: RunJobOptions,
): ManagedJob;
export function startJob(
  args: readonly string[],
  options?: StartJobOptions,
): Promise<JobInfo>;
export function jobInfo(id: string, context?: JobContext): Promise<JobInfo>;
export function waitJob(id: string, context?: JobContext): Promise<JobInfo>;
export function stopJob(id: string, context?: JobContext): Promise<void>;
export function listJobs(context?: JobContext): Promise<JobInfo[]>;
