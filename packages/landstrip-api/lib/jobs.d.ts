// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

import type { ChildProcess, SpawnOptions } from 'node:child_process';
import type { LandstripResourceLimits, ShieldSelection } from './index.js';

interface JobRecord {
  readonly id: string;
  readonly program: string;
  readonly startedUsec: number;
  readonly ownerPid?: number;
  readonly output?: string;
}

export type TerminalJob = JobRecord &
  (
    | {
        readonly state: 'exited' | 'stopped' | 'timedOut';
        readonly exitCode: number;
      }
    | { readonly state: 'failed'; readonly exitCode?: number }
  );

export type RunningJob = JobRecord & {
  readonly state: 'running';
  readonly exitCode?: never;
};

export type JobInfo = RunningJob | TerminalJob;

export type JobState = JobInfo['state'];

export interface ManagedJob {
  readonly id: string;
  readonly child: ChildProcess;
  get(): Promise<JobInfo>;
  wait(timeoutMs?: number): Promise<TerminalJob>;
  stop(): Promise<void>;
}

type LocalContext = Pick<SpawnOptions, 'cwd' | 'env' | 'uid' | 'gid'> & {
  endpoint?: never;
};

export type JobContext =
  | LocalContext
  | {
      endpoint: string;
      cwd?: never;
      env?: never;
      uid?: never;
      gid?: never;
    };

interface LaunchSettings<Command extends 'run' | 'start'> {
  execution?: {
    cwd?: string;
    output?: Command extends 'start' ? string : never;
  };
  supervision?: {
    owner?:
      | { mode: 'detached'; pid?: never }
      | (Command extends 'run' ? { mode: 'parent'; pid?: never } : never)
      | { mode: 'pid'; pid: number };
    timeoutMs?: number;
    graceMs?: number;
  };
  resources?: LandstripResourceLimits;
}

export type Launch<Command extends 'run' | 'start' = 'run' | 'start'> = {
  [C in Command]: LaunchSettings<C>;
}[Command];

export interface RunJobOptions extends LocalContext {
  launch?: Launch<'run'>;
  payloadEnv?: NodeJS.ProcessEnv;
  stdio?: SpawnOptions['stdio'];
  windowsHide?: boolean;
}

export interface JobLaunch {
  program: string;
  args?: readonly string[];
  shields?: ShieldSelection;
  policy?: string;
  launch?: Launch<'start'>;
}

export function runJob(
  args: readonly string[],
  options?: RunJobOptions,
): ManagedJob;
export function startJob(
  request: JobLaunch,
  context?: JobContext,
): Promise<JobInfo>;
export function getJob(id: string, context?: JobContext): Promise<JobInfo>;
export function waitJob(
  id: string,
  timeoutMs?: number,
  context?: JobContext,
): Promise<TerminalJob>;
export function stopJob(id: string, context?: JobContext): Promise<void>;
export function listJobs(context?: JobContext): Promise<RunningJob[]>;
