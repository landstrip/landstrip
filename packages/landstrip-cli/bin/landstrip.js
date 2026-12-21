#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
'use strict';

const { spawn } = require('node:child_process');
const { constants } = require('node:os');
const { binaryPath } = require('../lib');

let child;

try {
  child = spawn(binaryPath(), process.argv.slice(2), { stdio: 'inherit' });
} catch (error) {
  console.error(error.message);
  process.exit(1);
}

function onChildError(error) {
  console.error(error.message);
  // A failed signal, unlike a failed spawn, leaves a child to supervise.
  if (child.pid === undefined) process.exit(1);
}
child.on('error', onChildError);

// A supervisor may signal only the npm wrapper, not its process group.
const signals = process.platform === 'win32' ? [] : ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGQUIT'];
function forward(signal) {
  try {
    child.kill(signal);
  } catch (error) {
    onChildError(error);
  }
}
for (const signal of signals) process.on(signal, forward);
child.on('exit', (code, signal) => {
  for (const name of signals) process.off(name, forward);
  if (signal) {
    if (process.platform === 'win32') {
      process.exit(1);
    }

    // Node ignores some signals (e.g. SIGPIPE), so re-signalling may not exit.
    const number = constants.signals[signal];
    process.exitCode = number === undefined ? 1 : 128 + number;
    process.kill(process.pid, signal);
    return;
  }

  process.exit(code === null ? 1 : code);
});
