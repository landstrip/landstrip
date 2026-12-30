// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) Landstrip Contributors

import { isAbsolute } from 'node:path';
import { createInterface } from 'node:readline';

let executable;
for await (const line of createInterface({ input: process.stdin })) {
  const message = JSON.parse(line);
  if (typeof message?.reason !== 'string') {
    throw new Error('Invalid Cargo message');
  }
  if (message.reason !== 'compiler-artifact') continue;

  const { target, executable: path } = message;
  if (typeof target?.name !== 'string' || !Array.isArray(target.kind)) {
    throw new Error('Invalid Cargo artifact target');
  }
  if (target.name !== 'landstrip' || !target.kind.includes('bin')) continue;
  if (executable !== undefined) {
    throw new Error('Cargo reported multiple landstrip binaries');
  }
  if (typeof path !== 'string' || !isAbsolute(path) || /[\0\r\n]/.test(path)) {
    throw new Error('Invalid landstrip executable path from Cargo');
  }
  executable = path;
}

if (executable === undefined) {
  throw new Error('Cargo did not report a landstrip binary');
}
process.stdout.write(executable);
