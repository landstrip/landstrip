// SPDX-License-Identifier: Apache-2.0
'use strict';

const {
  chmodSync,
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  opendirSync,
  openSync,
  readSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} = require('node:fs');
const { homedir, tmpdir } = require('node:os');
const { basename, dirname, isAbsolute, join, relative, resolve, sep } = require('node:path');
const { domainToASCII } = require('node:url');
const { stripVTControlCharacters } = require('node:util');

const ipaddr = require('ipaddr.js');
const { compileRe, parse } = require('picomatch');
const { exchange } = require('./client.js');
const { binaryPath } = require('./index.js');
const {
  MAX_PROBE_REPLY,
  VarlinkError,
  parseCommandReply,
  parseProbeReply,
  resolveShields,
  shieldChoices: sandboxShieldChoices,
  validateShields,
} = require('./protocol.js');

async function probeHostReadiness(shields, options = {}) {
  const local = {};
  const controller = new AbortController();
  const abort = () => controller.abort();
  let signal;
  let timer;
  try {
    const platform = sandboxPlatform();
    const selection = validateShields(platform, shields);
    if (
      !isRecord(options) ||
      options instanceof AbortSignal ||
      Object.keys(options).some((key) => key !== 'signal' && key !== 'endpoint')
    ) {
      throw new TypeError('Expected Landstrip probe options');
    }
    const { endpoint } = options;
    if (endpoint === undefined) local.binary = binaryPath();
    signal = options.signal;
    signal?.throwIfAborted();
    signal?.addEventListener('abort', abort, { once: true });
    timer = setTimeout(() => controller.abort(new Error('Landstrip probe timed out')), 10_000);
    const frame = await exchange(
      'io.github.landstrip.Diagnostics.Probe',
      { shields: selection },
      { endpoint },
      { binary: local.binary, signal: controller.signal, maxReply: MAX_PROBE_REPLY },
    );
    const reply = parseProbeReply(frame);
    if (
      reply.platform !== platform ||
      reply.shields.length !== selection.length ||
      !selection.every((name, index) => reply.shields[index] === name)
    ) {
      throw new TypeError('Probe reply does not match the selected shields');
    }
    if (reply.ok) return { status: 'ready', ...local };
    return { status: 'unavailable', ...local, reason: stripVTControlCharacters(reply.error) };
  } catch (error) {
    const failure = controller.signal.reason ?? error;
    return {
      status: 'probe-failed',
      ...local,
      reason: stripVTControlCharacters(
        failure instanceof Error ? failure.message : String(failure),
      ),
    };
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener?.('abort', abort);
  }
}

async function restrictedUserProxyPortRange(signal) {
  signal?.throwIfAborted();
  const timeout = AbortSignal.timeout(10_000);
  const controller = new AbortController();
  const abort = () => controller.abort(signal.reason);
  const expire = () => controller.abort(timeout.reason);
  signal?.addEventListener('abort', abort, { once: true });
  timeout.addEventListener('abort', expire, { once: true });
  let frame;
  try {
    frame = await exchange(
      'io.github.landstrip.Windows.Status',
      {},
      {},
      { signal: controller.signal, maxReply: MAX_PROBE_REPLY },
    );
  } finally {
    signal?.removeEventListener('abort', abort);
    timeout.removeEventListener('abort', expire);
  }
  const parameters = parseCommandReply(frame);
  const status = parameters.restrictedUser;
  if (Object.keys(parameters).length !== 1 || !isRecord(status)) {
    throw new TypeError('Expected Windows restricted-user status');
  }
  const { proxyPortLow: low, proxyPortHigh: high } = status;
  if (
    Object.keys(status).length !== 9 ||
    'error' in status ||
    !Number.isSafeInteger(status.version) ||
    status.version < 0 ||
    status.version > 0xffffffff ||
    status.complete !== true ||
    !Number.isSafeInteger(status.restrictedAccounts) ||
    status.restrictedAccounts < 0 ||
    !Number.isSafeInteger(status.unrestrictedAccounts) ||
    status.unrestrictedAccounts < 0 ||
    typeof status.runner !== 'string' ||
    status.runnerHealthy !== true ||
    status.accountsHealthy !== true ||
    !Number.isInteger(low) ||
    !Number.isInteger(high) ||
    low < 1 ||
    high < low ||
    high > 65535 ||
    high - low > 64
  ) {
    throw new Error(
      'The Windows restricted-user installation is unhealthy. Run "landstrip windows status".',
    );
  }
  return { low, high };
}

function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function expandHomePath(value) {
  if (value === '~' || value === '$HOME') return homedir();
  if (value.startsWith('~/')) return join(homedir(), value.slice(2));
  if (value.startsWith('$HOME/')) return join(homedir(), value.slice(6));
  return value;
}

function pathUnderDirectory(filePath, dir) {
  const child = relative(dir, filePath);
  return child === '' || (!isAbsolute(child) && child !== '..' && !child.startsWith(`..${sep}`));
}

function sessionAllows(prefixes, filePath) {
  for (const prefix of prefixes) {
    if (/[*?[\]]/.test(prefix)) {
      if (matchesPathPattern(filePath, [prefix])) return true;
    } else if (pathUnderDirectory(filePath, prefix)) {
      return true;
    }
  }
  return false;
}

// The broadest ancestor worth approving in one action: the project root for
// paths inside it, the application directory under `$HOME` (including XDG
// multi-app umbrella directories like `~/.cache/<app>` and `~/.config/<app>`),
// otherwise the containing directory. A file sitting directly on a boundary
// falls back to the exact file so nothing widens silently.
function sessionScopeFor(filePath, baseDirectory) {
  const dir = dirname(filePath);
  const homeBoundaries = new Set([homedir()]);
  try {
    homeBoundaries.add(realpathSync.native(homedir()));
  } catch {
    // $HOME not resolvable — fall back to the raw value only.
  }

  if (baseDirectory) {
    const projectBoundaries = new Set([baseDirectory]);
    try {
      projectBoundaries.add(realpathSync.native(baseDirectory));
    } catch {
      // Project directory not resolvable — fall back to the raw value only.
    }

    for (const boundary of projectBoundaries) {
      if (homeBoundaries.has(boundary)) continue;
      if (pathUnderDirectory(dir, boundary)) return boundary;
    }
  }

  for (const boundary of homeBoundaries) {
    if (pathUnderDirectory(dir, boundary)) {
      const parts = relative(boundary, dir).split(sep).filter(Boolean);
      if (parts.length === 0) return filePath;
      // macOS apps share Library. Keep per-build UUIDs scoped to their
      // containing directory, not every application's data.
      if (parts[0] === 'Library') return parts.length >= 3 ? dir : filePath;
      if (parts[0] === '.cache' || parts[0] === '.config') {
        return parts.length >= 2 ? join(boundary, parts[0], parts[1]) : filePath;
      }
      if (parts[0] === '.local') {
        if (parts.length >= 3 && (parts[1] === 'share' || parts[1] === 'state')) {
          return join(boundary, parts[0], parts[1], parts[2]);
        }
        return parts.length >= 2 ? join(boundary, parts[0], parts[1]) : filePath;
      }
      return join(boundary, parts[0]);
    }
  }

  return dir;
}

function canonicalizeHost(host) {
  if (/[\s\p{Cc}/\\@?#]/u.test(host)) return null;

  const bracketed = host.startsWith('[');
  if (bracketed !== host.endsWith(']')) return null;
  const value = bracketed ? host.slice(1, -1) : host;

  if (ipaddr.isValid(value)) {
    if (bracketed && ipaddr.parse(value).kind() !== 'ipv6') return null;
    return ipaddr.process(value).toString();
  }
  if (bracketed || /[:%]/.test(value)) return null;

  // A trailing dot ("pastebin.com.") is the same host to DNS but would slip
  // past a literal deny entry; strip a single trailing dot and reject the rest.
  const ascii = domainToASCII(value).replace(/\.$/, '');
  if (!ascii || ascii.endsWith('.')) return null;

  try {
    const parsed = new URL(`http://${ascii}/`);
    return parsed.hostname === ascii.toLowerCase() ? parsed.hostname : null;
  } catch {
    return null;
  }
}

function domainMatchesPattern(domain, pattern) {
  return matchesCanonicalDomain(canonicalizeHost(domain), pattern);
}

function matchesCanonicalDomain(normalizedDomain, pattern) {
  if (!normalizedDomain) return false;
  if (pattern === '*') return true;

  if (pattern.startsWith('*.')) {
    const base = canonicalizeHost(pattern.slice(2));
    return base !== null && (normalizedDomain === base || normalizedDomain.endsWith(`.${base}`));
  }

  const normalizedPattern = canonicalizeHost(pattern);
  return normalizedDomain === normalizedPattern;
}

function domainMatchesAny(domain, patterns) {
  if (!patterns.length) return false;
  const normalized = canonicalizeHost(domain);
  return patterns.some((pattern) => matchesCanonicalDomain(normalized, pattern));
}

function allowsAllDomains(allowedDomains) {
  return allowedDomains.includes('*');
}

const {
  decodeMonitorCall,
  parseMonitorFrame,
  parseMonitorEvents,
  monitorEvents,
  serializeMonitorEvent,
  isFilesystemDenial,
  isDenial,
  isQuestion,
  formatMonitorEvent,
  formatMonitorEvents,
  attachMonitor,
  VarlinkDecoder,
  MonitorDecoder,
  MonitorPipe,
  createMonitorPair,
} = require('./monitor.js');

// Relative entries (notably ".") resolve against the caller-supplied base
// directory — the command's working directory that landstrip itself uses as
// its policy base — never the host process's own cwd.
function expandPath(filePath, baseDirectory) {
  return resolve(baseDirectory, expandHomePath(filePath));
}

function canonicalizePath(filePath, baseDirectory) {
  let abs = expandPath(filePath, baseDirectory);
  let existing = abs;
  let seen;
  for (;;) {
    let target;
    try {
      if (lstatSync(existing).isSymbolicLink()) target = readlinkSync(existing);
    } catch {
      const parent = dirname(existing);
      if (parent === existing) return abs;
      existing = parent;
      continue;
    }

    // The missing components are already a normalized suffix of the absolute path.
    const suffix = abs.slice(existing.length);
    if (target === undefined) {
      try {
        const canonical = realpathSync.native(existing);
        return suffix ? join(canonical, suffix) : canonical;
      } catch {
        return abs;
      }
    }
    seen ??= new Set();
    if (seen.has(existing)) return abs;
    seen.add(existing);
    abs = join(resolve(dirname(existing), target), suffix);
    existing = abs;
  }
}

function canonicalizeGlobPattern(pattern, baseDirectory) {
  const expanded = expandPath(pattern, baseDirectory);
  const wildcard = expanded.search(/[*?[\]]/);
  if (wildcard < 0) return canonicalizePath(expanded, baseDirectory);

  const prefix = expanded.slice(0, wildcard);
  const base = prefix.endsWith(sep) ? prefix : dirname(prefix);
  const suffixOffset = base.endsWith(sep) ? base.length - 1 : base.length;
  const canonicalBase = canonicalizePath(base, baseDirectory);
  const suffix = expanded.slice(suffixOffset);
  return canonicalBase.endsWith(sep) && suffix.startsWith(sep)
    ? `${canonicalBase}${suffix.slice(1)}`
    : `${canonicalBase}${suffix}`;
}

function normalizePathSeparators(path) {
  return process.platform === 'win32' ? path.replaceAll('\\', '/') : path;
}

const globRegExpCache = new Map();
const MAX_CACHED_GLOBS = 256;

// ASCII already has the one-code-unit-per-UTF-8-byte representation we need.
function globBytes(text) {
  return /\P{ASCII}/u.test(text) ? Buffer.from(text).toString('latin1') : text;
}

class ByteGlobRegExp extends RegExp {
  exec(value) {
    return super.exec(globBytes(String(value)));
  }
}

// Preserve the broker's UTF-8 byte matching while delegating glob syntax to picomatch.
function globToRegExp(globPattern) {
  const cached = globRegExpCache.get(globPattern);
  if (cached) return cached;

  if (Buffer.byteLength(globPattern) > 4096) {
    throw new RangeError('Glob patterns must not exceed 4096 bytes');
  }
  const pattern = globBytes(globPattern);
  const options = {
    dot: true,
    noextglob: true,
    nonegate: true,
    strictSlashes: true,
    literalBrackets: false,
    windows: false,
    regex: false,
    debug: true,
    flags: process.platform === 'win32' ? 'is' : 's',
  };
  // The broker treats regex operators and shell quotes as literal glob characters.
  const escaped = pattern.replaceAll('\\', '\\\\').replace(/[()|+"]/g, '\\$&');
  const regex = compileRe(parse(escaped, options), options);
  const result = new ByteGlobRegExp(`${regex.source}(?![\\s\\S])`, regex.flags);
  // Long-lived hosts resolve the same globs against many different project roots.
  if (globRegExpCache.size >= MAX_CACHED_GLOBS) {
    globRegExpCache.delete(globRegExpCache.keys().next().value);
  }
  globRegExpCache.set(globPattern, result);
  return result;
}

function resolvePathSelector(entry, baseDirectory) {
  if (typeof entry === 'string') {
    return /[*?[\]]/.test(entry)
      ? canonicalizeGlobPattern(entry, baseDirectory)
      : canonicalizePath(entry, baseDirectory);
  }
  if (isRecord(entry)) {
    if (typeof entry.literal === 'string') {
      return { literal: canonicalizePath(entry.literal, baseDirectory) };
    }
    if (typeof entry.glob === 'string') {
      return { glob: canonicalizeGlobPattern(entry.glob, baseDirectory) };
    }
  }
  return entry;
}

function resolveFilesystemPatterns(patterns, baseDirectory) {
  if (!patterns || !Array.isArray(patterns)) return [];
  if (!baseDirectory) return [...patterns];
  return patterns.map((pattern) => resolvePathSelector(pattern, baseDirectory));
}

const opaqueErrors = new Set(['ENOENT', 'ENOTDIR', 'EACCES', 'EPERM', 'EIO', 'ENOTCONN']);

function selectorParts(selector) {
  if (isRecord(selector) && typeof selector.literal === 'string') {
    return { raw: selector.literal, isGlob: false };
  }
  const raw =
    isRecord(selector) && typeof selector.glob === 'string' ? selector.glob : String(selector);
  return { raw, isGlob: /[*?[\]]/.test(raw) };
}

// Expand only glob roots; literal roots may not exist yet. Darwin also keeps lexical aliases.
function resolveWriteRoots(writeRoots, baseDirectory) {
  const roots = new Map();
  const addRoot = (root) => {
    if (process.platform === 'darwin') roots.set(root, undefined);
    roots.set(canonicalizePath(root, baseDirectory), undefined);
  };
  for (const selector of writeRoots) {
    const { raw, isGlob } = selectorParts(selector);
    const lexical = expandPath(raw, baseDirectory);
    if (!isGlob) {
      addRoot(lexical);
      continue;
    }
    const wildcard = lexical.search(/[*?[\]]/);
    const prefix = lexical.slice(0, wildcard);
    const start = prefix.endsWith(sep) ? resolve(prefix) : dirname(prefix);
    const tail = normalizePathSeparators(lexical.slice(wildcard));
    if (tail.includes('**')) {
      addRoot(start);
      continue;
    }
    const maxDepth = tail.split('/').length;
    const matcher = globToRegExp(normalizePathForComparison(lexical));
    let matched = false;
    // Stream one directory per level instead of retaining every sibling path.
    function visit(current, depth, isDirectory) {
      if (depth >= 40) throw new Error('Write-root glob traversal exceeds maximum depth (40)');
      try {
        const matches = matcher.test(normalizePathForComparison(current));
        if (!matches && (!isDirectory || depth >= maxDepth)) return;
        const metadata = lstatSync(current);
        if (matches) {
          addRoot(current);
          matched = true;
        }
        if (depth < maxDepth && metadata.isDirectory() && !metadata.isSymbolicLink()) {
          const directory = opendirSync(current);
          try {
            for (let entry; (entry = directory.readSync()) !== null;) {
              visit(join(current, entry.name), depth + 1, entry.isDirectory());
            }
          } finally {
            directory.closeSync();
          }
        }
      } catch (error) {
        if (!opaqueErrors.has(error.code)) throw error;
      }
    }
    visit(start, 0, true);
    if (!matched && typeof selector === 'string') {
      try {
        lstatSync(lexical);
        addRoot(lexical);
      } catch (error) {
        if (!opaqueErrors.has(error.code)) throw error;
      }
    }
  }
  return roots;
}

function rootCanHaveChildren(root) {
  try {
    return statSync(root).isDirectory();
  } catch (error) {
    if (!opaqueErrors.has(error.code)) throw error;
    return true;
  }
}

// Preserve write-root anchoring when lowering relative denies to absolute selectors.
function resolveWriteDenyPatterns(patterns, baseDirectory, writeRoots = [], options) {
  const anchorRootName = options?.anchorRootName ?? true;
  const resolved = resolveFilesystemPatterns(patterns, baseDirectory);
  if (!baseDirectory || resolved.length === 0 || writeRoots.length === 0) return resolved;
  const lexicalBase = resolve(baseDirectory);
  const baseRoot = canonicalizePath('.', lexicalBase);
  const anchors = options?.anchors ?? {};
  for (const pattern of patterns ?? []) {
    const { raw, isGlob } = selectorParts(pattern);
    if (isAbsolute(expandHomePath(raw))) continue;
    const roots = (anchors.roots ??= resolveWriteRoots(writeRoots, baseDirectory));
    if (!roots.size) break;
    const relativePattern = anchorRootName
      ? normalizePathForComparison(relative(baseRoot, resolve(baseRoot, raw)))
      : undefined;
    const matcher = anchorRootName && isGlob ? globToRegExp(relativePattern) : undefined;
    for (const [root, canHaveChildren] of roots) {
      if (anchorRootName) {
        const rootName = normalizePathForComparison(basename(root));
        if (rootName && (matcher ? matcher.test(rootName) : relativePattern === rootName)) {
          resolved.push({ literal: canonicalizePath(root, baseDirectory) });
        }
      }
      if (root === baseRoot || root === lexicalBase) continue;
      const directory = canHaveChildren ?? rootCanHaveChildren(root);
      if (canHaveChildren === undefined) roots.set(root, directory);
      if (directory) resolved.push(resolvePathSelector(pattern, root));
    }
  }
  return resolved;
}

function resolveFilesystemPolicy(filesystem, baseDirectory) {
  if (!filesystem) return {};
  const resolved = {};
  if (filesystem.denyRead !== undefined) {
    resolved.denyRead = resolveFilesystemPatterns(filesystem.denyRead, baseDirectory);
  }
  if (filesystem.denyReadAlways !== undefined) {
    resolved.denyReadAlways = resolveFilesystemPatterns(filesystem.denyReadAlways, baseDirectory);
  }
  if (filesystem.allowRead !== undefined) {
    resolved.allowRead = resolveFilesystemPatterns(filesystem.allowRead, baseDirectory);
  }
  if (filesystem.allowWrite !== undefined) {
    resolved.allowWrite = resolveFilesystemPatterns(filesystem.allowWrite, baseDirectory);
  }
  const anchors = {};
  if (filesystem.denyWrite !== undefined) {
    resolved.denyWrite = resolveWriteDenyPatterns(
      filesystem.denyWrite,
      baseDirectory,
      filesystem.allowWrite,
      { anchorRootName: false, anchors },
    );
  }
  if (filesystem.denyWriteAlways !== undefined) {
    resolved.denyWriteAlways = resolveWriteDenyPatterns(
      filesystem.denyWriteAlways,
      baseDirectory,
      filesystem.allowWrite,
      { anchors },
    );
  }
  return resolved;
}

function validateDarwinLogTag(value) {
  if (typeof value !== 'string' || value.length === 0 || /["\\\x00-\x1f\x7f]/.test(value)) {
    throw new Error(
      'macos.logTag must be a nonempty string without double quotes, backslashes, ASCII control characters or DEL',
    );
  }
}

function buildLandstripPolicy(options) {
  const policy = {};
  if (options.network) {
    const net = {
      allowNetwork: Boolean(options.network.allowNetwork),
      allowLocalBinding: Boolean(options.network.allowLocalBinding),
      allowAllUnixSockets: Boolean(options.network.allowAllUnixSockets),
      allowUnixSockets: Array.isArray(options.network.allowUnixSockets)
        ? [...options.network.allowUnixSockets]
        : [],
    };
    const { supervisorSockets } = options.network;
    if (supervisorSockets !== undefined) {
      if (!Array.isArray(supervisorSockets)) {
        throw new TypeError('network.supervisorSockets must be an array');
      }
      net.supervisorSockets = [...supervisorSockets];
    }
    const httpProxyPort =
      options.httpProxyPort !== undefined ? options.httpProxyPort : options.network.httpProxyPort;
    if (httpProxyPort !== null && httpProxyPort !== undefined) {
      net.httpProxyPort = httpProxyPort;
    }
    const socksProxyPort =
      options.socksProxyPort !== undefined
        ? options.socksProxyPort
        : options.network.socksProxyPort;
    if (socksProxyPort !== null && socksProxyPort !== undefined) {
      net.socksProxyPort = socksProxyPort;
    }
    policy.network = net;
  }
  if (options.filesystem) {
    policy.filesystem = resolveFilesystemPolicy(options.filesystem, options.baseDirectory);
  }
  if ('resources' in options) throw new Error('Move policy resources to launch.resources');
  if ('linux' in options) throw new Error('unknown policy field linux');
  if (options.macos) {
    policy.macos = {
      allowTrustd: Boolean(options.macos.allowTrustd),
      allowMachLookup: Array.isArray(options.macos.allowMachLookup)
        ? [...options.macos.allowMachLookup]
        : [],
      allowAppleEvents: Boolean(options.macos.allowAppleEvents),
      allowPty: Boolean(options.macos.allowPty),
    };
    if (options.macos.logTag !== undefined) {
      validateDarwinLogTag(options.macos.logTag);
      policy.macos.logTag = options.macos.logTag;
    }
  }
  if (options.windows) {
    policy.windows = {
      appContainerMode: options.windows.appContainerMode ?? 'lpac',
      allowLoopback: Boolean(options.windows.allowLoopback),
    };
    if (options.windows.allowAdditiveGrants) {
      policy.windows.allowAdditiveGrants = true;
    }
  }
  return policy;
}

function serializeLandstripPolicy(policy) {
  if ('resources' in policy) throw new Error('Move policy resources to launch.resources');
  return JSON.stringify(policy, null, 2) + '\n';
}

function writeLandstripPolicyFile(policy, prefix = 'landstrip-') {
  const contents = serializeLandstripPolicy(policy);
  const dir = mkdtempSync(join(tmpdir(), prefix));
  const path = join(dir, 'policy.json');
  try {
    writeFileSync(path, contents, 'utf8');
  } catch (error) {
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch (cleanupError) {
      throw new AggregateError(
        [error, cleanupError],
        `Failed to remove partial Landstrip policy directory "${dir}"`,
      );
    }
    throw error;
  }
  return { dir, path };
}

function requireSandboxObject(value, label) {
  if (!isRecord(value)) {
    throw new Error(`${label} must be an object`);
  }
}

function checkLaunchFields(value, label, fields) {
  requireSandboxObject(value, label);
  for (const field of Object.keys(value)) {
    if (!fields.includes(field)) throw new TypeError(`Unknown field ${label}.${field}`);
  }
}

function parseResourceLimits(value) {
  checkLaunchFields(value, 'resources', ['memory', 'cpu', 'pids']);
  const { memory, cpu, pids } = value;
  const resources = {};
  if (memory !== undefined) {
    const match =
      typeof memory === 'string' ? /^\+?0*([1-9][0-9]{0,19})([KMGT]?)$/.exec(memory) : null;
    const bytes = match
      ? Number(match[1]) * 2 ** ({ K: 10, M: 20, G: 30, T: 40 }[match[2]] ?? 0)
      : memory;
    if (!Number.isSafeInteger(bytes) || bytes <= 0) {
      throw new Error(
        'resources.memory must be a positive safe byte count with or without a K, M, G or T suffix',
      );
    }
    resources.memory = bytes;
  }
  if (cpu !== undefined) {
    if (typeof cpu !== 'number' || !(cpu >= 0.001 && cpu <= 1_048_576)) {
      throw new Error('resources.cpu must be a number between 0.001 and 1048576');
    }
    resources.cpu = cpu;
  }
  if (pids !== undefined) {
    if (!Number.isSafeInteger(pids) || pids < 1) {
      throw new Error('resources.pids must be a positive safe integer');
    }
    resources.pids = pids;
  }
  return resources;
}

function parseLaunch(value, command) {
  if (command !== 'run' && command !== 'start') throw new TypeError('Expected run or start');
  checkLaunchFields(value, 'launch', ['execution', 'supervision', 'resources']);
  const { execution, supervision, resources } = value;
  const launch = {};
  if (execution !== undefined) {
    checkLaunchFields(execution, 'execution', command === 'start' ? ['cwd', 'output'] : ['cwd']);
    launch.execution = {};
    for (const [key, path] of Object.entries(execution)) {
      if (path === undefined) continue;
      if (typeof path !== 'string' || !path || path.includes('\0')) {
        throw new TypeError(`execution.${key} must be a nonempty path`);
      }
      launch.execution[key] = path;
    }
  }
  if (supervision !== undefined) {
    checkLaunchFields(supervision, 'supervision', ['owner', 'timeoutMs', 'graceMs']);
    const { owner, timeoutMs, graceMs } = supervision;
    launch.supervision = {};
    if (owner !== undefined) {
      checkLaunchFields(
        owner,
        'supervision.owner',
        owner?.mode === 'pid' ? ['mode', 'pid'] : ['mode'],
      );
      const { mode, pid } = owner;
      if (mode === 'pid') {
        if (!Number.isInteger(pid) || pid <= 0 || pid > 0xffffffff) {
          throw new RangeError('supervision.owner.pid must be a positive 32-bit integer');
        }
        launch.supervision.owner = { mode, pid };
      } else if (mode === 'detached' || (mode === 'parent' && command === 'run')) {
        launch.supervision.owner = { mode };
      } else {
        throw new TypeError(`Invalid supervision.owner.mode for ${command}`);
      }
    }
    if (timeoutMs !== undefined) {
      if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
        throw new RangeError('supervision.timeoutMs must be a positive integer');
      }
      launch.supervision.timeoutMs = timeoutMs;
    }
    if (graceMs !== undefined) {
      if (!Number.isSafeInteger(graceMs) || graceMs < 0) {
        throw new RangeError('supervision.graceMs must be a non-negative integer');
      }
      launch.supervision.graceMs = graceMs;
    }
  }
  if (resources !== undefined) launch.resources = parseResourceLimits(resources);
  return launch;
}

function resolvePluginLaunch(globalPath, projectPath, sources) {
  const launch = {};
  for (const [scope, path] of [
    ['Global', globalPath],
    ['Project', projectPath],
  ]) {
    if (path === undefined || !lstatSync(path, { throwIfNoEntry: false })) continue;
    try {
      const fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK);
      let value;
      try {
        const stat = fstatSync(fd);
        if (!stat.isFile()) throw new Error('Expected a regular file');
        if (stat.size > 64 * 1024) throw new RangeError('Launch document exceeds 64 KiB');
        const bytes = Buffer.alloc(stat.size + 1);
        let offset = 0;
        while (offset < bytes.length) {
          const count = readSync(fd, bytes, offset, bytes.length - offset);
          if (!count) break;
          offset += count;
        }
        if (offset !== stat.size) throw new Error('Launch file changed while reading');
        value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, offset)));
      } finally {
        closeSync(fd);
      }
      checkLaunchFields(value, 'launch', ['resources', 'supervision']);
      if (value.supervision !== undefined) {
        checkLaunchFields(value.supervision, 'supervision', ['timeoutMs', 'graceMs']);
      }
      const config = parseLaunch(value, 'run');
      for (const [section, fields] of Object.entries(config)) {
        const limits = (launch[section] ??= {});
        for (const [key, limit] of Object.entries(fields)) {
          if (limits[key] === undefined || limit < limits[key]) {
            limits[key] = limit;
            if (sources) sources[key] = scope;
          } else if (sources && limit === limits[key]) {
            sources[key] = 'Global + Project';
          }
        }
      }
    } catch (error) {
      throw new Error(`${path}: ${error.message}`, { cause: error });
    }
  }
  return launch;
}

function loadPluginLaunch(globalPath, projectPath) {
  return resolvePluginLaunch(globalPath, projectPath);
}

function inspectPluginLaunch(globalPath, projectPath) {
  const sources = {};
  let launch;
  try {
    launch = resolvePluginLaunch(globalPath, projectPath, sources);
  } catch (error) {
    return { error: stripVTControlCharacters(error.message).replace(/\s+/g, ' ') };
  }
  const { supervision = {}, resources = {} } = launch;
  const platform = sandboxPlatform();
  const duration = (ms) => (ms % 1000 === 0 ? `${ms / 1000} s` : `${ms} ms`);
  const memory = (bytes) => {
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let i = 0;
    while (i < units.length - 1 && bytes % 1024 === 0) {
      bytes /= 1024;
      i++;
    }
    return `${bytes} ${units[i]}`;
  };
  const limit = (key, value, format = String, unsupported = false) => {
    if (value === undefined) return 'Not set';
    return `${format(value)} · ${sources[key]}${unsupported ? ' · Unsupported' : ''}`;
  };
  return {
    rows: [
      ['Timeout', limit('timeoutMs', supervision.timeoutMs, duration)],
      ['Grace period', limit('graceMs', supervision.graceMs, duration)],
      ['Memory', limit('memory', resources.memory, memory)],
      ['CPU', limit('cpu', resources.cpu, String, platform === 'macos')],
      [
        'Processes',
        limit(
          'pids',
          resources.pids,
          String,
          platform === 'macos' || (platform === 'windows' && resources.pids > 0xffffffff),
        ),
      ],
    ],
  };
}

function validateBooleanFields(value, fields, prefix = '') {
  for (const field of fields) {
    if (value[field] !== undefined && typeof value[field] !== 'boolean') {
      throw new Error(`${prefix}${field} must be a boolean`);
    }
  }
}

function validateStringArrayFields(value, fields, prefix = '') {
  for (const field of fields) {
    const entry = value[field];
    if (entry === undefined) continue;
    if (Array.isArray(entry)) {
      let i = 0;
      for (; i < entry.length; i++) {
        if (!Object.hasOwn(entry, i) || typeof entry[i] !== 'string') break;
      }
      if (i === entry.length) continue;
    }
    throw new Error(`${prefix}${field} must be an array of strings`);
  }
}

function mergeArray(base, override) {
  if (!override) return base;
  const result = [];
  const strings = new Set();
  let otherKeys;
  for (const items of [base ?? [], override]) {
    for (const item of items) {
      // Most policies contain only strings. Keep those keys without copying them.
      const isString = typeof item === 'string';
      const seen = isString ? strings : (otherKeys ??= new Set());
      const key = isString ? item : JSON.stringify(item);
      if (seen.has(key)) continue;
      seen.add(key);
      result.push(item);
    }
  }
  return result;
}

function rejectLaunchSettings(value) {
  for (const field of ['resources', 'supervision', 'execution', 'launch']) {
    if (field in value) throw new Error(`Move ${field} from sandbox.json to launch.json`);
  }
}

function parseSandboxConfig(value, onUnknownField) {
  requireSandboxObject(value, 'sandbox config');
  rejectLaunchSettings(value);

  const config = {};

  if (value.shell !== undefined) {
    requireSandboxObject(value.shell, 'shell');
    if (
      value.shell.readAccess !== undefined &&
      value.shell.readAccess !== 'host' &&
      value.shell.readAccess !== 'policy'
    ) {
      throw new Error('shell.readAccess must be host or policy');
    }
    const { readAccess } = value.shell;
    config.shell = readAccess === undefined ? {} : { readAccess };
  }

  if (value.network !== undefined) {
    requireSandboxObject(value.network, 'network');
    validateBooleanFields(
      value.network,
      ['allowNetwork', 'allowLocalBinding', 'allowAllUnixSockets'],
      'network.',
    );
    validateStringArrayFields(
      value.network,
      ['allowUnixSockets', 'allowedDomains', 'deniedDomains'],
      'network.',
    );
    config.network = {};
    if (value.network.allowNetwork !== undefined) {
      config.network.allowNetwork = value.network.allowNetwork;
    }
    if (value.network.allowLocalBinding !== undefined) {
      config.network.allowLocalBinding = value.network.allowLocalBinding;
    }
    if (value.network.allowAllUnixSockets !== undefined) {
      config.network.allowAllUnixSockets = value.network.allowAllUnixSockets;
    }
    if (value.network.allowUnixSockets !== undefined) {
      config.network.allowUnixSockets = [...value.network.allowUnixSockets];
    }
    if (value.network.allowedDomains !== undefined) {
      config.network.allowedDomains = [...value.network.allowedDomains];
    }
    if (value.network.deniedDomains !== undefined) {
      config.network.deniedDomains = [...value.network.deniedDomains];
    }
  }

  if (value.filesystem !== undefined) {
    requireSandboxObject(value.filesystem, 'filesystem');
    validateStringArrayFields(
      value.filesystem,
      ['denyRead', 'denyReadAlways', 'allowRead', 'allowWrite', 'denyWrite', 'denyWriteAlways'],
      'filesystem.',
    );
    config.filesystem = {};
    if (value.filesystem.denyRead !== undefined) {
      config.filesystem.denyRead = [...value.filesystem.denyRead];
    }
    if (value.filesystem.denyReadAlways !== undefined) {
      config.filesystem.denyReadAlways = [...value.filesystem.denyReadAlways];
    }
    if (value.filesystem.allowRead !== undefined) {
      config.filesystem.allowRead = [...value.filesystem.allowRead];
    }
    if (value.filesystem.allowWrite !== undefined) {
      config.filesystem.allowWrite = [...value.filesystem.allowWrite];
    }
    if (value.filesystem.denyWrite !== undefined) {
      config.filesystem.denyWrite = [...value.filesystem.denyWrite];
    }
    if (value.filesystem.denyWriteAlways !== undefined) {
      config.filesystem.denyWriteAlways = [...value.filesystem.denyWriteAlways];
    }
  }

  if (value.linux !== undefined) {
    requireSandboxObject(value.linux, 'linux');
    const { shields } = value.linux;
    config.linux = shields === undefined ? {} : { shields: validateShields('linux', shields) };
  }
  if (value.macos !== undefined) {
    requireSandboxObject(value.macos, 'macos');
    validateBooleanFields(value.macos, ['allowTrustd', 'allowAppleEvents', 'allowPty'], 'macos.');
    validateStringArrayFields(value.macos, ['allowMachLookup'], 'macos.');
    config.macos = {};
    if (value.macos.shields !== undefined) {
      config.macos.shields = validateShields('macos', value.macos.shields);
    }
    if (value.macos.allowTrustd !== undefined) {
      config.macos.allowTrustd = value.macos.allowTrustd;
    }
    if (value.macos.allowMachLookup !== undefined) {
      config.macos.allowMachLookup = [...value.macos.allowMachLookup];
    }
    if (value.macos.allowAppleEvents !== undefined) {
      config.macos.allowAppleEvents = value.macos.allowAppleEvents;
    }
    if (value.macos.allowPty !== undefined) {
      config.macos.allowPty = value.macos.allowPty;
    }
    if (value.macos.logTag !== undefined) {
      validateDarwinLogTag(value.macos.logTag);
      config.macos.logTag = value.macos.logTag;
    }
  }

  if (value.windows !== undefined) {
    requireSandboxObject(value.windows, 'windows');
    const { shields } = value.windows;
    if (
      value.windows.appContainerMode !== undefined &&
      value.windows.appContainerMode !== 'standard' &&
      value.windows.appContainerMode !== 'lpac'
    ) {
      throw new Error('windows.appContainerMode must be lpac or standard');
    }
    validateBooleanFields(value.windows, ['allowLoopback', 'allowAdditiveGrants'], 'windows.');
    config.windows = shields === undefined ? {} : { shields: validateShields('windows', shields) };
    if (value.windows.appContainerMode !== undefined) {
      config.windows.appContainerMode = value.windows.appContainerMode;
    }
    if (value.windows.allowLoopback !== undefined) {
      config.windows.allowLoopback = value.windows.allowLoopback;
    }
    if (value.windows.allowAdditiveGrants !== undefined) {
      config.windows.allowAdditiveGrants = value.windows.allowAdditiveGrants;
    }
  }

  if (onUnknownField) {
    for (const section of Object.keys(value)) {
      if (!Object.hasOwn(config, section)) {
        onUnknownField(section);
        continue;
      }
      for (const field of Object.keys(value[section])) {
        if (!Object.hasOwn(config[section], field)) onUnknownField(`${section}.${field}`);
      }
    }
  }
  return config;
}

function sandboxConfigWriteTarget(filePath) {
  try {
    return realpathSync.native(filePath);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  // Follow dangling links without normalizing away path components before lookup.
  for (let links = 0; lstatSync(filePath, { throwIfNoEntry: false })?.isSymbolicLink(); links++) {
    if (links === 40) throw new Error(`Too many symlinks resolving ${filePath}`);
    const target = readlinkSync(filePath);
    filePath = isAbsolute(target) ? target : `${dirname(filePath)}${sep}${target}`;
  }
  return filePath;
}

function writeSandboxConfigFile(filePath, config) {
  rejectLaunchSettings(config);
  const contents = JSON.stringify(config, null, 2) + '\n';
  mkdirSync(dirname(filePath), { recursive: true });
  const target = sandboxConfigWriteTarget(filePath);
  const stat = lstatSync(target, { throwIfNoEntry: false });
  if (stat && !stat.isFile())
    throw new Error(`Sandbox config target is not a regular file: ${target}`);

  const directory = realpathSync.native(dirname(target));
  const tempDir = mkdtempSync(join(directory, '.sandbox-'));
  const tempPath = join(tempDir, 'sandbox.json');
  try {
    // The umask applies to new config files, but must not block staging.
    chmodSync(tempDir, 0o700);
    writeFileSync(tempPath, contents, { mode: stat ? 0o600 : 0o666 });
    if (stat) chmodSync(tempPath, stat.mode & 0o7777);
    renameSync(tempPath, target);
  } catch (error) {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch (cleanupError) {
      throw new AggregateError(
        [error, cleanupError],
        `Sandbox config write failed for "${filePath}": ${error.message}; could not remove "${tempDir}": ${cleanupError.message}`,
        { cause: error },
      );
    }
    throw error;
  }
  rmSync(tempDir, { recursive: true, force: true });
}

function sandboxPlatform(platform = process.platform) {
  switch (platform) {
    case 'darwin':
      return 'macos';
    case 'win32':
      return 'windows';
    case 'linux':
    case 'macos':
    case 'windows':
      return platform;
    default:
      throw new TypeError(`Unknown sandbox platform: ${platform}`);
  }
}

function sandboxShields(config, platform) {
  const os = sandboxPlatform(platform);
  return resolveShields(os, config[os]?.shields);
}

function deepMergeSandboxConfig(base, overrides) {
  rejectLaunchSettings(base);
  if (!overrides) return { ...base };
  rejectLaunchSettings(overrides);

  const shell = overrides.shell;
  const network = overrides.network;
  const filesystem = overrides.filesystem;
  const linux = overrides.linux;
  const macos = overrides.macos;
  const windows = overrides.windows;

  const result = {
    network: {
      allowNetwork: network?.allowNetwork ?? base.network?.allowNetwork ?? false,
      allowLocalBinding: network?.allowLocalBinding ?? base.network?.allowLocalBinding ?? false,
      allowAllUnixSockets:
        network?.allowAllUnixSockets ?? base.network?.allowAllUnixSockets ?? false,
      allowUnixSockets: mergeArray(base.network?.allowUnixSockets, network?.allowUnixSockets),
      allowedDomains: mergeArray(base.network?.allowedDomains, network?.allowedDomains),
      deniedDomains: mergeArray(base.network?.deniedDomains, network?.deniedDomains),
    },
    filesystem: {
      denyRead: mergeArray(base.filesystem?.denyRead, filesystem?.denyRead),
      denyReadAlways: mergeArray(base.filesystem?.denyReadAlways, filesystem?.denyReadAlways),
      allowRead: mergeArray(base.filesystem?.allowRead, filesystem?.allowRead),
      allowWrite: mergeArray(base.filesystem?.allowWrite, filesystem?.allowWrite),
      denyWrite: mergeArray(base.filesystem?.denyWrite, filesystem?.denyWrite),
      denyWriteAlways: mergeArray(base.filesystem?.denyWriteAlways, filesystem?.denyWriteAlways),
    },
  };

  if (base.shell !== undefined || shell !== undefined) {
    result.shell = {
      readAccess: shell?.readAccess ?? base.shell?.readAccess ?? 'host',
    };
  }

  if (base.linux !== undefined || linux !== undefined) {
    result.linux = {
      shields: resolveShields('linux', linux?.shields ?? base.linux?.shields),
    };
  }
  if (base.macos !== undefined || macos !== undefined) {
    result.macos = {
      allowTrustd: macos?.allowTrustd ?? base.macos?.allowTrustd ?? false,
      allowMachLookup: mergeArray(base.macos?.allowMachLookup ?? [], macos?.allowMachLookup),
      allowAppleEvents: macos?.allowAppleEvents ?? base.macos?.allowAppleEvents ?? false,
      allowPty: macos?.allowPty ?? base.macos?.allowPty ?? false,
    };
    const shields = macos?.shields ?? base.macos?.shields;
    if (shields !== undefined) result.macos.shields = validateShields('macos', shields);
    const logTag = macos?.logTag ?? base.macos?.logTag;
    if (logTag !== undefined) {
      result.macos.logTag = logTag;
    }
  }

  if (base.windows !== undefined || windows !== undefined) {
    result.windows = {
      shields: resolveShields('windows', windows?.shields ?? base.windows?.shields),
      appContainerMode: windows?.appContainerMode ?? base.windows?.appContainerMode ?? 'standard',
      allowLoopback: windows?.allowLoopback ?? base.windows?.allowLoopback ?? false,
    };
    const allowAdditiveGrants = windows?.allowAdditiveGrants ?? base.windows?.allowAdditiveGrants;
    if (allowAdditiveGrants !== undefined) {
      result.windows.allowAdditiveGrants = allowAdditiveGrants;
    }
  }

  return result;
}

function normalizePathForComparison(filePath) {
  const normalized = normalizePathSeparators(filePath);
  return process.platform === 'win32' ? normalized.toLowerCase() : normalized;
}

function resolveSelectorForMatch(pattern, baseDirectory) {
  const { raw, isGlob } = selectorParts(pattern);
  return {
    canonical: isGlob
      ? canonicalizeGlobPattern(raw, baseDirectory)
      : canonicalizePath(raw, baseDirectory),
    isGlob,
  };
}

function matchesPathPattern(filePath, patterns, baseDirectory = process.cwd()) {
  if (!Array.isArray(patterns) || patterns.length === 0) return false;
  const abs = normalizePathForComparison(canonicalizePath(filePath, baseDirectory));
  return patterns.some((pattern) =>
    matchesResolvedPath(abs, resolveSelectorForMatch(pattern, baseDirectory)),
  );
}

function matchesResolvedPath(abs, { canonical, isGlob }) {
  const absPattern = normalizePathForComparison(canonical);
  if (!isGlob) {
    const sepChar = absPattern.endsWith('/') ? '' : '/';
    return abs === absPattern || abs.startsWith(absPattern + sepChar);
  }

  const matcher = globToRegExp(absPattern);
  for (let candidate = abs; ;) {
    if (matcher.test(candidate)) return true;
    const parent = normalizePathSeparators(dirname(candidate));
    if (parent === candidate) return false;
    candidate = process.platform === 'win32' ? parent.toLowerCase() : parent;
  }
}

// Relative write denies apply at the policy base and every effective write root.
function matchesWriteDenyPattern(
  filePath,
  patterns,
  baseDirectory = process.cwd(),
  writeRoots = [],
) {
  return matchesPathPattern(
    filePath,
    resolveWriteDenyPatterns(patterns, baseDirectory, writeRoots),
    baseDirectory,
  );
}

function matchPathSpecificity(filePath, patterns, baseDirectory = process.cwd()) {
  if (!Array.isArray(patterns) || patterns.length === 0) return -1;
  const abs = normalizePathForComparison(canonicalizePath(filePath, baseDirectory));
  let best = -1;
  for (const pattern of patterns) {
    const selector = resolveSelectorForMatch(pattern, baseDirectory);
    if (matchesResolvedPath(abs, selector)) {
      best = Math.max(best, selector.canonical.length);
    }
  }
  return best;
}

function globBase(absPattern) {
  const wildcard = absPattern.search(/[*?[\]]/);
  if (wildcard === -1) return absPattern;
  const prefix = absPattern.slice(0, wildcard);
  const slash = prefix.lastIndexOf('/');
  if (slash === -1) return '.';
  if (slash === 0) return '/';
  if (slash === 2 && /^[a-zA-Z]:\//.test(prefix)) return prefix.slice(0, 3);
  return prefix.slice(0, slash);
}

function pathUnderNormalized(filePath, dir) {
  const cleanDir = dir === '/' || /^[a-zA-Z]:\/$/.test(dir) ? dir : dir.replace(/\/+$/, '');
  const cleanFile =
    filePath === '/' || /^[a-zA-Z]:\/$/.test(filePath) ? filePath : filePath.replace(/\/+$/, '');
  if (cleanFile === cleanDir) return true;
  const prefix = cleanDir.endsWith('/') ? cleanDir : `${cleanDir}/`;
  return cleanFile.startsWith(prefix);
}

function selectorCarvesOutDeny(allow, deny) {
  const allowAbs = normalizePathForComparison(allow.canonical);
  if (!allow.isGlob) return matchesResolvedPath(allowAbs, deny);
  const denyAbs = normalizePathForComparison(deny.canonical);
  const allowBase = globBase(allowAbs);
  if (!deny.isGlob) {
    return pathUnderNormalized(allowBase, denyAbs);
  }
  const denyBase = globBase(denyAbs);
  if (allowBase !== denyBase) {
    return pathUnderNormalized(allowBase, denyBase);
  }
  return (
    (!allowAbs.includes('**', allowBase.length) && denyAbs.includes('**', denyBase.length)) ||
    Buffer.byteLength(allowAbs) >= Buffer.byteLength(denyAbs)
  );
}

// Access checks stop at the first uncovered denial. Grant suggestions need all
// of them, but must use the same matching and precedence rules.
function* uncoveredDenials(filePath, allowPatterns, denyPatterns, baseDirectory) {
  if (!denyPatterns.length) return;
  const abs = normalizePathForComparison(canonicalizePath(filePath, baseDirectory));
  // Resolve each allow at most once per check. Only matches can carve out a denial.
  const matchingAllows = [];
  let nextAllow = 0;
  for (const pattern of denyPatterns) {
    const deny = resolveSelectorForMatch(pattern, baseDirectory);
    if (!matchesResolvedPath(abs, deny)) continue;
    if (matchingAllows.some((allow) => selectorCarvesOutDeny(allow, deny))) continue;
    let covered = false;
    while (nextAllow < allowPatterns.length) {
      const allow = resolveSelectorForMatch(allowPatterns[nextAllow++], baseDirectory);
      if (!matchesResolvedPath(abs, allow)) continue;
      matchingAllows.push(allow);
      if (selectorCarvesOutDeny(allow, deny)) {
        covered = true;
        break;
      }
    }
    if (!covered) yield deny;
  }
}

function scopedGlobCarveout(filePath, scope, deny, baseDirectory) {
  if (process.platform === 'win32' || !deny.isGlob) return null;

  const scopeCanonical = canonicalizePath(scope, baseDirectory);
  const denyBase = globBase(deny.canonical);
  let candidate = null;
  if (pathUnderNormalized(denyBase, scopeCanonical)) {
    candidate = deny.canonical;
  } else if (pathUnderNormalized(scopeCanonical, denyBase)) {
    const scopeNorm = scopeCanonical.replace(/\/+$/, '');
    const suffix = deny.canonical.slice(denyBase === '/' ? 1 : denyBase.length + 1);
    if (suffix.startsWith('**/')) {
      candidate = `${scopeNorm}/${suffix}`;
    }
  }
  if (!candidate) return null;
  const allow = resolveSelectorForMatch(candidate, baseDirectory);
  const abs = normalizePathForComparison(canonicalizePath(filePath, baseDirectory));
  return matchesResolvedPath(abs, allow) && selectorCarvesOutDeny(allow, deny) ? candidate : null;
}

function isPathReadAllowed(filePath, allowRead, denyRead, baseDirectory = process.cwd(), options) {
  const allowPatterns = Array.isArray(allowRead) ? allowRead : [];
  const denyPatterns = Array.isArray(denyRead) ? denyRead : [];
  if (
    options &&
    options.requireAllowMatch &&
    !matchesPathPattern(filePath, allowPatterns, baseDirectory)
  ) {
    return false;
  }
  return uncoveredDenials(filePath, allowPatterns, denyPatterns, baseDirectory).next().done;
}

function isPathWriteAllowed(filePath, allowWrite, denyWrite, baseDirectory = process.cwd()) {
  return evaluateWriteAccess(filePath, { allowWrite, denyWrite }, { baseDirectory }) === 'allow';
}

function shouldPromptForWrite(filePath, allowWrite, denyWrite, baseDirectory = process.cwd()) {
  return !isPathWriteAllowed(filePath, allowWrite, denyWrite, baseDirectory);
}

function writeGrantScopesFor(
  filePath,
  allowWrite,
  denyWrite,
  baseDirectory = process.cwd(),
  scope = sessionScopeFor(filePath, baseDirectory),
) {
  return grantScopesFor('write', filePath, allowWrite, denyWrite, baseDirectory, scope);
}

function readGrantScopesFor(
  filePath,
  allowRead,
  denyRead,
  baseDirectory = process.cwd(),
  scope = sessionScopeFor(filePath, baseDirectory),
) {
  return grantScopesFor('read', filePath, allowRead, denyRead, baseDirectory, scope);
}

function grantScopesFor(operation, filePath, allow, deny, baseDirectory, scope) {
  if (scope === filePath) return [filePath];
  const existing = Array.isArray(allow) ? allow : [];
  const patterns = Array.isArray(deny) ? deny : [];
  const withScope = [...existing, scope];
  const resolved =
    operation === 'write'
      ? resolveWriteDenyPatterns(patterns, baseDirectory, withScope, { anchorRootName: false })
      : patterns;
  const carveouts = new Set();
  for (const denial of uncoveredDenials(filePath, withScope, resolved, baseDirectory)) {
    const carveout = scopedGlobCarveout(filePath, scope, denial, baseDirectory);
    if (!carveout) return [filePath];
    carveouts.add(carveout);
  }
  if (!carveouts.size) {
    return matchesPathPattern(filePath, withScope, baseDirectory) ? [scope] : [filePath];
  }
  // Recheck the proposed grants without the broader scope. Write roots may
  // change which relative deny selectors apply.
  const proposed = [...existing, ...carveouts];
  const allowed =
    operation === 'write'
      ? isPathWriteAllowed(filePath, proposed, patterns, baseDirectory)
      : isPathReadAllowed(filePath, proposed, patterns, baseDirectory, { requireAllowMatch: true });
  return allowed ? [...carveouts] : [filePath];
}

function evaluateReadAccess(filePath, filesystem = {}, options) {
  const baseDirectory = options?.baseDirectory;
  const allowReadOverrides = Array.isArray(options?.allowReadOverrides)
    ? options.allowReadOverrides
    : [];
  const requireAllowMatch = options?.requireAllowMatch ?? false;

  if (
    filesystem.denyReadAlways &&
    matchesPathPattern(filePath, filesystem.denyReadAlways, baseDirectory)
  ) {
    return 'deny';
  }

  const effectiveAllowRead =
    allowReadOverrides.length > 0
      ? mergeArray(filesystem.allowRead ?? [], allowReadOverrides)
      : (filesystem.allowRead ?? []);

  if (
    isPathReadAllowed(filePath, effectiveAllowRead, filesystem.denyRead ?? [], baseDirectory, {
      requireAllowMatch,
    })
  ) {
    return 'allow';
  }

  return 'ask';
}

function evaluateWriteAccess(filePath, filesystem = {}, options) {
  const { baseDirectory = process.cwd() } = options ?? {};
  const allowWriteOverrides = Array.isArray(options?.allowWriteOverrides)
    ? options.allowWriteOverrides
    : [];

  const effectiveAllowWrite =
    allowWriteOverrides.length > 0
      ? mergeArray(filesystem.allowWrite ?? [], allowWriteOverrides)
      : (filesystem.allowWrite ?? []);

  const anchors = {};
  if (
    filesystem.denyWriteAlways &&
    matchesPathPattern(
      filePath,
      resolveWriteDenyPatterns(filesystem.denyWriteAlways, baseDirectory, effectiveAllowWrite, {
        anchors,
      }),
      baseDirectory,
    )
  ) {
    return 'deny';
  }

  if (!matchesPathPattern(filePath, effectiveAllowWrite, baseDirectory)) return 'ask';

  const resolvedDeny = resolveWriteDenyPatterns(
    filesystem.denyWrite,
    baseDirectory,
    effectiveAllowWrite,
    {
      anchorRootName: false,
      anchors,
    },
  );
  return uncoveredDenials(filePath, effectiveAllowWrite, resolvedDeny, baseDirectory).next().done
    ? 'allow'
    : 'ask';
}

function isDomainAllowed(domain, network = {}, allowedDomainsOverrides) {
  return evaluateDomainAccess(domain, network, { allowedDomainsOverrides }) === 'allow';
}

function evaluateDomainAccess(domain, network = {}, options) {
  if (network.allowNetwork) return 'allow';
  const overrides = options?.allowedDomainsOverrides;
  const normalized = canonicalizeHost(domain);
  const matches = (pattern) => matchesCanonicalDomain(normalized, pattern);
  if (network.deniedDomains?.some(matches)) return 'deny';
  if (network.allowedDomains?.some(matches)) return 'allow';
  if (Array.isArray(overrides) && overrides.some(matches)) return 'allow';
  return 'ask';
}

function isPathLike(value) {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  return (
    trimmed === '~' || trimmed.startsWith('.') || trimmed.includes('/') || trimmed.includes('\\')
  );
}

function normalizeBlockedPath(filePath, cwd = process.cwd()) {
  const nativePath =
    process.platform === 'win32' && /^\/[a-zA-Z](?:\/|$)/.test(filePath)
      ? `${filePath[1]}:${filePath.slice(2)}`
      : filePath;
  return canonicalizePath(isAbsolute(nativePath) ? nativePath : join(cwd, nativePath), cwd);
}

function normalizePathMatch(value, cwd) {
  return isPathLike(value) ? normalizeBlockedPath(value, cwd) : null;
}

function extractDomainsFromCommand(command) {
  if (typeof command !== 'string') return [];
  const domains = new Set();
  const urlRegex = /https?:\/\/([^\s/:?#'"]+)(?::\d+)?(?=[/?#'"\s]|$)/gi;
  for (const match of command.matchAll(urlRegex)) domains.add(match[1].toLowerCase());
  return [...domains];
}

function* candidatePaths(command) {
  if (typeof command !== 'string') return;
  for (const [rawToken] of command.matchAll(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g)) {
    const token = rawToken.replace(/^["']|["']$/g, '');
    const clean = token.replace(/^[<>&|;]+|[<>&|;]+$/g, '');
    if (
      clean.length > 0 &&
      !clean.startsWith('-') &&
      (clean.startsWith('/') ||
        clean.startsWith('./') ||
        clean.startsWith('../') ||
        clean.startsWith('~/') ||
        clean.startsWith('\\\\') ||
        clean.startsWith('~\\') ||
        clean.startsWith('.\\') ||
        clean.startsWith('..\\') ||
        /^[a-zA-Z]:[\\/]/.test(clean))
    ) {
      yield clean;
    }
  }
}

function extractCandidatePaths(command) {
  return [...new Set(candidatePaths(command))];
}

// Cocoa's fileWriteNoPermission error names the absolute path in UserInfo,
// separately from the localized message and the percent-encoded file URL.
function cocoaWriteDeniedPath(output, cwd) {
  const match = output.match(
    /\bDomain=NSCocoaErrorDomain Code=513\b[^{}\r\n]*(?:\r?\n[ \t]*)?UserInfo=\{\s*NSFilePath=(\/[^,{}\r\n]+)(?=,\s*\w+=|\})/,
  );
  if (!match) return null;
  const path = normalizeBlockedPath(match[1], cwd);
  return /[*?[\]\uFFFD]/.test(path) ? null : path;
}

function extractNativeDeniedPath(output, cwd = process.cwd()) {
  if (typeof output !== 'string') return null;
  if (output.includes('Domain=NSCocoaErrorDomain Code=513'))
    return cocoaWriteDeniedPath(output, cwd);
  const denial = String.raw`(?:Access is denied\.?|Operation not permitted|Permission denied)`;
  let match = output.match(new RegExp(String.raw`['"]([^'"\n]+)['"][^\r\n]{0,120}${denial}`, 'i'));
  if (match) return normalizePathMatch(match[1], cwd);

  // bash/sh and native Windows tools: line X: /path: Permission denied,
  // or cmd: C:\path: Access is denied.
  match = output.match(
    new RegExp(
      String.raw`(?:^|:\s+)((?:[a-zA-Z]:[\\/]|\\\\|/|\.{1,2}[\\/])[^:\r\n]*?):\s+${denial}$`,
      'im',
    ),
  );
  if (match) return normalizePathMatch(match[1], cwd);

  // ls/cat/cp: cannot open/access/stat '/path': Permission denied
  match = output.match(
    new RegExp(
      String.raw`^[a-zA-Z0-9_-]+: cannot (?:open|access|stat|create)(?: directory)? '?([^'\n]+?)'?(?: for (?:reading|writing))?: ${denial}$`,
      'im',
    ),
  );
  if (match) return normalizePathMatch(match[1], cwd);

  return null;
}

const nativeWriteTools = new Set(['mkdir', 'rm', 'rmdir', 'tee', 'touch', 'truncate', 'unlink']);
const nativeShellTools = new Set(['bash', 'dash', 'fish', 'ksh', 'sh', 'zsh']);
const nativeWriteSyscalls = new Set([
  'chmod',
  'chown',
  'copyfile',
  'link',
  'mkdir',
  'mkdtemp',
  'rename',
  'rmdir',
  'symlink',
  'truncate',
  'unlink',
  'utimes',
  'write',
]);

function commandRedirectsToPath(command, path, cwd) {
  if (typeof command !== 'string') return false;
  const redirects = command.matchAll(
    /(?:[0-9]*>>?|&>>?|>\|)\s*(?:'([^'\r\n]+)'|"([^"\r\n]+)"|\x60([^\x60\r\n]+)\x60|([^\s'"\x60;&|<>]+))/g,
  );
  for (const redirect of redirects) {
    const target = redirect[1] ?? redirect[2] ?? redirect[3] ?? redirect[4];
    if (target !== undefined && normalizeBlockedPath(target, cwd) === path) return true;
  }
  return false;
}

function extractNativeWriteDeniedPath(output, cwd = process.cwd(), command) {
  if (typeof output !== 'string') return null;
  const denial = String.raw`(?:Access is denied\.?|Operation not permitted|Permission denied)`;
  let match = output.match(
    new RegExp(
      String.raw`(?:[Uu]nable to create|failed to create(?: directory)?|cannot (?:create|touch|mkdir|remove|unlink|rename)|for writing)[^'"\x60\r\n]*['"\x60]([^'"\x60\r\n]+)['"\x60](?:[^\r\n]*\r?\n){0,3}[^\r\n]{0,120}${denial}`,
      'im',
    ),
  );
  if (match) return normalizePathMatch(match[1], cwd);

  match = output.match(
    new RegExp(
      String.raw`^[a-zA-Z0-9_-]+: cannot create(?: directory)? '?([^'\n]+?)'?(?: for writing)?: ${denial}$`,
      'im',
    ),
  );
  if (match) return normalizePathMatch(match[1], cwd);

  match = output.match(
    new RegExp(
      String.raw`^[a-zA-Z0-9_-]+: couldn't open temporary file ((?:[a-zA-Z]:[\\/]|\\\\|/)[^:\r\n]*?): ${denial}$`,
      'im',
    ),
  );
  if (match) return normalizePathMatch(match[1], cwd);

  match = output.match(
    new RegExp(
      String.raw`^([^\s:]+):\s+(?:line \d+:\s+)?((?:[a-zA-Z]:)?[^:\r\n]+?):\s+${denial}$`,
      'im',
    ),
  );
  if (match) {
    const tool = basename(match[1]);
    const path = normalizePathMatch(match[2], cwd);
    if (path && nativeWriteTools.has(tool)) return path;
    if (nativeShellTools.has(tool)) {
      const target = normalizeBlockedPath(match[2], cwd);
      if (commandRedirectsToPath(command, target, cwd)) return target;
    }
  }

  match = output.match(
    new RegExp(
      String.raw`(?:EPERM|EACCES):\s*(?:operation not permitted|permission denied),\s*([a-z]+)\s+['"\x60]([^'"\x60\r\n]+)['"\x60]`,
      'i',
    ),
  );
  if (match && nativeWriteSyscalls.has(match[1].toLowerCase())) {
    return normalizePathMatch(match[2], cwd);
  }

  return cocoaWriteDeniedPath(output, cwd);
}

function extractMonitorBlockedPath(trapOutput, cwd = process.cwd(), operation) {
  return monitorBlockedPath(trapOutput, cwd, operation).path;
}

function monitorBlockedPath(output, cwd, operation) {
  let failed = false;
  for (const trap of monitorEvents(output)) {
    if (trap.kind === 'failure') failed = true;
    if (
      isFilesystemDenial(trap) &&
      !isQuestion(trap) &&
      trap.pathBytes === undefined &&
      (!operation || trap.operation === operation)
    ) {
      return { path: normalizeBlockedPath(trap.path, cwd), failed };
    }
  }
  return { path: null, failed };
}

function extractDeniedPath(output, options) {
  if (typeof output !== 'string') return null;
  const cwd = typeof options?.cwd === 'string' ? options.cwd : process.cwd();
  const command = typeof options?.command === 'string' ? options.command : undefined;
  // 1. Structured traps
  const { path, failed } = monitorBlockedPath(output, cwd);
  if (path) return path;

  // 2. Native shell/tool error messages
  const nativeMatch = extractNativeDeniedPath(output, cwd);
  if (nativeMatch) return nativeMatch;

  // 3. A monitor failure without a reported path can still identify a command candidate.
  if (command && failed) {
    for (const candidate of candidatePaths(command)) {
      return normalizeBlockedPath(candidate, cwd);
    }
  }

  return null;
}

const { randomBytes: randomSeatbeltBytes } = require('node:crypto');
const { execFile: execSeatbeltLogFile } = require('node:child_process');

function sanitizeDarwinLogTagSegment(value) {
  if (typeof value !== 'string') return '';
  return value.replace(/["\\\u0000-\u001f\u007f]+/g, '-').replace(/^-+|-+$/g, '');
}

function createDarwinLogTag(prefix = 'landstrip', baseTag) {
  const cleanBase = sanitizeDarwinLogTagSegment(baseTag);
  const cleanPrefix = sanitizeDarwinLogTagSegment(prefix) || 'landstrip';
  const head = (cleanBase || cleanPrefix).slice(0, 64);
  const tag = `${head}-${randomSeatbeltBytes(6).toString('hex')}`;
  validateDarwinLogTag(tag);
  return tag;
}

function stripTrailingSeatbeltTag(target, logTag) {
  let value = target.trim();
  if (logTag) {
    for (const suffix of [` (${logTag})`, ` [${logTag}]`, ` ${logTag}`]) {
      if (value.endsWith(suffix)) {
        value = value.slice(0, -suffix.length).trim();
        break;
      }
    }
  }
  return value.replace(/^['"]|['"]$/g, '');
}

function* diagnosticLines(output) {
  let start = 0;
  while (start < output.length) {
    const end = output.indexOf('\n', start);
    if (end < 0) {
      yield output.slice(start);
      return;
    }
    yield output.slice(start, output[end - 1] === '\r' ? end - 1 : end);
    start = end + 1;
  }
}

function* extractSeatbeltMessages(logOutput) {
  const trimmed = logOutput.trim();
  if (trimmed.startsWith('[')) {
    let entries;
    try {
      entries = JSON.parse(trimmed);
    } catch {
      // Fall through to line-by-line parsing.
    }
    if (Array.isArray(entries)) {
      for (const entry of entries) {
        if (isRecord(entry) && typeof entry.eventMessage === 'string') yield entry.eventMessage;
      }
      return;
    }
  }
  for (const line of diagnosticLines(trimmed)) {
    const candidate = line.trim();
    if (!candidate) continue;
    if (candidate.startsWith('{') && candidate.endsWith('}')) {
      let parsed;
      try {
        parsed = JSON.parse(candidate);
      } catch {
        // Keep non-JSON diagnostics as plain text.
      }
      if (isRecord(parsed) && typeof parsed.eventMessage === 'string') {
        yield parsed.eventMessage;
        continue;
      }
    }
    yield line;
  }
}

function parseSeatbeltDenials(logOutput, options) {
  if (typeof logOutput !== 'string' || logOutput.length === 0) return [];
  const cwd = typeof options?.cwd === 'string' ? options.cwd : process.cwd();
  const logTag =
    typeof options?.logTag === 'string' && options.logTag.length > 0 ? options.logTag : undefined;
  const results = [];
  const seen = new Set();

  for (const message of extractSeatbeltMessages(logOutput)) {
    if (logTag && !message.includes(logTag)) continue;
    for (const line of diagnosticLines(message)) {
      const match = line.match(/\bdeny(?:\([^)]*\))?\s+([a-z0-9*-]+)(?:\s+([^\r\n]+))?/i);
      if (!match) continue;
      const action = match[1].toLowerCase();
      const rawTarget = match[2] ? stripTrailingSeatbeltTag(match[2], logTag) : '';

      if (action.startsWith('file-write')) {
        if (!rawTarget || (!rawTarget.startsWith('/') && !rawTarget.startsWith('.'))) continue;
        const path = normalizeBlockedPath(rawTarget, cwd);
        const key = `filesystem:write:${path}`;
        if (!seen.has(key)) {
          seen.add(key);
          results.push({ kind: 'filesystem', operation: 'write', path, action });
        }
        continue;
      }

      if (action.startsWith('file-read')) {
        if (!rawTarget || (!rawTarget.startsWith('/') && !rawTarget.startsWith('.'))) continue;
        const path = normalizeBlockedPath(rawTarget, cwd);
        const key = `filesystem:read:${path}`;
        if (!seen.has(key)) {
          seen.add(key);
          results.push({ kind: 'filesystem', operation: 'read', path, action });
        }
        continue;
      }

      if (action.startsWith('mach-lookup')) {
        if (!rawTarget) continue;
        const key = `mach:${rawTarget}`;
        if (!seen.has(key)) {
          seen.add(key);
          results.push({ kind: 'mach', service: rawTarget, action });
        }
        continue;
      }

      if (action.startsWith('network')) {
        const target = rawTarget || action;
        const key = `network:${target}`;
        if (!seen.has(key)) {
          seen.add(key);
          results.push({ kind: 'network', target, action });
        }
      }
    }
  }

  return results;
}

async function querySeatbeltDenials(logTag, options) {
  validateDarwinLogTag(logTag);
  const cwd = typeof options?.cwd === 'string' ? options.cwd : process.cwd();
  const lastSeconds =
    typeof options?.lastSeconds === 'number' && Number.isFinite(options.lastSeconds)
      ? Math.max(1, Math.min(300, Math.ceil(options.lastSeconds)))
      : 30;
  const args = [
    'show',
    '--style',
    'json',
    '--no-pager',
    '--last',
    `${lastSeconds}s`,
    '--predicate',
    `eventMessage CONTAINS "${logTag}"`,
  ];
  const runLogShow =
    typeof options?.runLogShow === 'function'
      ? options.runLogShow
      : (logArgs) =>
          new Promise((resolve) => {
            if (process.platform !== 'darwin') {
              resolve('');
              return;
            }
            execSeatbeltLogFile(
              '/usr/bin/log',
              [...logArgs],
              { timeout: 3000, maxBuffer: 2 * 1024 * 1024, encoding: 'utf8' },
              (error, stdout) => {
                resolve(error ? '' : String(stdout ?? ''));
              },
            );
          });
  const output = await runLogShow(args);
  return parseSeatbeltDenials(output, { logTag, cwd });
}

// Seatbelt logs every denial, including startup probes such as
// /dev/dtracehelper or /dev/tty that processes tolerate, so only a denial
// named on a permission-error line of the command output explains a failure.
function findReportedSeatbeltDenial(denials, output, operation) {
  if (!Array.isArray(denials) || !denials.length || typeof output !== 'string') return undefined;
  const lines = [];
  const permissionError =
    /operation not permitted|permission denied|access is denied|\bE(?:PERM|ACCES)\b/i;
  for (const line of diagnosticLines(output)) {
    if (permissionError.test(line)) lines.push(line);
  }
  if (lines.length === 0) return undefined;
  return denials.find((denial) => {
    if (!isRecord(denial) || denial.kind !== 'filesystem') return false;
    if (operation !== undefined && denial.operation !== operation) return false;
    const name = basename(denial.path);
    if (!name) return false;
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const mention = new RegExp(`(?<![\\w.-])${escaped}(?![\\w/-]|\\.\\w)`);
    return lines.some((line) => mention.test(line));
  });
}

module.exports = {
  VarlinkDecoder,
  MonitorDecoder,
  MonitorPipe,
  createMonitorPair,
  isRecord,
  VarlinkError,
  parseCommandReply,
  parseProbeReply,
  probeHostReadiness,
  restrictedUserProxyPortRange,
  expandHomePath,
  expandPath,
  canonicalizePath,
  canonicalizeGlobPattern,
  normalizePathSeparators,
  globToRegExp,
  pathUnderDirectory,
  sessionAllows,
  sessionScopeFor,
  canonicalizeHost,
  domainMatchesPattern,
  domainMatchesAny,
  allowsAllDomains,
  decodeMonitorCall,
  parseMonitorFrame,
  parseMonitorEvents,
  monitorEvents,
  serializeMonitorEvent,
  isFilesystemDenial,
  isDenial,
  isQuestion,
  formatMonitorEvent,
  formatMonitorEvents,
  attachMonitor,
  resolveFilesystemPatterns,
  resolveFilesystemPolicy,
  buildLandstripPolicy,
  serializeLandstripPolicy,
  writeLandstripPolicyFile,
  mergeArray,
  parseSandboxConfig,
  parseLaunch,
  loadPluginLaunch,
  inspectPluginLaunch,
  writeSandboxConfigFile,
  sandboxPlatform,
  sandboxShieldChoices,
  sandboxShields,
  deepMergeSandboxConfig,

  normalizePathForComparison,
  matchesPathPattern,
  matchesWriteDenyPattern,
  matchPathSpecificity,
  isPathReadAllowed,
  isPathWriteAllowed,
  shouldPromptForWrite,
  writeGrantScopesFor,
  readGrantScopesFor,
  evaluateReadAccess,
  evaluateWriteAccess,
  isDomainAllowed,
  evaluateDomainAccess,

  normalizeBlockedPath,
  extractMonitorBlockedPath,
  extractDomainsFromCommand,
  extractCandidatePaths,
  extractNativeDeniedPath,
  extractNativeWriteDeniedPath,
  extractDeniedPath,
  createDarwinLogTag,
  parseSeatbeltDenials,
  querySeatbeltDenials,
  findReportedSeatbeltDenial,
};
