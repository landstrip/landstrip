# pi-landstrip

`pi-landstrip` runs each Pi shell command (`bash`, `!`, or `!!`) and each
subagent worker in a separate Landstrip sandbox. The primary agent's file tools
run on the host. The extension checks their paths against the policy before
execution. It does not install a daemon or require `landstrip serve`.

## Installation

Pi 0.82.0 or later and Node.js 22.19.0 or later are required.

```sh
pi install npm:pi-landstrip
```

Sandboxing is enabled by default. If the sandbox cannot start, the extension
refuses to run the command. Starting Pi with `--no-sandbox` or setting `enabled`
to `false` lets commands run without Landstrip.

## Commands

- `/landstrip-sandbox` shows sandbox status and policy. Use the Overview tab or
  append `on` or `off` to enable or disable sandboxing.
- `/landstrip-sandbox policy` opens the read-only policy inspector.
- `/landstrip-subagents` opens the agent and task panes.
- `/landstrip-subagents agents` lists agents. Append `@name` to switch the
  primary agent. `Ctrl+Shift+A` cycles primary agents while idle.
- `/landstrip-subagents settings` opens the subagent concurrency settings.
- `/landstrip-subagents tasks` or `Ctrl+Shift+T` opens the task list.
- `/landstrip-subagents tasks <id>` opens the task log. Use a task ID or a
  unique prefix. Insert `cancel` before the ID to stop the task or `delete` to
  remove its session and any worktree after it stops.

### Status line

In `@build 3BG LDSP:0D:2W`, `build` is the primary agent, three background tasks
are queued or running, and the policy lists no allowed domains and two writable
paths. The counts exclude session grants. `BG` disappears when no background
tasks are active.

- `*D`: the proxy allows all domains except explicit denials.
- `OPEN`: direct network access is unrestricted.
- `BLOCK`: Windows AppContainer blocks network access, including the proxy.
- `LDSP:OFF`: sandboxing is disabled.

## Sandbox configuration

The extension merges the following files in order. Later files extend lists and
replace scalar values such as strings and booleans.

1. Bundled [`sandbox.json`](sandbox.json)
2. `~/.pi/agent/sandbox.json`
3. `.pi/sandbox.json` in trusted projects

A worker in a detached worktree uses the parent project's `.pi/sandbox.json` for
policy and saved project approvals. The file need not be committed. Relative
paths such as `.` resolve from the worker's own working directory.

In the policy inspector, use Up and Down to select a group and Enter to view
each rule and its source. Press `/` to filter all rules by type, value, or
origin. Enter applies the filter. Page Up and Page Down scroll the results. Esc
clears the filter or returns to the group list.

### Filesystem access

On Linux and macOS, `shell.readAccess` defaults to `"host"`. Shell commands and
primary file tools ignore ordinary `denyRead` rules in this mode, but
`denyReadAlways` still applies. Workers and Windows shell commands use
policy-based reads. To apply ordinary read rules to shell commands and primary
file tools on Linux or macOS, set:

```json
{ "shell": { "readAccess": "policy" } }
```

`denyWriteAlways` blocks writes without prompting. A tool approval cannot
override a rule that forbids access.

### Network access

Direct network access is blocked by default. The HTTP proxy checks
`network.deniedDomains` before `network.allowedDomains`. Pi can prompt for an
unlisted domain. In Windows AppContainer mode, the proxy requires
`windows.allowLoopback: true`. This setting also grants access to other local
loopback services.

### Shields

The bundled `sandbox.json` selects `linux.shield: "container"` and
`windows.shield: "appcontainer"`. Rename `linux.backend` to `linux.shield` in
existing overrides. To use `machine`, check `/dev/kvm` access with
`landstrip doctor machine`. macOS always uses `container`. Use
`linux.shield: "container,machine"` to confine VM setup, or
`"machine,container"` to activate container restrictions after loading the
guest. Both apply before the guest starts.

On Windows, `restricted-user` requires installation and explicit acceptance of
additive grants with `windows.allowAdditiveGrants: true`. Installing it does not
switch the selected shield.

See [landstrip(1)](../landstrip/man/man1/landstrip.1) for policy rules and
platform limits.

## Permission requests

On Linux, Pi can ask for permission through a per-run monitor and resume the
command without restarting it. On macOS and Windows, Pi can instead offer to
rerun a failed shell command after a filesystem denial. **A retry repeats the
entire command**, including any steps that already succeeded. This also applies
to background commands. Pi checks primary file tools and proxy requests
separately.

Use Up and Down to preview the choices. If a grant covers more than the
requested path, **Grants** shows the directory or pattern it covers. Page Up and
Page Down scroll long requests. Enter selects a choice; Esc denies access.

- **Allow once** applies to one primary tool call or the current sandbox run.
- **Allow for this session** lasts until the session ends.
- Persistent approvals require separate confirmation. Pi saves the rule in the
  user or trusted project `sandbox.json` file.

## Subagents

Pi reads `~/.pi/agent/landstrip.json` first, then `.pi/landstrip.json` in
trusted projects. `maxSubagents` sets the concurrency limit from 0 to 16. The
default, `0`, disables the `task` tool. This example allows two concurrent
workers and grants task permission only for the built-in `scout` agent:

```json
{
  "maxSubagents": 2,
  "permission": { "task": { "*": "deny", "scout": "allow" } }
}
```

Agent definitions can override the model, prompt, mode, options, and
permissions. Pi evaluates catalog rules first, then agent rules. The last
matching rule wins. If no rule matches, Pi asks for permission.

In the Primary or Subagent tab, press `D` to inspect the selected agent without
activating or editing it. The view shows its model, source, full prompt, and
permissions in evaluation order. Scroll with Up, Down, Page Up, or Page Down.
Home and End jump to the beginning and end. Esc restores the selection and
filter.

### Task tools

`task` takes `description`, `prompt`, and `subagent_type`. Optional arguments:

- `model`: override the agent's model for this run with
  `provider/model[:level]`. Pi must know the model and have credentials for its
  provider.
- `background: true`: return immediately. Completion triggers a follow-up turn.
- `include_context: true`: include a bounded summary of the recent parent
  conversation in the worker's prompt.
- `worktree: true`: run in a separate Git worktree detached at `HEAD`. This does
  not replace the OS sandbox.
- `task_id`: resume a saved task with its saved model. Pi rechecks provider
  credentials. Do not specify `model` or `worktree` when resuming.
- `command`: record the originating command, if any.

The thinking level in `model` can be `off`, `minimal`, `low`, `medium`, `high`,
`xhigh`, or `max`. If omitted, Pi checks `modelThinkingLevels[provider/model]`,
then `defaultThinkingLevel` in `~/.pi/agent/settings.json`, then uses `medium`.

The `tasks` tool supports `list`, `inspect`, `steer`, and `cancel`.

### Task list and logs

In Tasks, press `/` to filter by description, agent, state, or task ID. Matches
update as you type. Press Enter to apply the filter and Enter again to open the
highlighted task. Esc returns from the log to the filtered list. Press Esc again
to clear the filter.

- Up and Down move between tasks. Page Up and Page Down move by a page. Home and
  End jump to the first and last matches.
- Space selects or deselects a task. Filtering deselects hidden tasks. `R`
  clears only matching finished tasks. Clear the filter before cancelling a
  parent if cancellation would affect a hidden task.
- `S` in Tasks or Enter in an active task log sends a message to the worker.

In Log, press `/` to search the full transcript, including tool output hidden
from the preview. Matches update as you type. Press Enter, then `n` for the next
match or `Shift+N` for the previous one. Searching pauses automatic scrolling.
Esc restores the previous view and follow setting. After applying a search,
press `F` to follow the latest output.

### Worker startup

Workers start with `--offline`. Install resources and refresh model catalogs in
the parent first. This flag does not block model requests. The worker still
needs network permission for the provider endpoint.

- Workers can read startup files covered only by bundled `denyRead` rules. If a
  user or project `denyRead` rule covers a startup file and no grant allows it,
  Pi asks before launch. Refusing access or matching `denyReadAlways` prevents
  startup.
- An external skill, prompt, or theme may require access to its directory as
  well as the file. A file grant does not cover its parent directory.
- On macOS, a worker cannot gain filesystem access after launch. In a trusted
  Rust project, Pi can ask before launching a worker with Bash to grant read
  access to the installed rustup toolchain and Cargo dependency caches. **Allow
  once** applies to that worker; **Allow for this session** also covers
  subsequent workers. **Keep blocked** starts the worker without the grant. The
  request excludes Cargo credentials and write access.

### Worker environment and authentication

Workers inherit only runtime paths, locale, certificate paths, and supported Pi
settings. The parent refreshes the selected provider's credentials and passes
them and any selected Bedrock, Vertex, or Azure settings over a private Unix
pipe, not in command arguments or the inherited environment. Configure tool
logins separately.

For workers using private authentication, Pi protects the parent's
authentication file and lock directory with `denyReadAlways`, `denyWrite`, and
`denyWriteAlways`. Windows does not support this private pipe or workers that
require it.

For Bedrock models named without an ARN, ambient AWS profiles require
`AWS_REGION` or `AWS_DEFAULT_REGION`. Custom credential-chain paths such as
`AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` are not supported. Grant
read access to any provider credential files the worker needs.

## Extension API

[`pi-landstrip/api`](api.ts) exports `createLandstrip(pi)`. On the returned
handle, `prepareProcess()` resolves to `undefined` if the runtime is not active.
Otherwise it returns a prepared process. Its `spawn()` method returns a
`ChildProcess`; RPC workers use pipes. Await `dispose()` on each prepared
process and dispose of the handle separately.

## Development

Bun is required. Run in the package directory:

```sh
npm ci && npm run all
npm run ci:fmt
```

## License

[Apache-2.0](LICENSE).
