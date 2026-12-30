# pi-landstrip

Landstrip manages process trees and resource limits for Pi shell commands
(`bash`, `!` and `!!`) and subagent workers. Pi selects a shield by default to
restrict file and network access. With a shield active, Pi also checks the
primary agent's file tools against the policy.

![Pi permission dialog in the Acme catalog demo](screenshot.png)

## Install the extension

Use Pi 0.82.0 or later and Node.js 22.19.0 or later.

```sh
pi install npm:pi-landstrip
```

Pi starts commands only after Landstrip setup succeeds. Landstrip enforces shell
timeouts and stops jobs when Pi exits. Background tasks stay attached to Pi to
stream output and request permissions.

To cancel a subagent, Pi sends an RPC abort and closes its input. Landstrip
stops the job if the worker does not exit.

On Linux, native and `container` RPC workers receive their environment through a
separate descriptor. The Landstrip launcher and job-control commands do not
inherit worker settings or proxy credentials.

## Check or change shields

Open `/sandbox`. **Overview** reports host support for the current selection.
Press **R** to refresh. Select shields with Left or Right and press Enter to
apply.

On Linux, `/sandbox shields machine container` selects both shields in that
order. `/sandbox shields none` disables shields; `/sandbox shields inherit`
clears the current scope's override. Changes apply to new commands and workers.
Restart running tasks to switch shields.

In `@build:0D:2W`, `build` is the primary agent. The sandbox has no configured
domains (`0D`) and two writable paths (`2W`). Session grants apply separately.
`3BG` means three background tasks are queued or running.

- `*D`: The proxy accepts all domains subject to `network.deniedDomains`.
- `OPEN`: Commands access the network directly.
- `BLOCK`: Windows AppContainer isolates commands from the network and proxy.
- `@build:OFF`: Shields are off. Resource limits still apply.

## Configure the policy

Later files replace shield selections and scalar values, and extend policy
lists:

1. Bundled [`sandbox.json`](sandbox.json)
2. User file: `~/.pi/agent/sandbox.json`
3. Trusted project file: `.pi/sandbox.json`

Pi ignores unknown fields but lists them and their source files in
`/sandbox doctor`. Invalid values for recognized fields stop execution.

In `/sandbox policy`, select a group with Up or Down and press Enter to trace
rules to their sources. Press `/` to filter by type, value, or source, then
Enter to apply. Page Up and Page Down scroll. Esc clears the filter or returns
to the group list.

### Choose shields

Set the host's `shields` list to `[]` for process tracking and resource limits
without shields. The defaults are `linux.shields: ["container"]`,
`macos.shields: ["seatbelt"]`, and `windows.shields: ["appcontainer"]`
(`standard` mode). See [Linux shields] for `machine` prerequisites and layering
order.

For `restricted-user`, follow the [Windows setup] and set `windows.shields` to
`["restricted-user"]`. Set `windows.allowAdditiveGrants` to `true` only if you
accept that grants add to the account's existing rights.

### Configure launches

In `/sandbox`, scroll to **Launch** in **Overview**. It shows each limit's
source (Global, Project, or both) and flags unsupported limits and invalid
files. Press **R** to reload.

Set limits for shell commands and subagents in `~/.pi/agent/launch.json` or a
trusted project's `.pi/launch.json`. Move any `resources` section out of
`sandbox.json` before running commands.

```json
{
  "supervision": { "timeoutMs": 30000, "graceMs": 1000 },
  "resources": { "memory": "2G", "cpu": 0.5, "pids": 64 }
}
```

Only the fields shown above are accepted. Pi uses the lower value for each
limit, including any tool timeout. Invalid settings stop the launch. Pi controls
ownership, working directory, transport and standard streams. See [launch
settings] for field values and [resource limits] for host support.

### Set filesystem access

On Linux and macOS, `shell.readAccess` defaults to `host` for shell commands and
primary file tools. `denyReadAlways` still applies. To enforce `denyRead` too,
set:

```json
{ "shell": { "readAccess": "policy" } }
```

Workers and Windows commands use policy-based reads. Pi enforces
`denyReadAlways` and `denyWriteAlways` automatically. Policy rules take
precedence over tool approvals.

For Cargo builds that need to download dependencies, use a project cache:

```sh
CARGO_HOME="$PWD/target/cargo-home" cargo build --locked
```

For crates.io, allow `index.crates.io` and `static.crates.io`. The shared
registry and Cargo credentials stay outside the worker's write grants.

If Apple's `make`, `cc`, or `otool` reports `xcrun_db-*` errors, prefer the
corresponding tool from the selected developer directory. If a trusted build
requires the wrappers, replace `/TEMP` below with the absolute path printed by
`realpath "$(getconf DARWIN_USER_TEMP_DIR)"` and merge these rules into the
project's `.pi/sandbox.json`:

```json
{
  "filesystem": {
    "denyWrite": ["/TEMP/xcrun_db-*"],
    "allowWrite": ["/TEMP/xcrun_db-????????", "/TEMP/xcrun_db"]
  }
}
```

This lets `xcrun` create a temporary file with an eight-character suffix and
replace the shared build cache without granting writes to the whole temporary
directory.

### Allow network access

By default, network access goes through the HTTP proxy. Add hosts to
`network.allowedDomains`; `network.deniedDomains` takes precedence. Pi can
prompt for new domains.

On macOS, the proxy resolves hostnames. Pi tells you and the agent when Seatbelt
blocks native lookups, including `.local`. Programs may report an unknown host
even for an approved domain. To allow native lookups, add
`/private/var/run/mDNSResponder` to `network.allowUnixSockets`. **This lets
commands send data in DNS queries, bypassing `allowedDomains`.** It does not
permit direct connections to the resolved addresses.

For local HTTP or SSH fixtures on Linux or macOS, add this to the trusted
project's `.pi/sandbox.json`:

```json
{ "network": { "allowLocalBinding": true } }
```

This permits local TCP and UDP binds and connections, including access to other
local services. On macOS, Seatbelt may also match other local interfaces. The
proxy accepts `127.0.0.1` and `::1` unless `deniedDomains` blocks them. DNS
names still need approval. For example, add `raw.githubusercontent.com` to
`allowedDomains` for noninteractive downloads from that host.

For Windows AppContainer, set `windows.allowLoopback` to `true` to reach the
proxy. **This also grants access to other local loopback services.**

See [landstrip(1)] for policy rules.

## Approve requests

On Linux, the monitor can pause a command for approval and resume it in place.
On macOS and Windows, Pi may offer to retry with more filesystem access. **A
retry repeats the entire command**, including completed steps. Check for side
effects before approving foreground or background retries. Pi checks primary
file tools and proxy requests separately.

In the centered dialog, preview choices with the arrow keys. Check **Grants**
for a broader directory or pattern. Page Up and Page Down scroll. Press Enter on
the last page to confirm or Esc to deny.

- **Allow once** covers one primary tool call or the current sandbox run.
- **Allow for session** lasts until the session ends.
- Confirm again to save a persistent grant in the trusted project or user
  `sandbox.json`.

## Enable subagents

In `/agents` → **Settings** (or `/agents settings`), set `maxSubagents` to an
integer from `1` to `16` to enable `task` and cap concurrent workers. The
default is `0` (primary agent only).

Edit `~/.pi/agent/landstrip.json` for user settings or `.pi/landstrip.json` for
trusted project overrides. To allow two concurrent `scout` workers only:

```json
{
  "maxSubagents": 2,
  "permission": { "task": { "*": "deny", "scout": "allow" } }
}
```

Agent definitions can override model, prompt, mode, options, and permissions. Pi
checks catalog rules before agent rules. The last match wins; otherwise Pi asks.

Choose a primary agent in `/agents primary` or manage subagents in
`/agents subagent`. In either dialog, press `D` to inspect the model, source,
full prompt, and permission order. Esc returns to the list with the selection
and filter intact.

Switch directly with `/agents primary @name` or press Ctrl+Shift+A while idle to
cycle through primary agents.

### Prepare workers

Workers start with `--offline`. Install resources and refresh model catalogs in
the parent first. Grant network access to the model provider's endpoint.

- Pi grants startup reads covered only by bundled `denyRead` rules. User and
  project `denyRead` rules require an existing grant or approval before launch.
  Keep required startup files outside `denyReadAlways` paths.
- For external skills, prompts, and themes, grant directory access separately
  when the worker needs to list files.
- macOS fixes filesystem access at launch. In trusted Rust projects, Pi can
  request read access to installed rustup toolchains and Cargo dependency caches
  for Bash workers. Cargo credentials and writes stay protected. Choose **Allow
  once** for one worker, **Allow for session** for subsequent workers, or Esc to
  launch with existing access.

### Configure worker authentication

Workers inherit runtime paths, locale, certificate paths, and supported Pi
settings. Configure tool logins separately.

Private worker authentication requires Linux or macOS. The parent refreshes
provider credentials and sends them with selected Bedrock, Vertex, or Azure
settings over a private Unix pipe. Pi protects the parent's authentication file
and lock directory with `denyReadAlways`, `denyWrite`, and `denyWriteAlways`.

For Bedrock with an ambient AWS profile, clear `AWS_CONFIG_FILE` and
`AWS_SHARED_CREDENTIALS_FILE` to use the default AWS paths. Grant read access to
required credential files. Set the region via the model ARN, `AWS_REGION`, or
`AWS_DEFAULT_REGION`.

### Start or resume a task

`task` requires `description`, `prompt`, and `subagent_type`. It also accepts:

- `background: true`: Return immediately. Completion triggers a follow-up turn.
- `include_context: true`: Include a bounded summary of recent parent messages.
- `command`: Record the originating command.
- `model`: Select a registered `provider/model[:level]` with valid credentials.
- `worktree: true`: Run the sandboxed worker in a Git worktree detached at
  `HEAD`. Pi uses the parent project's current `.pi/sandbox.json` and
  `.pi/launch.json`. Relative policy paths resolve from the worker's working
  directory.
- `task_id`: Resume with the saved model and working directory. Pi rechecks
  provider credentials. `model` and `worktree` apply to new tasks only.

Thinking levels are `off`, `minimal`, `low`, `medium`, `high`, `xhigh`, and
`max`. Pi resolves the level from the model suffix, then
`modelThinkingLevels[provider/model]` and `defaultThinkingLevel` in
`~/.pi/agent/settings.json`, then `medium`.

### Use tasks from codemode

Foreground `bash` returns Pi's command result, including `exit_code` even on
failure. Background `bash` returns `taskId`, `state`, `description`, and
`outputFile` instead. `task` returns the task's current state and `taskId`, with
the worker's reply in `output` on completion.

Pass `taskId` as `task_id` to `tasks`. Each result identifies its `action`:

- `list` returns an array of summaries in `tasks`.
- `inspect` returns a `task` summary and a `transcript` of up to `lines` lines
  (default 100, maximum 500), capped at 64 KiB of UTF-8 per page. Set `offset`
  to the zero-based starting line or omit it for the last lines. Both parameters
  count newline-delimited lines, including continuations within a message.
  Finished shell commands report their exit code in `task.exitCode`.
- `steer` returns the updated `task` summary.
- `cancel` returns `taskId`, `cancelled`, and the number of tasks cancelled in
  the task tree (`count`).

### Manage tasks and search logs

Open **Tasks** with `/agents` or Ctrl+Shift+T. `/agents <id>` opens a task log
by full ID or unique prefix.

- Press `/` to filter by description, agent, state, or ID. Press Enter to apply
  and again to open the selected log. Press Esc to return to the list and again
  to clear the filter.
- Navigate with Up, Down, Page Up, Page Down, Home, and End. Space toggles
  selection. Filtering keeps only visible selections.
- Press `S` in **Tasks** or Enter in an active subagent log to send a message.
- Use `/agents tasks cancel <id>` to stop a task. Clear the filter first to
  review all affected child tasks.
- Save worktree changes before cleanup. `/agents tasks delete <id>` removes a
  finished session and its worktree. `R` clears matching finished sessions.

Landstrip keeps task artifacts when their parent session is missing.

In **Log**, `/` pauses scrolling and searches the full transcript, including
output beyond tool previews. Press Enter, then `n` or Shift+N for the next or
previous match. Esc restores the previous view and follow setting. Press `F` to
follow new output.

## Launch a process from another extension

Call `createLandstrip(pi)` from [`pi-landstrip/api`](api.ts), then await
`handle.prepareProcess(options)`. An inactive runtime returns `undefined`.
Otherwise, preparation snapshots the command, arguments, working directory, and
environment.

Call `spawn()` once to get a `ChildProcess` with piped standard streams. You can
pass `signal`, `timeout`, `uid`, `gid`, or `windowsHide`. Passing `stdio` or
another command throws before launch.

Await `dispose()` on each prepared process even if spawning fails. Disposal
blocks further launches. Concurrent calls share one attempt. Call `dispose()`
again to retry failed cleanup steps only. Finally, call `handle.dispose()`.

## Check the package

The integration tests launch Pi in RPC mode and run local fixtures through
Landstrip. Run them on a host with a working native shield. The POSIX shell
fixtures also require Bash and curl.

Install Bun, then run from the repository root:

```sh
npm run ci:extensions
```

This packs the Landstrip API and CLI from the checkout instead of installing
versions pinned to a previous release.

## License

[Apache-2.0](LICENSE).

The Acme demo material in the screenshot is © 2026 Jarkko Sakkinen ([CC BY-SA
4.0]). This license does not cover third-party interfaces or marks.

[CC BY-SA 4.0]: https://creativecommons.org/licenses/by-sa/4.0/
[Linux shields]: https://landstrip.github.io/landstrip.1.html#Linux
[Windows setup]: https://www.npmjs.com/package/@landstrip/landstrip#windows
[launch settings]: https://landstrip.github.io/landstrip.1.html#LAUNCH
[resource limits]: https://landstrip.github.io/landstrip.1.html#Resource_limits
[landstrip(1)]: https://landstrip.github.io/landstrip.1.html#POLICY
