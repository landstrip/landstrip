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

Pi starts the command only after Landstrip setup succeeds.

Landstrip enforces shell timeouts and stops jobs when Pi exits. Background tasks
stay attached to Pi to stream output and request permissions. When you cancel a
subagent, Pi sends an RPC abort and closes its input. Landstrip stops the job if
the worker does not exit.

On Linux, native and `container` RPC workers receive their environment through a
separate descriptor. The Landstrip launcher and job-control commands do not
inherit worker settings or proxy credentials.

## Check or change shields

Open `/sandbox`. **Overview** reports host support for the current selection.
Press **R** to refresh. Select shields with Left or Right and press Enter to
apply.

On Linux, `/sandbox shields machine container` selects both shields in that
order. Use `/sandbox shields none` to disable shields or
`/sandbox shields inherit` to remove the override in the current scope. New
commands and workers use the updated selection. Restart running tasks to change
their shields.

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

Unknown fields are ignored. Run `/sandbox doctor` to see their names and source
files. Invalid values for recognized fields still stop execution.

Open `/sandbox policy` to trace a rule to its source. Select a group with Up or
Down and press Enter. Press `/` to filter by type, value, or source, then Enter
to apply. Page Up and Page Down scroll. Esc clears the filter or returns to the
group list.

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

Open `/sandbox` and scroll to **Launch** in **Overview**. Each configured limit
shows its source: Global, Project, or both. **R** reloads the limits. The view
flags unsupported limits and reports invalid files.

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

On Linux and macOS, `shell.readAccess` defaults to `host`. Shell commands and
primary file tools use host read access subject to `denyReadAlways`. To apply
`denyRead` as well, set:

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

The exception lets `xcrun` create an eight-character temporary suffix and
replace the cache. This grants writes to a cache shared with other builds, not
to the whole temporary directory.

### Allow network access

By default, network access goes through the HTTP proxy. Add hosts to
`network.allowedDomains`; `network.deniedDomains` takes precedence. Pi can
prompt for new domains.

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
On macOS and Windows, Pi can offer a retry when a command needs additional
filesystem access. **A retry repeats the entire command**, including completed
steps. Check for side effects before approving foreground or background retries.
Pi checks primary file tools and proxy requests separately.

Use the arrow keys to preview choices in the centered dialog. Check **Grants**
for a broader directory or pattern. Page Up and Page Down scroll. Press Enter on
the last page to confirm or Esc to deny. Saving a permission requires a second
confirmation.

- **Allow once** covers one primary tool call or the current sandbox run.
- **Allow for session** lasts until the session ends.
- Confirm a persistent grant to save it in the trusted project or user
  `sandbox.json`.

## Enable subagents

Open **Settings** in `/agents` or run `/agents settings`. Set `maxSubagents` to
an integer from `1` to `16` to enable `task` and limit concurrent workers. The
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
applies catalog rules first, then agent rules. The last match wins. Pi prompts
by default.

Use `/agents primary` to choose a primary agent or `/agents subagent` to inspect
and manage subagents. Each opens a separate dialog. Press `D` to inspect the
model, source, full prompt, and permission order. Esc returns to the list with
the selection and filter intact.

Run `/agents primary @name` to switch the primary agent. Press Ctrl+Shift+A
while idle to cycle through primary agents.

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
settings. Configure tool logins separately. Workers that require private
authentication run on Linux and macOS. The parent refreshes provider credentials
and sends them with selected Bedrock, Vertex, or Azure settings over a private
Unix pipe. Pi protects the parent's authentication file and lock directory with
`denyReadAlways`, `denyWrite`, and `denyWriteAlways`.

For Bedrock with an ambient AWS profile, use the default AWS configuration and
credential file paths. Clear `AWS_CONFIG_FILE` and
`AWS_SHARED_CREDENTIALS_FILE`. Grant read access to required credential files.
Supply the region through the model ARN, `AWS_REGION`, or `AWS_DEFAULT_REGION`.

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

### Manage tasks and search logs

Open `/agents` or press Ctrl+Shift+T to see **Tasks**. Use `/agents <id>` to
open a task log. A unique ID prefix also works. The `tasks` tool supports
`list`, `inspect`, `steer`, and `cancel`.

`tasks` inspection returns up to `lines` newline-delimited transcript lines
(default 100, maximum 500), with up to 64 KiB of UTF-8 output per page. Use
`offset` to start at a zero-based line from the beginning. Omit `offset` for the
last lines. Continuation lines in a message count toward both parameters.

- Press `/` to filter by description, agent, state, or ID. Enter applies the
  filter. Enter again opens the selected log. Press Esc to return to the list
  and again to clear the filter.
- Navigate with Up, Down, Page Up, Page Down, Home, and End. Space toggles
  selection. Filtering keeps only visible selections.
- Press `S` in **Tasks** or Enter in an active subagent log to send a message.
- Use `/agents tasks cancel <id>` to stop a task. Clear the filter first to
  review all affected child tasks.
- Save worktree changes before cleanup. `/agents tasks delete <id>` removes a
  finished session and its worktree. `R` clears matching finished sessions.

Landstrip keeps task artifacts when their parent session is missing.

In **Log**, press `/` to search the full transcript, including tool output
beyond the preview. Search pauses scrolling. Press Enter, then `n` for the next
match or Shift+N for the previous one. Esc restores the previous view and follow
setting. Press `F` to follow new output.

## Launch a process from another extension

Call `createLandstrip(pi)` from [`pi-landstrip/api`](api.ts). Await
`handle.prepareProcess(options)`. An active runtime returns a prepared process;
`undefined` signals an inactive runtime. Call `spawn()` for a `ChildProcess`.
RPC workers use pipes. Await `dispose()` on each prepared process, then call
`handle.dispose()`.

## Check the package

Install Bun and run in `packages/pi-landstrip`:

```sh
npm ci && npm run all
npm run ci:fmt
```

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
