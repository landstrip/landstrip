# pi-landstrip

This extension runs Pi shell commands and subagent workers in a Landstrip
sandbox. The primary agent's file tools run outside the sandbox. The extension
checks their paths against the policy before they run. It requires Pi 0.82.0 or
newer and Node.js 22.19.0 or newer.

## Install

```sh
pi install npm:pi-landstrip
```

If the sandbox is enabled but cannot start, the extension refuses to run the
command. Starting Pi with `--no-sandbox` or setting `enabled: false` lets
commands run without Landstrip.

## Usage

- `/landstrip-sandbox` shows the sandbox status and policy. Add `on` or `off` to
  turn sandboxing on or off.
- `/landstrip-subagents` opens the subagent and task panes.
- `/landstrip-subagents tasks <id>` opens a task log. Use a task ID or unique
  prefix. Add `cancel` before the ID to stop the task or `delete` to remove its
  session and any worktree after the task stops.
- `/landstrip-subagents agents` lists agents. Add `@name` to switch the primary
  agent. `Ctrl+Shift+A` cycles primary agents while idle.
- Press `S` in `Tasks` or `Enter` in an active task log to send a message to the
  worker.

In the footer, `@build 3BG LDSP:0D:2W` means `build` is the primary agent, three
background tasks are queued or running, and the sandbox has zero allowed domains
and two writable paths. The counts reflect configured rules, not session grants.
`BG` disappears when no background tasks are active.

`*D` allows any domain, `OPEN` means unrestricted network access, and `BLOCK`
means network access is blocked. `LDSP:OFF` means the sandbox is disabled.

## Permissions and configuration

Each Bash command (`bash`, `!`, `!!`) and worker gets its own sandbox. On Linux,
Pi can prompt for access while the command runs. On macOS and Windows, Pi can
instead ask to rerun a failed command after a filesystem denial. This applies to
background commands too. Approval restarts the entire command, so earlier steps
may run twice.

Pi checks primary file tools and proxy requests separately. Approving a tool
call cannot override a rule that forbids access.

Use the up and down arrow keys to preview permission options. Press Enter to
select an option or Esc to deny access. If a grant covers more than the
requested path, the Grants field shows the directory or pattern it covers. Allow
once applies to one primary tool call or the current sandbox run. Saving a rule
requires a separate confirmation. Use Page Up and Page Down to review long
requests.

The extension reads configuration in this order. Later files add to lists and
replace values such as booleans and strings:

1. Bundled [`sandbox.json`](sandbox.json)
2. `~/.pi/agent/sandbox.json`
3. `.pi/sandbox.json` (in trusted projects)

Detached workers use the parent project's `.pi/sandbox.json` for both policy and
saved approvals. The file need not be committed. Relative paths such as `.`
still refer to the worker's own working directory.

Open `/landstrip-sandbox policy` to inspect rules without changing them. Use the
up and down arrow keys to select a group. Press Enter to see each rule in full
and where it came from. Press `/` to filter all rules by type, value or origin.
Press Enter to apply the filter, then use Page Up and Page Down to review the
results. Esc clears the filter or returns to the group list. To turn the sandbox
on or off in the panel, use the Overview tab.

The extension saves persistent approvals to the global or project file. On Linux
and macOS, shell reads default to `"host"`: ordinary `denyRead` rules do not
restrict shell reads, but `denyReadAlways` still does. Workers and Windows shell
commands use policy-based reads. To apply ordinary read rules to the shell on
Linux or macOS, set:

```json
{ "shell": { "readAccess": "policy" } }
```

By default, the extension blocks direct network access. The HTTP proxy checks
`network.allowedDomains` and `network.deniedDomains`. Pi can ask about an
unlisted domain. In Windows AppContainer mode the proxy requires
`windows.allowLoopback: true`, which also allows access to other local loopback
services.

On Linux, `linux.backend` selects `container` (the default) or `machine`. The
latter requires read and write access to `/dev/kvm`. Run `landstrip doctor` with
`--backend machine` to check the host.

Worker startup and file access:

- Workers can read startup files covered only by the bundled `denyRead` rules.
  If your `denyRead` rules cover a startup file and it is not already allowed,
  the extension asks before launch. Refusing the request or matching
  `denyReadAlways` stops startup.
- `denyWriteAlways` blocks writes without asking.
- Private workers deny access to the parent's auth and lock directories with
  `denyReadAlways` and `denyWrite`. Private workers are not supported on
  Windows.
- An external skill, prompt, or theme may need a grant for its directory as well
  as the file. A file grant does not grant access to its parent directory.

On macOS, a worker cannot gain filesystem access after launch. In a trusted Rust
project, Pi can ask before starting a worker with Bash to let it read the
installed rustup toolchain and Cargo dependency caches. Choose **Allow once**
for just that worker or **Allow for this session** for subsequent workers too.
**Keep blocked** starts the worker without extra access. The prompt does not
request Cargo credentials or write access.

See [landstrip(1)](../landstrip/man/man1/landstrip.1) for the policy rules and
platform limits.

## Subagents

Configure `~/.pi/agent/landstrip.json` (loaded first) and `.pi/landstrip.json`
in trusted projects:

```json
{
  "maxSubagents": 2,
  "permission": { "task": { "*": "deny", "review": "allow" } }
}
```

`maxSubagents` accepts `0`–`16`. Agent definitions can override model, prompt,
mode, options, and permissions.

In the Primary or Subagent tab, press `D` to inspect the selected agent without
activating or editing it. The view shows its model, source, full prompt, and
permissions in evaluation order. Catalog rules come first, then agent rules. The
last matching rule wins. If no rule matches, Pi asks for permission.

Use the up and down arrow keys or Page Up and Page Down to scroll. Home and End
jump to the beginning and end. Esc returns to the same selection and filter.

The `task` tool takes these options:

- `model`: use `provider/model[:level]` for this run. The model must be known to
  Pi and its provider must have credentials configured.
- `background: true`: return without waiting for the worker to finish.
- `include_context: true`: pass the parent conversation to the worker.
- `worktree: true`: run in a separate, detached Git worktree. This does not
  replace the OS sandbox.
- `task_id`: resume a saved task. The worker keeps its saved model, rechecks
  provider credentials, and rejects a new `model` option.

Use `tasks` to `list`, `inspect`, `steer`, or `cancel` tasks.

Open `/landstrip-subagents tasks` and press `/` to filter by description, agent,
state or task ID. The list updates as you type. Press Enter to apply the filter
and Enter again to inspect the highlighted task. Esc returns from the log to the
filtered list. Press Esc again to clear the filter.

Use the up and down arrow keys to move between tasks, Page Up and Page Down to
move by a page, or Home and End to jump to the first and last matches. Space
selects or deselects a task. Filtering removes hidden tasks from the selection.
Clear finished (`R`) only removes matching tasks. If cancelling a parent would
also cancel a hidden task, clear the filter first.

In the Log tab, press `/` to search the full transcript, including tool output
hidden from the preview. Matches appear as you type. Press Enter, then `n` for
the next match or Shift+N for the previous one. Search pauses automatic
scrolling but includes new output. Esc restores the previous view and follow
setting. After applying a search, press `F` to follow the latest output.

The `model` thinking level can be `off`, `minimal`, `low`, `medium`, `high`,
`xhigh`, or `max`. When omitted, Pi checks `modelThinkingLevels[provider/model]`
and `defaultThinkingLevel` in `~/.pi/agent/settings.json`, then uses `medium`.

### Worker environment and authentication

Workers start with `--offline`, so install resources and refresh model catalogs
in the parent first. This flag does not block model requests. The worker still
needs network permission for the provider endpoint.

Workers inherit only runtime paths, locale, certificate paths, and supported Pi
settings. The parent refreshes the selected provider's credentials and passes
them and any selected Bedrock, Vertex, or Azure settings over a private Unix
pipe. They are not passed as arguments or environment variables. This transfer
is not supported on Windows; configure tool logins separately.

For Bedrock models named without an ARN, ambient AWS profiles need an explicit
region. Custom credential-chain environment paths are not supported. Grant
access to any provider credential files the worker needs to read.

## Extension API

[`pi-landstrip/api`](api.ts) exports `createLandstrip`. `prepareProcess()`
returns `undefined` if the sandbox runtime is not active. Dispose prepared
processes separately from the handle returned by `createLandstrip`. `spawn()`
returns a `ChildProcess`; RPC workers use pipes.

## Development

Requires Bun:

```sh
npm ci && npm run all
npm run ci:fmt
```

## License

[Apache-2.0](LICENSE).
