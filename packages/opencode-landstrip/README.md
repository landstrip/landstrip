# opencode-landstrip

Landstrip manages process trees and resource limits for commands from OpenCode's
`shell` tool and shell API. The plugin selects a shield by default to restrict
file and network access. With a shield active, it also checks paths for `read`,
`write`, `edit`, `patch`, `glob` and `grep` against the policy.

![OpenCode permission prompt in the Acme catalog demo](screenshot.png)

## Install the plugin

On Linux and macOS, use OpenCode 2.0.18 or later. On Windows, use an OpenCode
build with the `experimentalBeforeLaunch` shell hook so commands are authorized
before Landstrip wraps them. Choose one scope for the server and UI plugins:

```sh
opencode plugin install opencode-landstrip          # current project
opencode plugin install opencode-landstrip --global # all projects
```

OpenCode starts the command only after Landstrip setup succeeds.

## Check or change shields

Open `/sandbox` to review the policy and check host support for the current
selection. Press **R** to refresh. Select shields with Left or Right and press
Enter to apply. To disable shields, select **none** and press Enter again to
confirm. Esc cancels the confirmation or closes the pane.

The selection updates the project file if it sets shields for this host;
otherwise it updates the user file. If plugin options set shields, edit them
there.

## Configure the policy

Later sources replace shield selections and scalar values, and extend policy
lists:

1. Bundled [`sandbox.json`](sandbox.json)
2. User file: `~/.config/opencode/sandbox.json`
3. Project file: `.opencode/sandbox.json`
4. Plugin options

Unknown fields are ignored. Open `/sandbox` to see their names and sources
alongside host readiness. Invalid values for recognized fields stop execution.

An absolute `XDG_CONFIG_HOME` replaces `~/.config`. The plugin creates the user
file from the bundled policy on first use.

The bundled policy allows project writes while protecting `.env`, `.env.*`,
`*.pem`, `*.key`, and the sandbox and launch files. Each shielded command gets a
fresh policy. Policy rules take precedence over tool approvals.

### Choose shields

Set `shields` in the host's platform section. Use `[]` to disable shields.
Landstrip manages the process tree and applies resource limits. Shields add file
and network rules and enable permission prompts.

- **macOS:** `macos.shields` defaults to `["seatbelt"]`.
- **Linux:** `linux.shields` defaults to `["container"]`. For `machine` or
  either ordered pair, check `/dev/kvm` access with
  `landstrip doctor -s machine`. `["container", "machine"]` confines VM setup.
  `["machine", "container"]` confines the broker after it loads the guest. Both
  apply before guest startup.
- **Windows:** `windows.shields` defaults to `["appcontainer"]` (`lpac` mode).
  For a separate account, run `landstrip windows install` with elevation as the
  requesting user. Set `windows.shields` to `["restricted-user"]` and
  `windows.allowAdditiveGrants` to `true`. File grants add to the account's
  existing Windows `Users` group rights.

### Configure launches

Open `/sandbox` and press Tab to see **Launch**. Each configured limit shows its
source: Global, Project, or both. **R** reloads the limits. The view flags
unsupported limits and reports invalid files. Press Tab to return to the
overview.

Set limits for shell commands in `~/.config/opencode/launch.json` or
`.opencode/launch.json`. The user file follows `XDG_CONFIG_HOME` like
`sandbox.json`. Move any `resources` section out of `sandbox.json` and plugin
options before running commands.

```json
{
  "supervision": { "timeoutMs": 30000, "graceMs": 1000 },
  "resources": { "memory": "2G", "cpu": 0.5, "pids": 64 }
}
```

`timeoutMs` must be positive and `graceMs` nonnegative, both in whole
milliseconds. If both files set a limit, the lower value applies. `memory`
accepts bytes or a `K`, `M`, `G` or `T` suffix. Linux counts threads toward
`pids`.

Only the fields shown above are accepted. Invalid settings stop the launch.
OpenCode controls ownership, working directory, transport and standard streams.

Linux uses cgroups and Windows uses a Job Object. macOS applies only the memory
limit, to each process's data segment. Landstrip applies the limits the host
supports and starts the command even if some limits are unavailable.

### Allow network access

By default, commands reach domains only through the HTTP proxy. Add hosts to
`network.allowedDomains` before launch. The proxy checks `network.deniedDomains`
first and forwards requests only to approved domains.

For Windows AppContainer, set `windows.allowLoopback` to `true` to reach the
proxy. **This also grants access to other local loopback services.**

### Approve requests

On Linux, the terminal UI prompts during execution. Choose **Allow once** for
this run or **Allow for session** for the session. For files and Unix sockets,
**Allow for project** saves a project rule. **Allow globally** saves a user
rule.

For headless Linux runs, configure access in advance. The monitor grants only
filesystem requests that match policy. On macOS and Windows, permissions stay
fixed from launch.

See [landstrip(1)](../landstrip/man/man1/landstrip.1) for platform limits and
policy rules.

## Check the package

Run in `packages/opencode-landstrip`:

```sh
npm ci && npm run all
npm run ci:fmt
```

## License

[Apache-2.0](LICENSE).
