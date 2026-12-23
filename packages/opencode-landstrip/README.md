# opencode-landstrip

OpenCode runs commands from `shell` and the shell API through Landstrip. With
shields selected, the plugin checks host tool paths for `read`, `write`, `edit`,
`patch`, `glob`, and `grep`.

## Install the plugin

On Linux and macOS, use OpenCode 2.0.18 or later. On Windows, use an OpenCode
build with the `experimentalBeforeLaunch` shell hook so commands are authorized
before Landstrip wraps them. Choose one scope for the server and UI plugins:

```sh
opencode plugin install opencode-landstrip          # current project
opencode plugin install opencode-landstrip --global # all projects
```

The plugin selects a default shield. A setup error stops the command; OpenCode
does not fall back to launching it directly.

## Check or change shields

Open `/landstrip` to review policy and check whether the selected shields, or
native supervision when none are selected, are available on this host. Press
**R** to refresh. Select shields with Left or Right and press Enter to apply.
Confirm **none** with Enter for managed execution without shields. Esc cancels
the confirmation or closes the pane.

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

Unknown fields are ignored. Open `/landstrip` to see their names and sources
alongside host readiness. Invalid values for recognized fields stop execution.

An absolute `XDG_CONFIG_HOME` replaces `~/.config`. The plugin creates the user
file from the bundled policy on first use.

The bundled policy allows project writes while protecting `.env`, `.env.*`,
`*.pem`, `*.key`, and both sandbox files. Each command gets a fresh policy.
Policy rules take precedence over tool approvals.

### Choose shields

Set `shields` in the host's platform section. An empty array keeps execution
managed without filesystem or network enforcement or permission prompts.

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

### Limit resources

Set limits in `sandbox.json` or plugin options for each managed shell command,
with or without shields:

```json
{
  "resources": { "memory": "2G", "cpu": 0.5, "pids": 64 }
}
```

`resources.memory` is bytes (with an optional `K`, `M`, `G`, or `T` suffix).
`cpu` sets CPU seconds per second. `pids` counts processes and, on Linux,
threads. Linux uses cgroups and Windows uses a Job Object. macOS limits only the
data segment of each process. Settings merge per limit. The command still runs
if a limit is unavailable.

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
