# opencode-landstrip

`opencode-landstrip` runs each command from OpenCode's `shell` tool or shell API
in a new Landstrip sandbox. File tools run on the host. The plugin checks paths
for `read`, `write`, `edit`, and `patch`, and the search directory for `glob`
and `grep`.

## Installation

OpenCode 2.0.18 or later is required. Install the server and terminal UI plugins
for the project or for all projects:

```sh
opencode plugin install opencode-landstrip          # project
opencode plugin install opencode-landstrip --global # all projects
```

Sandboxing is enabled by default. If the sandbox cannot start, the plugin
refuses to run the command. Setting `enabled` to `false` lets commands run
without Landstrip. The plugin does not require `landstrip serve` or install a
daemon.

## Status and controls

Open `/landstrip` to inspect the sandbox status. Press Enter to toggle
sandboxing. Disabling it requires a second Enter to confirm. Esc cancels the
confirmation or closes the pane.

The toggle updates the project file if it already sets `enabled`; otherwise, it
updates the user file. If plugin options set `enabled`, change it there instead.

## Configuration

The plugin merges the following sources in order. Later sources extend lists and
replace scalar values such as strings and booleans.

1. Bundled [`sandbox.json`](sandbox.json)
2. `$XDG_CONFIG_HOME/opencode/sandbox.json`
3. `.opencode/sandbox.json` in the project
4. Plugin options

If `XDG_CONFIG_HOME` is unset, empty, or relative, the user file is
`~/.config/opencode/sandbox.json`. If the user file is missing, the plugin
creates it from the bundled configuration.

The bundled policy allows writes in the project except to paths such as `.env`,
`.env.*`, `*.pem`, `*.key`, and the sandbox configuration files.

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

## Permissions

The plugin builds a policy for each command. A tool approval cannot override a
rule that forbids access. The native sandbox does not retain approvals between
runs.

On Linux, the terminal UI uses a per-run monitor to ask for permission while the
command runs. **Allow once** applies to the current run. The plugin can also
remember a grant for the session or save a rule in the project or user file.

Without an interactive session, the Linux monitor applies the configured
filesystem rules and denies network permission requests. On macOS and Windows,
the sandbox cannot request access after launch.

### Network access

Direct network access is blocked by default. The HTTP proxy refuses unlisted
domains without prompting. Add permitted domains to `network.allowedDomains`.
`network.deniedDomains` takes precedence.

In Windows AppContainer mode, the proxy requires `windows.allowLoopback: true`.
This setting also grants access to other local loopback services.

See [landstrip(1)](../landstrip/man/man1/landstrip.1) for policy rules and
platform limits.

## Development

Run in the package directory:

```sh
npm ci && npm run all
npm run ci:fmt
```

## License

[Apache-2.0](LICENSE).
