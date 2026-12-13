# opencode-landstrip

This plugin runs OpenCode's `shell` tool and commands started through OpenCode's
shell API in a Landstrip sandbox. File tools run outside the sandbox. The plugin
checks their paths against the policy before they run. It requires OpenCode
2.0.18 or newer.

## Install

```sh
opencode plugin install opencode-landstrip          # project
opencode plugin install opencode-landstrip --global # global
```

Installation registers the server and terminal UI plugins. If sandboxing is
enabled but the sandbox cannot start, the plugin refuses to run the command.
Setting `enabled: false` lets commands run without Landstrip.

## Usage

Open `/landstrip` to check the sandbox status. Press Enter to enable or disable
sandboxing and Enter again to confirm disabling it. Esc cancels the confirmation
or closes the pane. If plugin options set `enabled`, change it there instead.

## Permissions and configuration

On Linux, the terminal UI can ask for permission while a command runs. Allow
once applies to the current run. The plugin can also remember a decision for the
session or save a rule for the project or user. A tool approval cannot override
a rule that forbids access.

Without an interactive session, the plugin answers filesystem requests using the
configured rules and denies network requests from the sandbox monitor. On macOS
and Windows the sandbox cannot ask for permission after launch.

By default, the plugin blocks direct network access. The proxy refuses unlisted
domains without asking. Add a domain to `network.allowedDomains` to permit proxy
requests to it.

On Windows in AppContainer mode, the proxy needs `windows.allowLoopback: true`.
This gives the command access to other local loopback services too, not just the
proxy.

The plugin reads configuration in this order. Later files add to lists and
replace values such as booleans and strings:

1. Bundled [`sandbox.json`](sandbox.json)
2. `$XDG_CONFIG_HOME/opencode/sandbox.json` (or
   `~/.config/opencode/sandbox.json` when `XDG_CONFIG_HOME` is unset, empty, or
   relative)
3. `.opencode/sandbox.json`
4. Plugin options

The bundled rules allow writes in the project, with exceptions for files such as
`.env` and private keys. The plugin builds a policy for each command from these
settings. The native sandbox does not save approvals between runs.

On Linux, `linux.backend` selects `container` (the default) or `machine`. The
latter requires read and write access to `/dev/kvm`. Run `landstrip doctor` with
`--backend machine` to check the host.

See [landstrip(1)](../landstrip/man/man1/landstrip.1) for the policy rules and
platform limits.

## Development

```sh
npm ci && npm run all
npm run ci:fmt
```

## License

[Apache-2.0](LICENSE).
