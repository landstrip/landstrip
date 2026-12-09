# opencode-landstrip

This plugin runs OpenCode's `bash` tool under Landstrip. It requires OpenCode
2.0.18 or newer. It does not sandbox commands you type into OpenCode's shell.

## Install

```sh
opencode plugin install opencode-landstrip          # project
opencode plugin install opencode-landstrip --global # global
```

Installation registers the server and terminal UI plugins. If the sandbox cannot
start, the plugin refuses to run `bash`. Setting `enabled: false` lets `bash`
run without Landstrip.

## Usage

- `/landstrip` opens the sandbox pane.
- `Enter` in the pane turns sandboxing on or off.
- `Esc` closes the pane or cancels a confirmation.

## Permissions and configuration

Approving a tool call does not override a sandbox rule that forbids approval. If
no permission prompt can be shown, the request is denied.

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

The plugin saves persistent approvals to the active global or project file. The
bundled rules allow writes in the project, with exceptions for files such as
`.env` and private keys.

On Linux, set `linux.backend` to `"machine"` to use KVM instead of the default
`"container"` mode. This requires access to `/dev/kvm`. Remove an old `"auto"`
setting to use the default.

See [landstrip(1)](../landstrip/man/man1/landstrip.1) for the policy rules and
platform limits.

## Development

```sh
npm ci && npm run all
npm run ci:fmt
```

## License

[Apache-2.0](LICENSE).
