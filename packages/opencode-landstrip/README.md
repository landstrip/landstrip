# opencode-landstrip

OpenCode runs each command from `shell` or the shell API in a fresh Landstrip
sandbox. For host tools, the plugin checks `read`, `write`, `edit`, and `patch`
paths and the search directories for `glob` and `grep`.

## Install the plugin

On OpenCode 2.0.18 or later, choose one scope for the server and UI plugins:

```sh
opencode plugin install opencode-landstrip          # current project
opencode plugin install opencode-landstrip --global # all projects
```

The plugin enables sandboxing by default. A setup error stops the command.

## Check or change sandbox status

Open `/landstrip` to review the policy. Press Enter to toggle sandboxing. Press
Enter again to confirm host execution (`enabled: false`). Esc cancels the
confirmation or closes the pane.

The toggle updates the project file if it sets `enabled`, otherwise the user
file. If plugin options set `enabled`, edit it there.

## Configure the policy

Later sources extend lists and replace scalar values:

1. Bundled [`sandbox.json`](sandbox.json)
2. User file: `~/.config/opencode/sandbox.json`
3. Project file: `.opencode/sandbox.json`
4. Plugin options

An absolute `XDG_CONFIG_HOME` replaces `~/.config`. The plugin creates the user
file from the bundled policy on first use.

The bundled policy allows project writes while protecting `.env`, `.env.*`,
`*.pem`, `*.key`, and both sandbox files. Each command gets a fresh policy.
Policy rules take precedence over tool approvals.

### Choose a shield

- **macOS:** The plugin selects `seatbelt` automatically.
- **Linux:** `linux.shield` defaults to `container`. For `machine` or either
  ordered pair, check `/dev/kvm` access with `landstrip doctor machine`.
  `container,machine` confines VM setup. `machine,container` confines the broker
  after it loads the guest. Both shields apply before the guest starts.
- **Windows:** `windows.shield` defaults to `appcontainer` (`lpac` mode). For a
  separate account, run `landstrip windows install` with elevation as the
  requesting user. Set `windows.shield` to `restricted-user` and
  `windows.allowAdditiveGrants` to `true`. File grants add to the account's
  existing Windows `Users` group rights.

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
