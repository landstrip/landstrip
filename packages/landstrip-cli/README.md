# @landstrip/landstrip

The npm launcher starts the native Landstrip CLI on Linux, macOS and Windows
(x64 or arm64). It requires Node.js 18 or later.

## Installation

```sh
npm install --save-dev @landstrip/landstrip
```

npm installs the binary package for your platform. Linux AppImages require glibc
2.36 or later and mount through FUSE by default. Set
`APPIMAGE_EXTRACT_AND_RUN=1` to extract the image at launch without FUSE.

## Run a command

```sh
npx landstrip run -- node --version
```

See [usage] for jobs and policy examples and [resource limits] for `--launch`.

### Windows

List the executable and its dependencies in `filesystem.allowRead`. For example,
with a policy for `tool.exe`:

```powershell
npx landstrip doctor -s appcontainer
npx landstrip check -s appcontainer -p policy.json
npx landstrip run -s appcontainer -p policy.json -- .\tool.exe
```

See the [Windows setup] for `restricted-user`.

## Inspect a policy

See [policy input] for accepted formats and merge order. For example:

```sh
npx landstrip resolve -p base.yaml -p project.yaml --policy-format yaml
```

Use `parseCommandReply()` from the [Node.js API] to read NUL-terminated Varlink
replies.

## Monitor one command

Start a listener before invoking `run --monitor ENDPOINT`. See the [monitor
protocol] and [endpoint syntax].

The npm launcher forwards standard input, output, and error. To pass extra Unix
descriptors with `--inherit FD` (once per descriptor) or `--monitor fd:N`,
invoke the native executable directly. Print its path with:

```sh
node -p "require('@landstrip/landstrip').binaryPath()"
```

## Varlink service

See [monitoring and diagnostics] for a Windows `npx` listener example, [Unix
listener examples] for Linux and macOS, and [Varlink service] for request limits
and Linux instance methods.

## License

The launcher uses [Apache-2.0][launcher license] and the native executable uses
[LGPL-2.1-or-later][native license].

[usage]: https://github.com/landstrip/landstrip#usage
[resource limits]: https://github.com/landstrip/landstrip#resource-limits
[Windows setup]: https://github.com/landstrip/landstrip#windows
[policy input]: https://landstrip.github.io/landstrip.1.html#Policy_input
[Node.js API]:
  https://www.npmjs.com/package/@landstrip/landstrip-api#read-a-command-reply
[monitor protocol]:
  https://landstrip.github.io/landstrip.1.html#Monitor_protocol
[endpoint syntax]: https://landstrip.github.io/landstrip.1.html#Endpoint_syntax
[monitoring and diagnostics]:
  https://github.com/landstrip/landstrip#monitoring-and-diagnostics
[Unix listener examples]: https://landstrip.github.io/landstrip.1.html#EXAMPLES
[Varlink service]: https://landstrip.github.io/landstrip.1.html#Varlink_service
[launcher license]:
  https://github.com/landstrip/landstrip/blob/main/packages/landstrip-cli/LICENSE
[native license]:
  https://github.com/landstrip/landstrip/blob/main/packages/landstrip/LICENSE
