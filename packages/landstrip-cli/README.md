# @landstrip/landstrip

This npm package installs the `landstrip` command. It selects a native binary
for Linux, macOS, or Windows on x64 or arm64. The npm wrapper needs Node.js 18
or newer.

## Install

```sh
npm install --save-dev @landstrip/landstrip
```

## Usage

Save a [policy file](../../README.md#usage) in the directory where you want to
run the command. Use `check` to validate the policy and `doctor` to check the
host before running the command:

```sh
npx landstrip check -p policy.json
npx landstrip doctor
npx landstrip run -p policy.json -- cargo test
```

See [landstrip(1)](../landstrip/man/man1/landstrip.1) for options and platform
limits. For Node.js programs, install
[`@landstrip/landstrip-api`](../landstrip-api/README.md) instead; it installs
this package as a dependency.

## License

[Apache-2.0](LICENSE); native binaries are
[LGPL-2.1-or-later](../landstrip/LICENSE).
