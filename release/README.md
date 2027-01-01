# Landstrip releases

Keep these five checkouts beside a workspace `peers.config`. Use the
installed `orgwide` command to verify the checkouts from the workspace
root. Run the release targets from `landstrip/release/`:

```sh
orgwide verify
cd landstrip/release
make check-release
```

Each peer uses branch `main` and the matching Landstrip GitHub remote:

- [landstrip] builds the CLI and seven supporting crates. It produces
  archives and AppImages with SHA-256 and source commit receipts.
- [landstrip-node] verifies each archive or AppImage against its checksum
  and the expected commit. It creates separate npm packages for the native
  binary, launcher and API.
- [pi-landstrip] and [opencode-landstrip] use the published Node.js API.
- [landstrip.github.io] builds the website using the release version, man
  page and shield image from [landstrip].

## Host integration

Install the [native packaging tools] for your host, Git, Bash, Make,
Node.js 22.19.0 or later, npm, Bun, `tar` and `file`. Use clean checkouts
of [landstrip], [landstrip-node], [pi-landstrip] and [opencode-landstrip].

Run `make integration` to test both extensions against a
local build of Landstrip.

The target runs `make package` and `npm run pack:local` in temporary
clones of each repository's `HEAD`. It verifies that both extensions use
the executable built for your host, then runs `ci:fmt`, `ci:lint`,
`ci:check` and `ci:test` for each extension.

## Release inputs

Install Git, Bash, Make, `jq`, the [Rust toolchain], Node.js 24, npm and
`mandoc`.
With all five checkouts clean, run `make check-release`.

The target prints each commit ID and reads the Landstrip version from
`cargo metadata --locked`. It checks the man page, npm packages, extensions
and dependency versions in the lockfiles against that version.

It builds the site in a temporary clone, compares the man page and shield
image with the originals and checks the release and usage links. On
success, it prints the verified version.

[landstrip]: https://github.com/landstrip/landstrip
[landstrip-node]: https://github.com/landstrip/landstrip-node
[pi-landstrip]: https://github.com/landstrip/pi-landstrip
[opencode-landstrip]: https://github.com/landstrip/opencode-landstrip
[landstrip.github.io]: https://github.com/landstrip/landstrip.github.io
[native packaging tools]:
  https://github.com/landstrip/landstrip/blob/main/docs/build.md#native-packages
[Rust toolchain]:
  https://github.com/landstrip/landstrip/blob/main/rust-toolchain.toml
