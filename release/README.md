# Landstrip releases

Keep the five checkouts in one workspace. From their parent directory,
run Orgwide with the [tracked configuration](../orgwide.kdl):

```sh
orgwide landstrip/orgwide.kdl verify
make -C landstrip/release check-release
orgwide landstrip/orgwide.kdl release X.Y.Z
# Review the commits and tags before pushing.
orgwide landstrip/orgwide.kdl push X.Y.Z
orgwide landstrip/orgwide.kdl publish X.Y.Z
```

Orgwide verifies the peers and runs the coordinator in `landstrip/release`.
Keep the five `publish` entries in the order below. The signed tags list
revisions and changes in that order.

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

Run `make -C landstrip/release integration` to test both extensions against
a local build of Landstrip.

The target runs `make package` and `npm run pack:local` in temporary
clones of each repository's `HEAD`. It verifies that both extensions use
the executable built for your host, then runs `ci:fmt`, `ci:lint`,
`ci:check` and `ci:test` for each extension.

## Release inputs

Install Git, Bash, Make, `jq`, the [Rust toolchain], Node.js 24, npm and
`mandoc`.
With all five checkouts clean, run `make -C landstrip/release check-release`.

The target prints each commit ID and reads the Landstrip version from
`cargo metadata --locked`. It checks the man page, npm packages, extensions
and dependency versions in the lockfiles against that version.

It builds the site in a temporary clone, compares the man page and shield
image with the originals and checks the release and usage links. On
success, it prints the verified version.

## Prepare a release

Use the tools above and the [native packaging tools] for all six targets.
Configure Git with your name, email and a signing key that both Git and
GitHub can verify. Install `shasum`, `sort`, `openssl`, `curl` and a GitHub
CLI that returns the run URL from `gh workflow run`. Authenticate Cargo for
crates.io and GitHub CLI for release management and Actions in each peer.

Configure npm trusted publishing for `publish-npm.yml` in [landstrip-node]
for the eight scoped packages and in each extension for its own package.
The workflows authenticate to npm with GitHub Actions OIDC. No local npm
login is required. Each workflow uses its own repository token to read
its draft. In [landstrip.github.io], enable Pages from Actions and allow
deployments from release tags.

In each peer, make sure the previous version tag exists locally and its
commit is an ancestor of `HEAD`. Keep these tags until publication finishes
so the release scripts can reconstruct the signed notes.

Run `orgwide landstrip/orgwide.kdl release X.Y.Z` with a higher version.
This runs native CI, builds all six binaries and the site, packs
ten npm tarballs and tests the extensions with the host package. It records
the tarballs' integrity hashes in the three lockfiles before signing.
All five peers must pass their publication checks in temporary checkouts.

Review five signed-off release commits and five signed tags. The site gets
an empty commit so Pages sees a new commit ID even when only generated
files change. Each tag lists all five revisions, non-merge changes by peer
since the previous release, the authors and the checksums of that peer's
files. Keep each peer's `.git/releases/X.Y.Z/` directory until publication
finishes. No separate packaging step is needed.

## Push and publish

`orgwide landstrip/orgwide.kdl push X.Y.Z` checks the signed inputs and
requires each peer's only push URL to match its verified `origin`. It
dry-runs all five updates before sending anything. Each branch and tag move
together. Git cannot update all five repositories atomically. After an
interruption, retry with the same version. A conflicting tag stops the push.

`orgwide landstrip/orgwide.kdl publish X.Y.Z` verifies the pushed tags on
GitHub and calls each peer's `make publish` from its tagged revision. The
native peer publishes the crates and binaries. [landstrip-node] publishes
the platform packages, CLI and API before the extensions publish. The site
deploys last.
The site publisher checks the public homepage and manual against the
signed archive before making its draft public.

Retry publication with the same version and assets. The publishers check
existing files and registry entries, skip completed work and reject
conflicting bytes. Investigate mismatches before continuing. Do not move
tags or rewrite branches to retry.

[landstrip]: https://github.com/landstrip/landstrip
[landstrip-node]: https://github.com/landstrip/landstrip-node
[pi-landstrip]: https://github.com/landstrip/pi-landstrip
[opencode-landstrip]: https://github.com/landstrip/opencode-landstrip
[landstrip.github.io]: https://github.com/landstrip/landstrip.github.io
[native packaging tools]:
  https://github.com/landstrip/landstrip/blob/main/docs/build.md#native-packages
[Rust toolchain]:
  https://github.com/landstrip/landstrip/blob/main/rust-toolchain.toml
