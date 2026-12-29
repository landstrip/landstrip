# landstrip.github.io

Build the site from the repository root with Node.js 24, npm and `mandoc`:

```sh
npm ci --ignore-scripts --workspace packages/landstrip.github.io
version=$(node -e 'process.stdout.write(require("./package.json").version)') &&
  LANDSTRIP_VERSION="$version" \
  LANDSTRIP_MANPAGE="$PWD/packages/landstrip/man/man1/landstrip.1" \
  LANDSTRIP_SHIELD="$PWD/artwork/landstrip-shield.png" \
  npm run build --workspace packages/landstrip.github.io
```

Open `packages/landstrip.github.io/dist/index.html` in a browser. All three
inputs are required:

- `LANDSTRIP_VERSION` sets the release number and tag used in documentation
  links. The example reads it from the root `package.json`.
- `LANDSTRIP_MANPAGE` is the absolute path to the man page rendered as
  `dist/landstrip.1.html`. Eleventy watches this file in watch mode.
- `LANDSTRIP_SHIELD` is the absolute path to the shield image copied to
  `dist/landstrip-shield.png`.

Set `MANDOC` to override the path to `mandoc`.

The build checks local links, fragment identifiers and asset references in the
generated HTML. A broken reference fails the build before publication. External
links are not fetched.

## Fonts and artwork

The site serves IBM Plex Sans and IBM Plex Mono from `src/fonts/`. The Latin-1
WOFF2 files come from [IBM Plex at `2e90fe366fdc`][plex]; the upstream `OFL.txt`
accompanies them in the published site. No font CDN is needed.

Artwork credits and notice checks are described in
[ARTWORK.md](../../ARTWORK.md).

[plex]:
  https://github.com/IBM/plex/tree/2e90fe366fdc27c12682db13e5aa20ded3d90908

## Publishing

When `make publish` makes a release public, `publish-site.yml` builds the site
from the signed tag. Only the latest stable release updates the site. To retry
an unsuccessful deployment, rerun the workflow rather than publishing again.

1. In `landstrip/landstrip`, set the Actions secret `SITE_TOKEN` to a
   fine-grained token with Contents read and write access only to
   `landstrip/landstrip.github.io`.
2. Once the first deployment creates `main` in the site repository, select
   **Settings → Pages → Deploy from a branch**, `main`, `/(root)`.

The site repository holds the generated pages, artwork, fonts and `.nojekyll`.
Make changes in this workspace, not in the published files.
