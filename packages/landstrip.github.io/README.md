# landstrip.github.io

Build the site from the repository root with Node.js 24, npm and `mandoc`:

```sh
npm ci --ignore-scripts --workspace packages/landstrip.github.io
npm run build --workspace packages/landstrip.github.io
```

Open `packages/landstrip.github.io/dist/index.html` in a browser. The release
number and documentation links use the root package version. Eleventy renders
`dist/landstrip.1.html` from `packages/landstrip/man/man1/landstrip.1`. Set
`MANDOC` to override the path to `mandoc`.

The build checks local links, fragment identifiers and asset references in the
generated HTML. A broken reference fails the build before publication. External
links are not fetched.

## Fonts and artwork

The site serves IBM Plex Sans and IBM Plex Mono from `src/fonts/`. The Latin-1
WOFF2 files come from [IBM Plex at `2e90fe366fdc`][plex]; the upstream `OFL.txt`
accompanies them in the published site. No font CDN is needed.

Artwork credits are in [ARTWORK.md](../../ARTWORK.md). From the repository root,
run `make check-artwork` after adding or moving an image.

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
