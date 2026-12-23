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

## Publishing

When `make publish` makes a release public, `publish-site.yml` builds the site
from the signed tag. Only the latest stable release updates the site. To retry
an unsuccessful deployment, rerun the workflow rather than publishing again.

1. In `landstrip/landstrip`, set the Actions secret `SITE_TOKEN` to a
   fine-grained token with Contents read and write access only to
   `landstrip/landstrip.github.io`.
2. Once the first deployment creates `main` in the site repository, select
   **Settings → Pages → Deploy from a branch**, `main`, `/(root)`.

The site repository holds both HTML pages, both PNGs and `.nojekyll`. Make
changes in this workspace, not in the published files.
