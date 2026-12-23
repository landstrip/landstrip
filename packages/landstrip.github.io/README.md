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
