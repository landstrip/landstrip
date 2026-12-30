# Landstrip artwork

The copyright and [Creative Commons Attribution-ShareAlike 4.0
International][CC BY-SA 4.0] notices below apply only to the material named in
the scope column.

The README title and tagline embed the site's IBM Plex Mono and IBM Plex Sans
font files. IBM Plex © 2017 IBM Corp. is licensed under the [SIL Open Font
License 1.1][OFL].

The artwork license grants no trademark rights. It does not change the software
or manual licenses, or cover the 1×1 placeholder icon embedded in the [AppImage
build script].

[CC BY-SA 4.0]: https://creativecommons.org/licenses/by-sa/4.0/
[OFL]: https://openfontlicense.org/open-font-license-official-text/
[AppImage build script]: scripts/make-appimage.sh

## Checking notices

Run `make check-artwork` before adding, moving, or removing artwork. The check
covers files with common raster or vector image extensions (including PNG, SVG,
and ICO) that Git tracks or sees as unignored additions. It also checks the
Mermaid diagram in the root README; it does not scan for other inline artwork.

Keep one row per path in the table below. Use an inline Markdown link to the
exact repository-relative path (wrap a path with spaces in `<` and `>`), a
`© YEAR HOLDER` copyright notice, the SPDX identifier `CC-BY-SA-4.0`, and the
scope of the grant. The check catches missing, malformed, duplicate, and stale
entries. It checks declarations, not ownership or licensing rights, and does not
require embedded metadata.

## Artwork notices

| Artwork                                                                               | Copyright              | License      | Scope                                  |
| ------------------------------------------------------------------------------------- | ---------------------- | ------------ | -------------------------------------- |
| [Site and README header logo](artwork/landstrip-shield.png)                           | © 2026 Jarkko Sakkinen | CC-BY-SA-4.0 | Header logo artwork                    |
| [README title](artwork/readme-title.svg)                                              | © 2026 Jarkko Sakkinen | CC-BY-SA-4.0 | Title layout and type                   |
| [README tagline](artwork/readme-tagline.svg)                                          | © 2026 Jarkko Sakkinen | CC-BY-SA-4.0 | Tagline layout and type                 |
| [Job lifecycle diagram](docs/job-lifecycle.svg)                                        | © 2026 Jarkko Sakkinen | CC-BY-SA-4.0 | Job lifecycle diagram                  |
| [Architecture diagram](README.md)                                                     | © 2026 Jarkko Sakkinen | CC-BY-SA-4.0 | Mermaid diagram only                   |
