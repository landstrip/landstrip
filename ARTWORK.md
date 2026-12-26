# Landstrip artwork

The copyright and [Creative Commons Attribution-ShareAlike 4.0
International][CC BY-SA 4.0] notices below apply only to the material named in
the scope column. The screenshot grants do not cover third-party interfaces or
marks shown in the screenshots.

The wordmark uses BlexMono Nerd Font, based on IBM Plex Mono. The README title
and tagline embed the site's IBM Plex Mono and IBM Plex Sans font files. IBM
Plex © 2017 IBM Corp. is licensed under the [SIL Open Font License 1.1][OFL].

The artwork license grants no trademark rights. It does not change the software
or manual licenses, or cover the 1×1 placeholder icon embedded in the [AppImage
build script].

[CC BY-SA 4.0]: https://creativecommons.org/licenses/by-sa/4.0/
[OFL]: https://openfontlicense.org/open-font-license-official-text/
[AppImage build script]: packages/landstrip/scripts/make-appimage.sh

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
| [Landstrip wordmark](packages/landstrip.github.io/logo.png)                           | © 2026 Jarkko Sakkinen | CC-BY-SA-4.0 | Wordmark                               |
| [Landstrip — Vieras](packages/landstrip.github.io/src/landstrip.png)                  | © 2026 Jarkko Sakkinen | CC-BY-SA-4.0 | Vieras illustration                    |
| [Site header logo](packages/landstrip.github.io/src/landstrip-shield.png)              | © 2026 Jarkko Sakkinen | CC-BY-SA-4.0 | Header logo artwork                    |
| [README title](packages/landstrip.github.io/readme-title.svg)                         | © 2026 Jarkko Sakkinen | CC-BY-SA-4.0 | Title layout and type                   |
| [README tagline](packages/landstrip.github.io/readme-tagline.svg)                     | © 2026 Jarkko Sakkinen | CC-BY-SA-4.0 | Tagline layout and type                 |
| [Browser tab icon](packages/landstrip.github.io/src/landstrip.ico)                     | © 2026 Jarkko Sakkinen | CC-BY-SA-4.0 | Icon derived from the header logo      |
| [Landstrip — Mökkivieras](packages/landstrip.github.io/src/landstrip-mokkivieras.svg) | © 2026 Jarkko Sakkinen | CC-BY-SA-4.0 | Mökkivieras illustration               |
| [Job lifecycle diagram](packages/landstrip/docs/job-lifecycle.svg)                  | © 2026 Jarkko Sakkinen | CC-BY-SA-4.0 | Job lifecycle diagram                  |
| [Architecture diagram](README.md)                                                     | © 2026 Jarkko Sakkinen | CC-BY-SA-4.0 | Mermaid diagram only                   |
| [Pi screenshot](packages/pi-landstrip/screenshot.png)                                 | © 2026 Jarkko Sakkinen | CC-BY-SA-4.0 | Acme demo material only                |
| [OpenCode screenshot](packages/opencode-landstrip/screenshot.png)                     | © 2026 Jarkko Sakkinen | CC-BY-SA-4.0 | Acme demo material only                |
