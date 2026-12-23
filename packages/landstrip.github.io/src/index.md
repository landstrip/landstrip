---
layout: home.njk
title: Landstrip
---

# <img src="logo.png" width="800" height="144" alt="{{ title }}">

Landstrip runs and supervises a command on Linux, macOS or Windows. By default,
it does not restrict file or network access.

Landstrip is experimental. Use an additional isolation boundary for untrusted
code.

## Installation

```sh
npm install --save-dev @landstrip/landstrip
```

## Sandboxing

To enable sandboxing, select a [shield][shields] with `--shield`. A JSON or YAML
policy controls file and network access.

- Linux: `container`, `machine`, or both
- macOS: `seatbelt`
- Windows: `appcontainer` or `restricted-user`

## Documentation

- [Usage and examples][usage]
- [Command manual][manual] and [policy reference][policy]
- [Pi][pi] and [OpenCode][opencode] extensions
- [Source code][source] and [release {{ version }}][release]

[shields]: landstrip.1.html#SHIELDS
[usage]: {{repo}}/tree/{{version}}#usage
[manual]: landstrip.1.html
[policy]: landstrip.1.html#POLICY
[pi]: {{repo}}/tree/{{version}}/packages/pi-landstrip
[opencode]: {{repo}}/tree/{{version}}/packages/opencode-landstrip
[source]: {{repo}}
[release]: {{repo}}/releases/tag/{{version}}
