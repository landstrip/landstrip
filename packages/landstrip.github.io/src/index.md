---
layout: home.njk
title: Landstrip
---

# <img src="logo.png" width="800" height="144" alt="{{ title }}">

Landstrip runs commands on Linux, macOS and Windows. It manages each command's
process tree, applies the [resource limits][resources] you set, and uses
optional [shields][shields] to restrict file and network access.

Landstrip is experimental. Use an additional isolation boundary for untrusted
code.

## Installation

```sh
npm install --save-dev @landstrip/landstrip
```

## Sandboxing

Use `--shield` to select a shield for your platform. Load a JSON
[policy][policy] with `--policy`. For YAML, add `--policy-format yaml`.

- Linux: `container`, `machine`, or both
- macOS: `seatbelt`
- Windows: `appcontainer` or `restricted-user`

## Documentation

- [Usage and examples][usage]
- [Command manual][manual] and [policy reference][policy]
- [Pi][pi] and [OpenCode][opencode] extensions
- [Source code][source] and [release {{ version }}][release]

[shields]: landstrip.1.html#SHIELDS
[resources]: landstrip.1.html#Resource_limits
[usage]: {{repo}}/tree/{{version}}#usage
[manual]: landstrip.1.html
[policy]: landstrip.1.html#POLICY
[pi]: {{repo}}/tree/{{version}}/packages/pi-landstrip
[opencode]: {{repo}}/tree/{{version}}/packages/opencode-landstrip
[source]: {{repo}}
[release]: {{repo}}/releases/tag/{{version}}
