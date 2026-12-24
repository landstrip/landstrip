---
layout: home.njk
title: Landstrip
---

# <img src="logo.png" width="800" height="144" alt="{{ title }}">

Restrict a command's file and network access on Linux, macOS or Windows.

Landstrip is experimental. Use an additional isolation boundary for untrusted
code.

## Installation

```sh
npm install --save-dev @landstrip/landstrip
```

## Running commands

Use `run` for foreground commands or `start` for background jobs. Set timeouts
and [resource limits][resources] in the [launch settings][launch].

## Sandboxing

Select a [shield][shields] to enforce an access policy. Without a shield,
Landstrip does not enforce file or network rules.

## Documentation

- [Usage and examples][usage]
- [Command manual][manual] and [policy reference][policy]
- [Pi][pi] and [OpenCode][opencode] extensions
- [Source code][source] and [release {{ version }}][release]

[shields]: landstrip.1.html#SHIELDS
[resources]: landstrip.1.html#Resource_limits
[usage]: {{repo}}/tree/{{version}}#usage
[manual]: landstrip.1.html
[launch]: landstrip.1.html#LAUNCH
[policy]: landstrip.1.html#POLICY
[pi]: {{repo}}/tree/{{version}}/packages/pi-landstrip
[opencode]: {{repo}}/tree/{{version}}/packages/opencode-landstrip
[source]: {{repo}}
[release]: {{repo}}/releases/tag/{{version}}
