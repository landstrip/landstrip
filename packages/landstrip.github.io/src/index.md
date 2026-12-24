---
layout: home.njk
title: Landstrip
---

# <img src="logo.png" width="800" height="144" alt="{{ title }}">

Run a command with restricted file and network access.

Landstrip supports Linux, macOS and Windows.

Landstrip is experimental. Use an additional isolation boundary for untrusted
code.

## Installation

```sh
npm install --save-dev @landstrip/landstrip
```

## Running commands

`landstrip run` waits for the command to exit. Use `landstrip start` for a
background job. Both accept `--launch` (`-l`) with a JSON [launch file][launch]
for the working directory, timeouts and [resource limits][resources].

## Sandboxing

Use `--policy` to load a JSON [policy][policy] for file and network access. For
YAML, add `--policy-format yaml`. Select a [shield][shields] with `--shield` to
enforce the rules.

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
