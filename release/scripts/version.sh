#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) 2026 Orgwide Contributors

set -euo pipefail

if [[ $# != 2 || -z $1 || -z $2 ]]; then
  printf 'usage: bash version.sh CURRENT NEXT\n' >&2
  exit 1
fi
current=$1
next=$2
scripts=$(dirname -- "$0")
stage=$(mktemp -d "${TMPDIR:-/tmp}/orgwide.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT

# Prepare all replacements before changing any peer.
cargo=landstrip/Cargo.toml
manual=landstrip/man/man1/landstrip.1
jq -jRs --arg current "$current" --arg next "$next" '
  gsub("(?<prefix>(?:\\A|\\n)(?:landstrip-[\\w-]+ = \\{ )?version = \")" +
       "(?<value>[^\"]+)\"";
    if .value != $current
    then error("\(input_filename): expected \($current), got \(.value)")
    else "\(.prefix)\($next)\"" end)
' "$cargo" >"$stage/cargo" || exit 1
jq -jRs --arg next "$next" '
  (now | strftime("%Y-%m-%d")) as $date |
  sub("(?<start>\\A|\\n)\\.TH LANDSTRIP 1 [^\\r\\n]*";
      "\(.start).TH LANDSTRIP 1 \($date) \"landstrip \($next)\"")
' "$manual" >"$stage/manual" || exit 1

node=landstrip-node
cli=$node/packages/landstrip-cli/package.json
api=$node/packages/landstrip-api/package.json
files=("$cli" "$api")
targets=$(jq -erRs -L "$scripts" '
  include "release";
  read_json(input_filename) | .name as $cli |
  .optionalDependencies | keys_unsorted[] | ltrimstr($cli + "-") |
  if test("^[a-z0-9-]+\\z") then . else error("invalid platform: " + .) end
' "$cli") || exit 1
while IFS= read -r target; do
  files+=("$node/npm/$target/package.json")
done <<<"$targets"
for project in "$node" pi-landstrip opencode-landstrip; do
  files+=("$project"/package{,-lock}.json)
done

for file in "${files[@]}"; do
  mkdir -p "$stage/${file%/*}"
  jq -eRs -L "$scripts" --arg current "$current" --arg next "$next" \
    --rawfile launcher "$cli" --rawfile client "$api" '
    include "release";
    input_filename as $file |
    ($launcher | fromjson) as $manifest |
    $manifest.name as $cli | ($client | fromjson | .name) as $api |
    ($manifest.optionalDependencies | map_values($next)) as $pins |

    def bump:
      if type != "object" then error("\($file): missing package record")
      else .version = $next end;
    def pin($name; $value):
      if (.dependencies | type) != "object"
      then error("\($file): expected dependencies")
      else .dependencies[$name] = $value end;
    def root:
      if $file | startswith("landstrip-node/") then .
      else pin($api; "^\($next)") end;
    def package($name):
      if $name == $cli then .optionalDependencies = $pins
      elif $name == $api then pin($cli; $next)
      else . end;
    def lock($name):
      "node_modules/\($name)" as $key |
      if .[$key].link then
        .[$key].resolved as $path | .[$path] |= (bump | package($name))
      else
        ($name | split("/")[1]) as $base |
        "\($base)-\($current).tgz" as $old |
        .[$key] |= (bump | package($name) |
          .resolved |= (registry("\($file): \($key)"; $old) +
                        "\($base)-\($next).tgz") |
          del(.integrity))
      end;

    read_json($file) | bump |
    if $file | endswith("/package-lock.json") then
      .packages |= (.[""] |= (bump | root) |
        reduce ($cli, $api, ($pins | keys_unsorted[])) as $name
          (.; lock($name)))
    else root | package(.name) end
  ' "$file" >"$stage/$file" || exit 1
done

cat "$stage/cargo" >"$cargo"
cat "$stage/manual" >"$manual"
for file in "${files[@]}"; do
  cat "$stage/$file" >"$file"
done
