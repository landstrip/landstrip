#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (c) 2026 Orgwide Contributors

set -euo pipefail

scripts=$(dirname -- "$0")
manual=landstrip/man/man1/landstrip.1
version=$(jq -erRs -L "$scripts" --rawfile page "$manual" \
  --arg manual "$manual" '
  include "release";
  read_json("cargo metadata") |
  if (.packages | type) != "array" or
     (.workspace_members | type) != "array"
  then error("cargo metadata: expected packages and " +
             "workspace_members arrays")
  else . end |
  .workspace_members as $ids |
  [.packages[] | select(.id as $id | $ids | index($id))] as $members |
  [$members[] | select(.name == "landstrip")][0].version as $version |
  if ($version | type) != "string" or
     ($version | test("^[0-9]+\\.[0-9]+\\.[0-9]+\\z") | not)
  then error("landstrip/Cargo.toml: expected workspace package " +
             "landstrip version X.Y.Z")
  else . end |
  ($members[] | select(.version != $version) |
    error("\(.manifest_path): \(.name) version must be \($version)")),
  ("^\\.TH LANDSTRIP 1 [0-9]{4}-[0-9]{2}-[0-9]{2} " +
   "\"landstrip (?<version>[^\"]+)\"\\r?$") as $header |
  if [$page | split("\n")[] | capture($header)][0].version != $version
  then error("\($manual): expected .TH header for landstrip \($version)")
  else $version end
') || exit 1

node=landstrip-node
if [[ $# != 2 || $1 == "$2" || $1 == "$node" || $2 == "$node" ]]; then
  printf 'expected two distinct extension directories\n' >&2
  exit 1
fi

targets=({darwin,linux,win32}-{arm64,x64})
files=()
for dir in "$node"/packages/landstrip-{cli,api} \
           "${targets[@]/#/$node/npm/}"; do
  files+=(--rawfile "$dir/package.json" "$dir/package.json")
done
for dir in "$node" "$@"; do
  files+=(--rawfile "$dir/package.json" "$dir/package.json"
          --rawfile "$dir/package-lock.json" "$dir/package-lock.json")
done

jq -n -L "$scripts" --arg version "$version" --arg node "$node" \
  --arg targets "${targets[*]}" "${files[@]}" --args '
  include "release";
  def json($file): $ARGS.named[$file] | read_json($file);
  def field($key): if has($key) then .[$key] | tojson else "undefined" end;

  # Compare presence as well as value: null is not an omitted field.
  def check($source; $spec; $fields):
    if type != "object" then error("\($source): missing package record")
    elif .link then error("\($source): unexpected link")
    elif .private and $spec.name != $node
    then error("\($source): private package")
    else . end |
    ($spec + {version: $version}) as $want |
    reduce (["version", "name"] + $fields)[] as $key (.;
      if has($key) == ($want | has($key)) and .[$key] == $want[$key]
      then . else error("\($source): \($key): expected " +
        "\($want | field($key)), got \(field($key))") end);

  "@landstrip/landstrip" as $cli |
  "\($cli)-api" as $api |
  [$targets | split(" ")[] | . as $target | split("-") |
    {dir: "npm/\($target)", fields: ["os", "cpu"],
     spec: {name: "\($cli)-\($target)", os: [.[0]], cpu: [.[1]]}}
  ] as $platforms |
  (reduce $platforms[] as $p ({}; .[$p.spec.name] = $version)) as $pins |
  ([{dir: "packages/landstrip-cli",
     fields: ["main", "bin", "optionalDependencies"],
     spec: {name: $cli, main: "lib/index.js",
            bin: {landstrip: "bin/landstrip.js"},
            optionalDependencies: $pins}},
    {dir: "packages/landstrip-api",
     fields: ["bin", "optionalDependencies"],
     spec: {name: $api}}] + $platforms) as $manifests |
  [$manifests[] | . as $m | "\($node)/\(.dir)/package.json" as $file |
    json($file) | check($file; $m.spec; $m.fields) |
    if .name == $api and .dependencies[$cli] != $version
    then error("\($file): expected \($cli)@\($version)")
    elif $m.spec.os then
      (if .os[0] == "win32" then "bin/landstrip.exe"
       else "bin/landstrip" end) as $binary |
      if (.files | type) != "array" or (.files | index($binary) | not)
      then error("\($file): files must include \($binary)") else . end
    else . end |
    {dir: $m.dir, pkg: .}
  ] as $packages |

  def check_lock($file; $project; $entries; $package):
    $package.dir as $dir | $package.pkg as $pkg |
    ["bin", "dependencies", "optionalDependencies", "os", "cpu"] as $keys |
    "node_modules/\($pkg.name)" as $key |
    "\($file): \($key)" as $source |
    $entries[$key] as $entry |
    if $project == $node and ($dir | startswith("packages/")) then
      if $entry.link != true or $entry.resolved != $dir
      then error("\($source): expected link resolved to \($dir)")
      else $entries[$dir] | check("\($file): \($dir)"; $pkg; $keys) end
    else
      {name: $pkg.name} + $entry | check($source; $pkg; $keys) |
      "\($pkg.name | split("/")[1])-\($version).tgz" as $filename |
      .resolved | registry($source; $filename)
    end;

  ([$node] + $ARGS.positional)[] as $project |
  "\($project)/package.json" as $manifest |
  {name: $project} as $spec |
  (json($manifest) | check($manifest; $spec; [])) as $root |
  if $project != $node and $root.dependencies[$api] != "^\($version)"
  then error("\($manifest): expected \($api)@^\($version)") else . end |
  "\($project)/package-lock.json" as $file |
  json($file) | check($file; $spec; []) | .packages as $entries |
  $entries[""] |
  check("\($file): packages[\"\"]"; $root; ["dependencies"]) |
  $packages[] | check_lock($file; $project; $entries; .) | empty
' -- "$@" || exit 1
printf '%s\n' "$version"
