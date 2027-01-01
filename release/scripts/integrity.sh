#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) 2026 Orgwide Contributors

set -euo pipefail

if [[ $# != 2 || -z $1 || -z $2 ]]; then
  printf 'usage: bash integrity.sh VERSION DIR\n' >&2
  exit 1
fi
version=$1
shopt -s dotglob nullglob
files=("$2"/*.tgz)
if ((${#files[@]} != 8)); then
  printf 'expected eight Landstrip packages\n' >&2
  exit 1
fi

hashes=()
for file in "${files[@]}"; do
  name=${file##*/}
  if [[ ! -f $file || $name != landstrip-*-"$version".tgz ]]; then
    printf 'unexpected Landstrip package: %s\n' "$file" >&2
    exit 1
  fi
  name=${name#landstrip-}
  name=@landstrip/${name%-"$version".tgz}
  digest=$(openssl dgst -sha512 -binary <"$file" | openssl base64 -A)
  hashes+=(--arg "$name" "sha512-$digest")
done

scripts=$(dirname -- "$0")
stage=$(mktemp -d "${TMPDIR:-/tmp}/orgwide.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
projects=(landstrip-node pi-landstrip opencode-landstrip)
for project in "${projects[@]}"; do
  jq -eRs -L "$scripts" --arg version "$version" "${hashes[@]}" '
    include "release";
    input_filename as $file |
    read_json($file) |
    reduce ($ARGS.named | del(.version) | to_entries[]) as $pkg (.;
      "node_modules/\($pkg.key)" as $key |
      .packages[$key] |= (
        if .link then .
        elif .version != $version
        then error("\($file): wrong version for \($pkg.key)")
        else .integrity = $pkg.value end))
  ' "$project/package-lock.json" >"$stage/$project" || exit 1
done
for project in "${projects[@]}"; do
  cat "$stage/$project" >"$project/package-lock.json"
done
