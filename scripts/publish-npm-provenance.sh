#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) Jarkko Sakkinen 2026

set -euo pipefail

mode="${1:-}"
version="${2:-}"
assets="${3:-}"
[[ "$mode" == verify || "$mode" == preflight || "$mode" == publish || "$mode" == check ]] \
  || { printf 'usage: %s verify|preflight|publish|check VERSION ASSET_DIR\n' "$0" >&2; exit 1; }
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && -d "$assets" ]] \
  || { printf 'invalid version or asset directory\n' >&2; exit 1; }

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"
# shellcheck source=sha256.sh
source scripts/sha256.sh
NODE="${NODE:-node}"
NPM="${NPM:-npm}"
FILE="${FILE:-file}"

verify_appimage() {
  local platform="$1" archive="$2" arch description digest
  local image="$assets/landstrip-$version-$platform.AppImage"

  [[ -f "$image" && -f "$image.sha256" && -f "$image.commit" ]] \
    || { printf 'missing AppImage or sidecars: %s\n' "$image" >&2; exit 1; }
  digest="$(sha256_digest "$image")"
  [[ "$(<"$image.sha256")" == "$digest  ${image##*/}" ]] \
    || { printf 'checksum mismatch: %s\n' "$image" >&2; exit 1; }
  [[ "$(<"$image.commit")" == "$tag_commit" ]] \
    || { printf '%s was not built from tag %s\n' "$image" "$version" >&2; exit 1; }

  case "$platform" in
    linux-x64) arch=x86-64 ;;
    linux-arm64) arch=aarch64 ;;
    *) printf 'unsupported Linux platform: %s\n' "$platform" >&2; exit 1 ;;
  esac
  description="$("$FILE" -b "$image")"
  [[ "$(printf '%s' "$description" | tr '[:upper:]' '[:lower:]')" == "elf 64-bit lsb"*"$arch"* ]] \
    || { printf 'wrong architecture for %s: %s\n' "$image" "$description" >&2; exit 1; }
  [[ "$(od -An -tx1 -j8 -N3 "$image" | tr -d '[:space:]')" == 414902 ]] \
    || { printf '%s is not a type-2 AppImage\n' "$image" >&2; exit 1; }
  tar -xOzf "$archive" package/bin/landstrip | cmp -s - "$image" \
    || { printf 'binary in %s differs from %s\n' "$archive" "$image" >&2; exit 1; }
}

tag_commit="$(git rev-parse --verify "refs/tags/$version^{commit}")"

platforms=(npm/*)
core=(packages/landstrip-cli packages/landstrip-api)
extension_list="$(scripts/test-extensions.sh --list)"
[[ -n "$extension_list" ]] || { printf 'no extension workspaces found\n' >&2; exit 1; }
extensions=()
while IFS= read -r extension_dir; do
  extensions+=("$extension_dir")
done <<<"$extension_list"
package_dirs=("${platforms[@]}" "${core[@]}" "${extensions[@]}")

names=()
archives=()
unique_dirs=0
for index in "${!package_dirs[@]}"; do
  package_dir="${package_dirs[index]}"
  [[ -f "$package_dir/package.json" ]] || { printf 'missing %s/package.json\n' "$package_dir" >&2; exit 1; }
  name="$($NODE -p "require('./$package_dir/package.json').name")"
  [[ "$($NODE -p "require('./$package_dir/package.json').version")" == "$version" ]] \
    || { printf 'source package version mismatch: %s\n' "$name" >&2; exit 1; }
  file="${name#@}"
  file="${file//\//-}-$version.tgz"
  path="$assets/$file"
  [[ -f "$path" && -f "$path.sha256" ]] \
    || { printf 'missing npm tarball or checksum: %s\n' "$file" >&2; exit 1; }
  expected="$(sha256_digest "$path")  $file"
  [[ "$(<"$path.sha256")" == "$expected" ]] \
    || { printf 'checksum mismatch: %s\n' "$file" >&2; exit 1; }
  tar -xOf "$path" package/package.json | "$NODE" -e '
    const { execFileSync } = require("node:child_process");
    const [name, version, file, tagManifest] = process.argv.slice(1);
    const tagged = JSON.parse(execFileSync("git", ["cat-file", "blob", tagManifest], { encoding: "utf8" }));
    const repositoryUrl = tagged?.repository?.url;
    if (typeof repositoryUrl !== "string" || repositoryUrl.length === 0) {
      console.error("tagged package manifest requires a nonempty repository.url:", tagManifest);
      process.exit(1);
    }
    let data = "";
    process.stdin.on("data", chunk => data += chunk);
    process.stdin.on("end", () => {
      const pkg = JSON.parse(data);
      if (pkg.name !== name || pkg.version !== version || pkg.repository?.url !== repositoryUrl) {
        console.error("tarball package metadata does not match tag:", file);
        process.exitCode = 1;
      }
    });
  ' "$name" "$version" "$file" "$tag_commit:$package_dir/package.json"
  if [[ "$package_dir" == npm/linux-* ]]; then
    verify_appimage "${package_dir#npm/}" "$path"
  fi
  names[index]="$name"
  archives[index]="$path"

  # Repeated workspace paths still count as one release input.
  for previous in "${package_dirs[@]:0:index}"; do
    [[ "$package_dir" != "$previous" ]] || continue 2
  done
  ((unique_dirs += 1))
done

# Do not silently ignore extra or missing release inputs.
count=0
sidecar_count=0
for path in "$assets"/*.tgz; do
  [[ -f "$path" ]] || continue
  ((count += 1))
done
for path in "$assets"/*.tgz.sha256; do
  [[ -f "$path" ]] || continue
  ((sidecar_count += 1))
done
[[ "$count" -eq "$unique_dirs" && "$sidecar_count" -eq "$count" ]] \
  || { printf 'unexpected npm tarballs or checksums in %s\n' "$assets" >&2; exit 1; }
[[ "$mode" != verify ]] || exit 0

check_published() {
  local name="$1" file="$2" output digest error_file="$2.view-error"
  digest="$($NODE -e 'const fs=require("fs"),crypto=require("crypto");process.stdout.write("sha512-"+crypto.createHash("sha512").update(fs.readFileSync(process.argv[1])).digest("base64"))' "$file")" || return 2
  if ! output="$($NPM view "$name@$version" dist --json --prefer-online --fetch-retries=0 2>"$error_file")"; then
    if grep -q E404 "$error_file"; then return 1; fi
    printf 'npm registry query failed for %s@%s\n' "$name" "$version" >&2
    command cat "$error_file" >&2
    return 2
  fi
  printf '%s' "$output" | "$NODE" -e '
    let data="";
    process.stdin.on("data", part => data += part);
    process.stdin.on("end", () => {
      let dist;
      try {
        dist = JSON.parse(data);
      } catch (error) {
        console.error("invalid npm registry metadata:", process.argv[2], error.message);
        process.exitCode = 2;
        return;
      }
      if (dist?.integrity !== process.argv[1] ||
          dist?.attestations?.provenance?.predicateType !== "https://slsa.dev/provenance/v1") {
        console.error("published npm package integrity or provenance differs:", process.argv[2]);
        process.exitCode = 2;
      } else if (process.argv[3] === "check") {
        const { tarball, integrity } = dist;
        console.log(JSON.stringify({ spec: process.argv[2], tarball, integrity }));
      }
    });
  ' "$digest" "$name@$version" "$mode" || return 2
}

publish_package() {
  local name="${names[$1]}" path="${archives[$1]}" status=0 attempt
  local publish_error="$path.publish-error"

  check_published "$name" "$path" || status=$?
  if ((status == 0)); then
    printf '%s@%s is already published\n' "$name" "$version"
    return 0
  fi
  ((status == 1)) || return "$status"

  status=0
  "$NPM" publish "$path" --access public --provenance 2>"$publish_error" || status=$?
  command cat "$publish_error" >&2
  if ((status != 0)); then
    if ! grep -Fq 'npm error code E409' "$publish_error" ||
       ! grep -Fq "Cannot publish over previously staged version \"$version\"." "$publish_error"; then
      return "$status"
    fi
    printf 'already staged; waiting for registry verification: %s@%s\n' "$name" "$version"
  fi
  for attempt in {1..60}; do
    status=0
    check_published "$name" "$path" || status=$?
    ((status == 1)) || return "$status"
    ((attempt < 60)) || break
    printf 'waiting for registry visibility: %s@%s (attempt %s/60)\n' "$name" "$version" "$attempt"
    sleep 10
  done
  printf 'npm package not available: %s@%s\n' "$name" "$version" >&2
  return 1
}

publish_parallel() {
  local index start="$1" end="$2" pid result=0
  local -a pids=()
  for ((index = start; index < end; index++)); do
    publish_package "$index" &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do
    wait "$pid" || result=$?
  done
  return "$result"
}

if [[ "$mode" == publish ]]; then
  platform_end="${#platforms[@]}"
  core_end=$((platform_end + ${#core[@]}))
  publish_parallel 0 "$platform_end"
  for ((index = platform_end; index < core_end; index++)); do
    publish_package "$index"
  done
  publish_parallel "$core_end" "${#package_dirs[@]}"
  exit 0
fi

readonly npm_unpublished=75
result=0
for index in "${!package_dirs[@]}"; do
  name="${names[index]}"
  status=0
  check_published "$name" "${archives[index]}" || status=$?
  ((status == 0 || status == 1)) || exit "$status"
  [[ "$mode" == check ]] || continue
  if ((status == 0)); then
    printf '%s@%s is already published\n' "$name" "$version" >&2
  else
    result=$npm_unpublished
  fi
done
exit "$result"
