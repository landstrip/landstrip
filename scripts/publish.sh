#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) Landstrip Contributors
# The json filters use jq variables, not shell expansions.
# shellcheck disable=SC2016

set -euo pipefail
unset CDPATH GLOBIGNORE
shopt -s dotglob nullglob
export LC_ALL=C

scripts=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=sha256.sh
source "$scripts/sha256.sh"

CARGO=${CARGO-cargo}
CURL=${CURL-curl}
GH=${GH-gh}
GIT=${GIT-git}
TAR=${TAR-tar}
export GH_HOST=github.com GH_REPO=landstrip/landstrip GH_NO_UPDATE_NOTIFIER=1
export GIT_NO_REPLACE_OBJECTS=1

crates=(
  landstrip-sandbox landstrip-protocol landstrip-linux landstrip-container
  landstrip-machine landstrip-apple landstrip-windows landstrip
)
names=()
sums=()
manifest=
head=
packages=()
pending=()

die() {
  printf 'publish: %s\n' "$1" >&2
  exit 1
}

# Remotes and credential providers can include secrets in either stream.
run() {
  local action=$2 hint=
  if [[ $action == release ]]; then action="release $3"; fi
  if [[ $action == owner ]]; then hint='; check crates.io access and Cargo credentials'; fi
  command "$@" 2>/dev/null || die "$1 $action failed ($?)$hint"
}

# Reject NULs before command substitution can silently drop them.
git_text() {
  run "$GIT" "$@" | jq -Rrse '
    select(utf8bytelength <= 16777216 and index("\u0000") == null) | sub("\\s+\\z"; "")
  ' 2>/dev/null || die "invalid Git $1 output"
}

# Parse one complete document, or one per index line. jq also accepts non-JSON
# numbers (NaN, Infinity, leading zeroes), so check the tokens before fromjson.
json() {
  local filter=$1
  shift
  jq -Rrse '
    def parse:
      if test("(?x)\\A(?:
          [\\x20\\t\\r\\n{}\\[\\]:,] | true | false | null |
          \"(?:[^\"\\\\\\x00-\\x1f]++|\\\\[^\\x00-\\x1f])*+\" |
          -?(?:0|[1-9][0-9]*+)(?:\\.[0-9]++)?(?:[eE][+-]?[0-9]++)?(?![0-9])
        )*+\\z") then fromjson else error("invalid JSON") end;
    select(utf8bytelength <= 16777216) | '"$filter" "$@" 2>/dev/null
}

digest() {
  local sum
  sum=$(sha256_digest "$1" 2>/dev/null) || die 'SHA-256 failed'
  [[ $sum =~ ^[0-9a-f]{64}$ ]] || die 'invalid SHA-256 digest'
  printf '%s\n' "$sum"
}

checkout() {
  local revision status
  revision=$(git_text rev-parse HEAD)
  [[ $revision =~ ^[0-9a-f]{40}$ ]] || die 'expected a full source commit ID'
  status=$(git_text --no-optional-locks status --porcelain --untracked-files=all)
  [[ -z $status ]] || die 'the release checkout must be clean'
  [[ -z $head || $revision == "$head" ]] || die 'HEAD changed during publication'
  head=$revision
}

stage_assets() {
  local os arch suffix file name sum file_sum files i
  while [[ $assets == */ && $assets != / ]]; do assets=${assets%/}; done
  [[ $assets == /* && -d $assets && ! -L $assets ]] || die 'expected an absolute ASSETS directory'
  mkdir "$stage"
  for os in darwin linux win32; do
    suffix=tar.gz
    if [[ $os == linux ]]; then suffix=AppImage; fi
    for arch in arm64 x64; do
      file="landstrip-$version-$os-$arch.$suffix"
      for name in "$file" "$file.commit" "$file.sha256"; do
        [[ -f $assets/$name && ! -L $assets/$name && -s $assets/$name ]] || die "invalid asset: $name"
        cp "$assets/$name" "$stage/$name"
        sum=$(digest "$stage/$name")
        if [[ $name == "$file" ]]; then file_sum=$sum; fi
        names+=("$name")
        sums+=("$sum")
        manifest+="$sum  $name"$'\n'
      done
      printf '%s\n' "$head" | cmp -s - "$stage/$file.commit" || die "wrong source commit for $file"
      printf '%s  %s\n' "$file_sum" "$file" | cmp -s - "$stage/$file.sha256" ||
        die "wrong SHA-256 receipt for $file"
    done
  done
  files=("$assets"/*)
  [[ ${#files[@]} == "${#names[@]}" ]] ||
    die 'expected exactly six native packages and both receipts for each in ASSETS'
  for i in "${!names[@]}"; do
    [[ ${files[i]} == "$assets/${names[i]}" ]] || die 'unexpected asset name'
  done
}

verify_tag() {
  local ref=refs/tags/$version object remote
  object=$(git_text rev-parse --verify "$ref")
  [[ $object =~ ^[0-9a-f]{40}$ ]] || die "invalid tag object for $ref"
  run "$GIT" verify-tag "$object" >/dev/null
  run "$GIT" cat-file tag "$object" |
    jq -Rse --arg head "$head" --arg version "$version" --arg manifest "$manifest" '
      select(utf8bytelength <= 16777216) |
      select(startswith("object \($head)\ntype commit\ntag \($version)\n")) |
      select(index("\n\n") != null and index("\u0000") == null) |
      .[index("\n\n") + 1:] | split("\n-----BEGIN ")[0] | split("\n") |
      map(select(test("^\\s*landstrip:"))) == ["landstrip: \($head)"] and
      map(select(test("^\\s*[0-9a-fA-F]{64}\\s"))) == ($manifest | rtrimstr("\n") | split("\n"))
    ' >/dev/null 2>&1 || die "invalid signed revision or asset manifest in $ref"

  remote=$(git_text ls-remote --refs origin "$ref")
  [[ $remote == "$object"$'\t'"$ref" ]] || die "origin does not have the same $ref"
  # A verified object can still exist after the GitHub ref has moved.
  run "$GH" api "repos/$GH_REPO/git/ref/tags/$version" |
    json 'parse | .ref == $ref and .object.type == "tag" and .object.sha == $object' \
      --arg ref "$ref" --arg object "$object" >/dev/null || die "GitHub does not have the same $ref"
  run "$GH" api "repos/$GH_REPO/git/tags/$object" |
    json 'parse | .sha == $object and .tag == $version and .verification.verified == true and
      .object.type == "commit" and .object.sha == $head' \
      --arg object "$object" --arg version "$version" --arg head "$head" >/dev/null ||
    die "GitHub has not verified $ref"
}

prepare_crates() {
  local dir=$work/package archives name id archive
  # Package together so dependencies resolve before the first upload.
  run "$CARGO" package --locked --workspace --registry crates-io --no-verify --target-dir "$work" >/dev/null
  archives=("$dir"/*.crate)
  [[ ${#archives[@]} == "${#crates[@]}" ]] || die 'unexpected workspace package count'
  for name in "${crates[@]}"; do
    id=$name-$version
    archive=$dir/$id.crate
    [[ -f $archive && ! -L $archive && -s $archive ]] || die "expected workspace package $id"
    run "$TAR" -xOzf "$archive" "$id/.cargo_vcs_info.json" |
      json 'parse | .git.sha1 == $head and (.git.dirty == false or (.git | has("dirty") | not))' \
        --arg head "$head" >/dev/null || die "wrong packaged revision for $name"
    packages+=("$(digest "$archive")")
  done
}

registry_state() {
  local name=$1 sum=$2 state status index
  index=$(mktemp "$work/index-XXXXXXXX") || die "cannot stage crates.io index for $name"
  status=$(command "$CURL" -q --silent --output "$index" --write-out '%{http_code}' \
    "https://index.crates.io/la/nd/$name" 2>/dev/null) ||
    die "crates.io index request failed for $name (curl $?)"
  [[ $status =~ ^[0-9]{3}$ ]] || die "invalid crates.io index status for $name"
  if [[ $status == 404 ]]; then
    status=$(command "$CURL" -q --silent --output "$index.api" --write-out '%{http_code}' \
      --user-agent "landstrip-release/$version (https://github.com/landstrip/landstrip)" \
      "https://crates.io/api/v1/crates/$name" 2>/dev/null) ||
      die "crates.io API request failed for $name (curl $?)"
    [[ $status =~ ^[0-9]{3}$ ]] || die "invalid crates.io API status for $name"
    [[ $status == 404 ]] || die "crates.io index missing for $name but API returned HTTP $status"
    json 'parse == {errors: [{detail: "crate `\($name)` does not exist"}]}' \
      --arg name "$name" <"$index.api" >/dev/null ||
      die "crates.io API did not confirm that $name is missing"
    printf 'pending\n'
    return
  fi
  [[ $status == 200 ]] || die "crates.io index returned HTTP $status for $name"
  state=$(
    json '
      rtrimstr("\n") | split("\n") | map(parse) |
      select(length > 0 and all(.[]; .name == $name and (.vers | type == "string") and
        (.cksum | test("\\A[0-9a-f]{64}\\z")) and (.yanked | type == "boolean"))) |
      map(select(.vers == $version)) |
      if length == 0 then "pending"
      elif length == 1 and .[0].yanked == false and .[0].cksum == $sum then "published"
      else "conflict" end
    ' --arg name "$name" --arg version "$version" --arg sum "$sum" <"$index"
  ) || die "invalid crates.io index for $name"
  [[ $state == pending || $state == published ]] ||
    die "crates.io has different or yanked content for $name@$version"
  printf '%s\n' "$state"
}

inspect_release() {
  local statuses view dir files=() i name count=0 sum
  release=absent
  missing=()
  # Only this exact gh failure means it is safe to create a draft.
  if ! "$GH" release view "$version" --json tagName,isDraft,assets 2>&1 >"$work/view" |
    jq -Rs 'test("\\A\\s*release not found\\s*\\z")' >"$work/not-found" 2>/dev/null; then
    statuses=("${PIPESTATUS[@]}")
    [[ ${statuses[0]} == 1 && ${statuses[1]} == 0 && $(<"$work/not-found") == true ]] ||
      die 'gh release view failed'
    return
  fi
  view=$(json '
    parse | select(.tagName == $version and (.isDraft | type == "boolean") and
      (.assets | type == "array")) |
    [.assets[].name] as $names |
    select(($names | unique | length) == ($names | length) and ($names - $ARGS.positional) == []) |
    (if .isDraft then "draft" else "public" end), $names[]
  ' --arg version "$version" --args "${names[@]}" <"$work/view") ||
    die 'invalid GitHub release metadata or assets'
  release=${view%%$'\n'*}
  if [[ $view == *$'\n'* ]]; then
    dir=$(mktemp -d "$work/download-XXXXXXXX")
    run "$GH" release download "$version" --dir "$dir" >/dev/null
    files=("$dir"/*)
  fi
  for i in "${!names[@]}"; do
    name=${names[i]}
    if [[ $'\n'$view$'\n' != *$'\n'"$name"$'\n'* ]]; then
      missing+=("$stage/$name")
      continue
    fi
    [[ ${files[count]-} == "$dir/$name" && -f $dir/$name && ! -L $dir/$name ]] ||
      die 'unexpected downloaded asset'
    sum=$(digest "$dir/$name")
    [[ $sum == "${sums[i]}" ]] || die "GitHub asset differs: $name"
    count=$((count + 1))
  done
  [[ $count == "${#files[@]}" ]] || die 'release assets changed during download'
  [[ $release == draft || ${#missing[@]} == 0 ]] || die 'missing assets on a public release'
}

publish() {
  local i name state
  if [[ $release == absent ]]; then
    run "$GH" release create "$version" --draft --verify-tag --notes-from-tag \
      --title "landstrip $version" >/dev/null
    inspect_release
    [[ $release == draft ]] || die 'expected a new GitHub draft'
  fi
  if (( ${#missing[@]} )); then
    run "$GH" release upload "$version" "${missing[@]}" >/dev/null
    inspect_release
    [[ $release == draft && ${#missing[@]} == 0 ]] || die 'incomplete GitHub draft after upload'
  fi
  if (( ${#pending[@]} )); then
    for i in "${pending[@]}"; do
      name=${crates[i]}
      checkout
      printf 'Publishing %s@%s\n' "$name" "$version"
      run "$CARGO" publish --locked --registry crates-io -p "$name" >/dev/null
      state=$(registry_state "$name" "${packages[i]}")
      [[ $state == published ]] || die "$name@$version not yet visible on crates.io; retry later"
    done
    inspect_release
    [[ $release == draft && ${#missing[@]} == 0 ]] || die 'GitHub draft changed during publication'
  fi
  checkout
  verify_tag
  run "$GH" release edit "$version" --tag "$version" --draft=false --verify-tag >/dev/null
  inspect_release
  [[ $release == public ]] || die 'expected a public native release'
}

mode=${1-}
version=${VERSION-}
[[ $mode == publish || $mode == publish-check ]] || die 'expected publish or publish-check'
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'expected VERSION=X.Y.Z'
[[ $# == 2 && -d $2 ]] || die 'expected a scratch directory'
for tool in "$GIT" "$GH" "$CARGO" "$CURL" "$TAR" jq cmp; do
  command -v "$tool" >/dev/null 2>&1 || die "required command not found: $tool"
done
command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 ||
  die 'required command not found: sha256sum or shasum'
root=$(git_text rev-parse --show-toplevel)
cwd=$(pwd -P)
[[ $root == "$cwd" ]] || die 'run at the repository root'
work=$(cd -- "$2" && pwd -P)
stage=$work/assets
assets=${ASSETS-$root/.git/releases/$version}
checkout
stage_assets
run "$GH" --version >/dev/null
if [[ $mode == publish ]]; then verify_tag; fi
# Let Cargo resolve credentials, including configured credential providers.
run "$CARGO" owner --registry crates-io --list landstrip >/dev/null
prepare_crates
for i in "${!crates[@]}"; do
  state=$(registry_state "${crates[i]}" "${packages[i]}")
  if [[ $state == pending ]]; then pending+=("$i"); fi
done
inspect_release
if [[ $release == public ]]; then
  (( ${#pending[@]} == 0 )) || die 'missing crates on a public release'
elif [[ $mode == publish ]]; then
  publish
fi
printf '%s: landstrip %s (%s) complete\n' "$mode" "$version" "$head"
