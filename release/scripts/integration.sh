#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) 2026 Orgwide Contributors

set -euo pipefail

unset CDPATH GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE GIT_CONFIG
unset GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES NODE_PATH
MAKE=${MAKE:-make}
NODE=${NODE:-node}
NPM=${NPM:-npm}
TAR=${TAR:-tar}
target=${1:-integration}
extensions=(pi-landstrip opencode-landstrip)
repos=(landstrip landstrip-node "${extensions[@]}")
CARGO=${CARGO:-cargo}
site=landstrip.github.io
GH=${GH:-gh}
export LC_ALL=C
tools=()
if [[ $target == integration || $target == release ]]; then
  tools+=("$NODE" "$MAKE" bun "$TAR" "${FILE:-file}")
fi
case "$target" in
  integration) ;;
  release|publish|push|check-release)
    repos+=("$site")
    tools+=(jq)
    if [[ $target != check-release ]]; then
      if [[ ${ORGWIDE_PUBLISHERS:-} != "${repos[*]}" ]]; then
        printf '%s: expected ORGWIDE_PUBLISHERS in this order: %s\n' "$target" "${repos[*]}" >&2
        exit 1
      fi
      tools+=("$GH" "$MAKE" shasum sort "$TAR")
    fi
    if [[ $target == check-release || $target == release ]]; then
      tools+=("$CARGO" "${MANDOC:-mandoc}" grep)
    fi
    if [[ $target == release ]]; then
      tools+=(openssl)
    fi
    ;;
  *)
    printf 'Unknown check: %s\n' "$target" >&2
    exit 2
    ;;
esac

for tool in git "$NPM" cmp mktemp "${tools[@]}"; do
  command -v "$tool" >/dev/null || {
    printf '%s: missing command: %s\n' "$target" "$tool" >&2
    exit 1
  }
done

work=$(cd -P -- "${TMPDIR:-/tmp}" && mktemp -d "$PWD/landstrip-release.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

scripts=$(cd -P -- "$(dirname -- "$0")" && pwd -P)
cd -P -- "${WORKSPACE:-$scripts/../../..}"
root=$PWD
version=${VERSION:-}
if [[ $target == release || $target == publish || $target == push ]]; then
  number='(0|[1-9][0-9]*)'
  version_pattern="^$number\.$number\.$number$"
  if [[ ! $version =~ $version_pattern ]]; then
    printf 'usage: orgwide %q %s X.Y.Z\n' "${ORGWIDE_CONFIG:-landstrip/orgwide.kdl}" "$target" >&2
    exit 1
  fi
  tag=refs/tags/$version
  # shellcheck source=publish.sh
  source "$scripts/publish.sh"
  verify_peers initial
  if [[ $target != release ]]; then
    coordinate_release
    exit 0
  fi
fi
for repo in "${repos[@]}"; do
  if [[ ! -e $repo && ! -L $repo ]]; then
    printf '%s: missing %s; run orgwide -C %q %q init\n' \
      "$target" "$repo" "$root" "${ORGWIDE_CONFIG:-landstrip/orgwide.kdl}" >&2
    exit 1
  fi
  if [[ -L $repo || ! -d $repo/.git || -L $repo/.git ]]; then
    printf '%s: expected an independent clone at %s/%s\n' "$target" "$PWD" "$repo" >&2
    exit 1
  fi
  changes=$(git -C "$repo" --no-optional-locks status --porcelain --untracked-files=normal)
  if [[ -n $changes ]]; then
    printf '%s: %s has local changes\n' "$target" "$repo" >&2
    exit 1
  fi
  revision=$(git -C "$repo" rev-parse --verify HEAD)
  printf '==> %s %s\n' "$repo" "$revision"
  printf '%s\n' "$revision" >"$work/$repo.head"
  git clone --quiet --no-local --no-tags --depth=1 --no-checkout \
    -- "$PWD/$repo" "$work/$repo"
  git -C "$work/$repo" checkout --quiet --detach "$revision"
done

cd "$work"
check_version() {
  (cd landstrip && "$CARGO" metadata --locked --format-version 1) \
    >metadata.json || return 1
  bash "$scripts/check-release.sh" "${extensions[@]}" <metadata.json
}

if [[ $target == release ]]; then
  # shellcheck source=release.sh
  source "$scripts/release.sh"
  prepare_release
fi

if [[ $target != integration ]]; then
  LANDSTRIP_VERSION=$(check_version)
  if [[ $target != check-release && $LANDSTRIP_VERSION != "$version" ]]; then
    printf 'expected %s, found %s\n' "$version" "$LANDSTRIP_VERSION" >&2
    exit 1
  fi
  export LANDSTRIP_VERSION
  export LANDSTRIP_MANPAGE="$work/landstrip/man/man1/landstrip.1"
  export LANDSTRIP_SHIELD="$work/landstrip/artwork/landstrip-shield.png"

  "$NPM" --prefix "$site" ci --ignore-scripts --include=dev
  "$NPM" --prefix "$site" run build
  cmp "$LANDSTRIP_MANPAGE" "$site/dist/landstrip.1"
  cmp "$LANDSTRIP_SHIELD" "$site/dist/landstrip-shield.png"
  for path in "releases/tag/$LANDSTRIP_VERSION" "tree/$LANDSTRIP_VERSION#usage"; do
    if ! grep -Fq "href=\"https://github.com/landstrip/landstrip/$path\"" "$site/dist/index.html"; then
      printf 'check-release: %s/dist/index.html: missing link to %s\n' "$site" "$path" >&2
      exit 1
    fi
  done
  printf 'Verified Landstrip %s release inputs\n' "$LANDSTRIP_VERSION"
  [[ $target == release ]] || exit 0
fi

host=$("$NODE" -p 'process.platform + "-" + process.arch')
commit=$(git -C "$work/landstrip" rev-parse HEAD)
if [[ $target == release ]]; then
  package_release
  tarballs=("$work/assets/landstrip-node/landstrip-landstrip-$host-$version.tgz"
            "$work/assets/landstrip-node/landstrip-landstrip-$version.tgz"
            "$work/assets/landstrip-node/landstrip-landstrip-api-$version.tgz")
else
  "$MAKE" -C "$work/landstrip" package PLATFORMS="$host" CARGO_TARGET_DIR=target/package
  "$NPM" --prefix "$work/landstrip-node" run pack:local -- ../landstrip/artifacts "$commit" dist
  tarballs=("$work"/landstrip-node/dist/*.tgz)
  if ((${#tarballs[@]} != 3)); then
    printf 'integration: expected platform, CLI and API packages\n' >&2
    exit 1
  fi
fi
if [[ $host == linux-* ]]; then
  cp "$work"/landstrip/artifacts/*-"$host".AppImage "$work/native"
else
  "$TAR" -xOzf "$work"/landstrip/artifacts/*-"$host".tar.gz >"$work/native"
fi

for extension in "${extensions[@]}"; do
  printf '==> %s: install and verify local packages\n' "$extension"
  dir="$work/$extension"
  "$NPM" --prefix "$dir" install --package-lock=false --ignore-scripts --no-save \
    --include=dev --include=optional "${tarballs[@]}"
  binary=$(cd "$dir" && "$NODE" -p 'require("@landstrip/landstrip-api").binaryPath()')
  cmp "$work/native" "$binary" || {
    printf 'integration: %s resolved a different executable: %s\n' "$extension" "$binary" >&2
    exit 1
  }
  for check in ci:fmt ci:lint ci:check ci:test; do
    "$NPM" --prefix "$dir" run "$check"
  done
  if [[ $target == release ]]; then
    (cd "$dir" && "$NPM" pack --pack-destination "$work/assets/$extension")
  fi
done

if [[ $target == release ]]; then
  finish_release
fi
