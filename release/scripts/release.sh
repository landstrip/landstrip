# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) 2026 Orgwide Contributors
# shellcheck shell=bash

prepare_release() {
  local current highest repo
  current=$(check_version)
  highest=$(printf '%s\n' "$current" "$version" | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)
  if [[ $current == "$version" || $highest != "$version" ]]; then
    printf '%s is not greater than Landstrip %s\n' "$version" "$current" >&2
    exit 1
  fi

  release_changelog "$current" >"$work/changelog"
  bash "$scripts/version.sh" "$current" "$version"
  (cd landstrip && "$CARGO" metadata --format-version 1 >/dev/null)
  for repo in "${repos[@]}"; do
    copy_signing_config "$repo"
    mkdir -p "assets/$repo"
  done
  git -C landstrip diff --check
  git -C landstrip commit -as -m "Bump the version to $version"
  # Pages uses the tagged commit ID as its build version.
  git -C "$site" commit --allow-empty --only -s -m "Release Landstrip $version"
  "$MAKE" -C landstrip ci
}

package_release() {
  local repo
  local platforms=(darwin-arm64 darwin-x64 linux-arm64 linux-x64 win32-arm64 win32-x64)
  "$MAKE" -C landstrip package PACKAGE_STRICT=1 PLATFORMS="${platforms[*]}" CARGO_TARGET_DIR=target/package
  cp landstrip/artifacts/landstrip-"$version"-* assets/landstrip/
  "$NPM" --prefix landstrip-node run pack:local -- ../assets/landstrip "$commit" dist "${platforms[@]}"
  mv landstrip-node/dist/*.tgz assets/landstrip-node/
  bash "$scripts/integrity.sh" "$version" assets/landstrip-node
  for repo in landstrip-node "${extensions[@]}"; do
    git -C "$repo" diff --check
    git -C "$repo" commit -as -m "Bump the version to $version"
  done
  "$TAR" --format=ustar -czf "assets/$site/site-$version.tar.gz" -C "$site/dist" .
}

finish_release() {
  local repo oid file dir
  for file in assets/*/*.tgz; do
    (cd "${file%/*}" && shasum -a 256 "${file##*/}") >"$file.sha256"
  done
  check_publishers
  for repo in "${repos[@]}"; do
    git -C "$repo" diff --exit-code HEAD
    git -C "$repo" rev-parse HEAD >"$repo.oid"
  done
  for repo in "${repos[@]}"; do
    release_notes "$repo" >notes
    git -C "$repo" tag -s --cleanup=verbatim "$version" -F "$work/notes"
    git -C "$repo" verify-tag "$tag"
  done

  verify_peers final
  for repo in "${repos[@]}"; do
    dir=$root/$repo
    check_branch "$repo"
    [[ $(git -C "$dir" rev-parse HEAD) == "$(<"$repo.head")" ]] ||
      die "$repo changed during release preparation"
    mkdir -p "$dir/.git/releases"
    [[ ! -e $dir/.git/releases/$version ]] || die "$repo: release assets already exist"
    git -C "$dir" fetch --quiet --no-tags --no-write-fetch-head "$work/$repo" "$tag"
  done
  for repo in "${repos[@]}"; do
    dir=$root/$repo
    oid=$(git -C "$repo" rev-parse "$tag")
    check_branch "$repo"
    mv "assets/$repo" "$dir/.git/releases/$version"
    git -C "$dir" update-ref "$tag" "$oid" ""
  done
  for repo in landstrip-node "${extensions[@]}" "$site" landstrip; do
    check_branch "$repo"
    git -C "$root/$repo" merge --ff-only --no-squash --no-autostash --no-overwrite-ignore "$tag^{commit}"
  done
  printf 'Prepared %s locally in all five peers. Review the commits and signed tags.\n' "$version"
}
