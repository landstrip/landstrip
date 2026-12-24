#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) Jarkko Sakkinen 2026

pack_local_packages() {
  local pack_dir="$1" platform_package="$2" binary="$3"
  local staged_package="$pack_dir/platform"
  local staged_binary="$staged_package/bin/${binary##*/}"
  local package_dir tarball

  mkdir -p "$staged_package/bin"
  cp "$platform_package/package.json" "$staged_package/"
  install -m 755 "$binary" "$staged_binary"
  if [[ "$platform_package" == npm/darwin-* ]]; then
    codesign -s - -f "$staged_binary"
  fi

  local_tarballs=()
  for package_dir in "$staged_package" ./packages/landstrip-cli ./packages/landstrip-api; do
    tarball="$("$NPM" pack "$package_dir" --pack-destination "$pack_dir" --silent)"
    local_tarballs+=("$pack_dir/$tarball")
  done
}
