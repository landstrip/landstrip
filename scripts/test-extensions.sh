#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) Jarkko Sakkinen 2026

set -euo pipefail

export NODE_OPTIONS="${NODE_OPTIONS:+$NODE_OPTIONS }--no-deprecation"
CARGO="${CARGO:-cargo}"
NODE="${NODE:-node}"
NPM="${NPM:-npm}"

usage() {
  printf 'usage: %s [--list|--published|--local-root [PLATFORM.tgz CLI.tgz API.tgz]]\n' "$0" >&2
  exit 1
}

local_root=1
list_only=0
case "${1:-}" in
  --list)
    list_only=1
    ;;
  --local-root)
    shift
    ;;
  --published)
    (($# == 1)) || usage
    local_root=0
    ;;
  '')
    (($# == 0)) || usage
    ;;
  *)
    usage
    ;;
esac

extension_dirs=(packages/opencode-landstrip packages/pi-landstrip)
"$NODE" - "${extension_dirs[@]}" <<'NODE'
const { readFileSync } = require('node:fs');
const { basename } = require('node:path');

for (const dir of process.argv.slice(2)) {
  const name = basename(dir);
  const manifest = JSON.parse(readFileSync(`${dir}/package.json`, 'utf8'));
  if (manifest?.name !== name || (manifest.private !== undefined && manifest.private !== false)) {
    throw new Error(`${dir}/package.json: expected public package ${name}`);
  }
  const lock = JSON.parse(readFileSync(`${dir}/package-lock.json`, 'utf8'));
  if (lock?.name !== name || lock.packages?.['']?.name !== name) {
    throw new Error(`${dir}/package-lock.json: expected lockfile for ${name}`);
  }
}
NODE

if ((list_only)); then
  printf '%s\n' "${extension_dirs[@]}"
  exit 0
fi

"$NODE" scripts/check-release-metadata.mjs "${extension_dirs[@]}"

restricted_user_binary=

cleanup_local_root() {
  local status=$? uninstall_status=0 rm_status=0
  if [[ -n "$restricted_user_binary" ]]; then
    "$restricted_user_binary" windows uninstall || {
      uninstall_status=$?
      printf 'failed to uninstall Windows restricted users (exit %d)\n' \
        "$uninstall_status" >&2 || :
    }
  fi
  if [[ -n "${pack_dir:-}" ]]; then
    rm -rf "$pack_dir" || rm_status=$?
  fi
  if ((status != 0)); then
    exit "$status"
  elif ((uninstall_status != 0)); then
    exit "$uninstall_status"
  fi
  exit "$rm_status"
}

if ((local_root)); then
  pack_dir=
  trap cleanup_local_root EXIT
  platform_package="npm/$("$NODE" -p 'process.platform + "-" + process.arch')"
  [[ -d "$platform_package" ]] || {
    printf 'no local binary package for %s\n' "$platform_package" >&2
    exit 1
  }
  if (($# == 0)); then
    # shellcheck source=pack-local.sh
    source scripts/pack-local.sh
    pack_dir="$(mktemp -d)"
    pack_local_packages "$pack_dir" "$platform_package"
  else
    (($# == 3)) || {
      printf 'expected platform, CLI and API tarballs\n' >&2
      exit 1
    }
    local_tarballs=("$@")
    for tarball in "${local_tarballs[@]}"; do
      [[ "$tarball" == *.tgz && -f "$tarball" ]] || {
        printf 'invalid local tarball: %s\n' "$tarball" >&2
        exit 1
      }
    done
  fi
fi

for package_dir in "${extension_dirs[@]}"; do
  if (( local_root )); then
    "$NPM" install --prefix "$package_dir" --workspaces=false --package-lock=false \
      --ignore-scripts --no-save "${local_tarballs[@]}"
    if [[ "$platform_package" == npm/win32-* && "${CI:-}" == true &&
          -z "$restricted_user_binary" ]]; then
      binary="$(
        "$NODE" -p 'require(process.argv[1]).binaryPath()' \
          "./$package_dir/node_modules/@landstrip/landstrip"
      )"
      "$binary" windows install --restricted-accounts 2 --unrestricted-accounts 0
      restricted_user_binary="$binary"
      export LANDSTRIP_TEST_RESTRICTED_USER=1
    fi
  else
    "$NPM" ci --prefix "$package_dir" --workspaces=false --ignore-scripts
  fi
  "$NPM" --prefix "$package_dir" run ci:fmt
  "$NPM" --prefix "$package_dir" run ci:lint
  "$NPM" --prefix "$package_dir" run ci:check
  "$NPM" --prefix "$package_dir" run ci:test
done

"${extension_dirs[0]}/node_modules/.bin/oxfmt" --check \
  -c "${extension_dirs[0]}/.oxfmtrc.json" \
  README.md packages/*/README.md packages/landstrip-api/lib/*.d.ts
