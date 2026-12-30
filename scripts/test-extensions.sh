#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) Jarkko Sakkinen 2026

set -euo pipefail

export NODE_OPTIONS="${NODE_OPTIONS:+$NODE_OPTIONS }--no-deprecation"
CARGO="${CARGO:-cargo}"
NODE="${NODE:-node}"
NPM="${NPM:-npm}"

list_extensions() {
  "$NODE" <<'NODE'
const fs = require('node:fs');
const { workspaces } = JSON.parse(fs.readFileSync('package.json', 'utf8'));

if (!Array.isArray(workspaces)) {
  throw new Error('package.json workspaces must be an array');
}

for (const workspace of workspaces) {
  if (!workspace.endsWith('/*')) {
    throw new Error(`unsupported workspace pattern: ${workspace}`);
  }

  const parent = workspace.slice(0, -2);
  for (const entry of fs.readdirSync(parent, { withFileTypes: true })) {
    if (!entry.isDirectory() || ['landstrip-cli', 'landstrip-api'].includes(entry.name)) {
      continue;
    }
    const packageDir = `${parent}/${entry.name}`;
    const manifest = `${packageDir}/package.json`;
    if (fs.existsSync(manifest) && !JSON.parse(fs.readFileSync(manifest, 'utf8')).private) {
      console.log(packageDir);
    }
  }
}
NODE
}

usage() {
  printf 'usage: %s [--list|--published|--local-root [PLATFORM.tgz CLI.tgz API.tgz]]\n' "$0" >&2
  exit 1
}

local_root=1
case "${1:-}" in
  --list)
    list_extensions
    exit 0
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

extension_list="$(list_extensions)"
[[ -n "$extension_list" ]] || {
  printf 'no extension workspaces found\n' >&2
  exit 1
}
extension_dirs=()
while IFS= read -r extension_dir; do
  extension_dirs+=("$extension_dir")
done <<<"$extension_list"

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
