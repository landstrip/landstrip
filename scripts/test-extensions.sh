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

case "${1:-}" in
  --list)
    list_extensions
    exit 0
    ;;
  --local-root)
    local_root=1
    shift
    ;;
  '')
    local_root=0
    ;;
  *)
    printf 'usage: %s [--list|--local-root [PLATFORM.tgz CLI.tgz API.tgz]]\n' "$0" >&2
    exit 1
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

restricted_user_setup=0

cleanup_local_root() {
  if ((restricted_user_setup)); then
    "packages/landstrip/target/debug/$binary" windows uninstall >/dev/null 2>&1 || true
  fi
  [[ -z "${pack_dir:-}" ]] || rm -rf "$pack_dir"
}

if ((local_root)); then
  pack_dir=
  trap cleanup_local_root EXIT
  platform_package="npm/$("$NODE" -p 'process.platform + "-" + process.arch')"
  [[ -d "$platform_package" ]] || {
    printf 'no local binary package for %s\n' "$platform_package" >&2
    exit 1
  }
  binary="landstrip"
  [[ "$platform_package" == npm/win32-* ]] && binary="landstrip.exe"
  if (($# == 0)); then
    # shellcheck source=pack-local.sh
    source scripts/pack-local.sh
    pack_dir="$(mktemp -d)"
    "$CARGO" build --locked --manifest-path packages/landstrip/Cargo.toml \
      --target-dir packages/landstrip/target
    pack_local_packages "$pack_dir" "$platform_package" \
      "packages/landstrip/target/debug/$binary"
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

  if [[ "$platform_package" == npm/win32-* && "${CI:-}" == true ]]; then
    "packages/landstrip/target/debug/$binary" windows install \
      --restricted-accounts 2 --unrestricted-accounts 0
    restricted_user_setup=1
    export LANDSTRIP_TEST_RESTRICTED_USER=1
  fi
fi

for package_dir in "${extension_dirs[@]}"; do
  if (( local_root )); then
    "$NPM" install --prefix "$package_dir" --workspaces=false --package-lock=false \
      --ignore-scripts --no-save "${local_tarballs[@]}"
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

if ((restricted_user_setup)); then
  "packages/landstrip/target/debug/$binary" windows uninstall
  restricted_user_setup=0
fi
