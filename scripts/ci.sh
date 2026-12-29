#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) Jarkko Sakkinen 2026

set -euo pipefail

CARGO="${CARGO:-cargo}"
NODE="${NODE:-node}"
NPM="${NPM:-npm}"

# Debian/Ubuntu system npm still calls url.parse(); quiet that under Node 24+.
export NODE_OPTIONS="${NODE_OPTIONS:+$NODE_OPTIONS }--no-deprecation"

die() {
  printf '%s\n' "$1" >&2
  exit 1
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

for command in "$CARGO" "${MANDOC:-mandoc}" "$NODE" "$NPM" bun git; do
  require_command "$command"
done

repo_root="$(git rev-parse --show-toplevel 2>/dev/null)" \
  || die "not inside a Git repository"
cd "$repo_root"
# shellcheck source=pack-local.sh
source "$repo_root/scripts/pack-local.sh"

printf '==> check artwork licensing\n'
"$NODE" scripts/check-artwork.mjs

host_platform="$(
  "$NODE" -e 'process.stdout.write(process.platform + "-" + process.arch)'
)"
case "$host_platform" in
  darwin-arm64|darwin-x64|linux-x64|linux-arm64|win32-x64|win32-arm64) ;;
  *)
    die "unsupported host platform for local CI: $host_platform"
    ;;
esac

binary_name=landstrip
[[ "$host_platform" == win32-* ]] && binary_name=landstrip.exe

(
  # A concurrent cargo build can replace the executable between worker launches.
  mkdir -p target
  test_dir="$(mktemp -d target/selftest.XXXXXXXX)"
  trap 'rm -rf "$test_dir"' EXIT
  test_binary="./$test_dir/debug/$binary_name"

  features=selftest
  [[ "$host_platform" == linux-* ]] && features+=,appimage
  printf '==> cargo build --features %s\n' "$features"
  "$CARGO" build --features "$features" --target-dir "$test_dir" \
    --config 'build.build-dir="target"'

  printf '==> native supervision and resource smoke tests\n'
  "$NODE" "$repo_root/scripts/check-native-run.mjs" "$test_binary"

  printf '==> Varlink service smoke test\n'
  "$NODE" "$repo_root/scripts/check-varlink.mjs" "$test_binary"

  printf '==> Sandbox Varlink interface check\n'
  "$CARGO" run -p landstrip-protocol --example sandbox_interface -- --check

  selftest() {
    printf '==> landstrip selftest'
    printf ' %s' "$@"
    printf '\n'
    "$test_binary" selftest "$@"
  }

  case "$host_platform" in
    darwin-*) selftest --shield seatbelt ;;
    linux-*)
      selftest --shield container
      if "$test_binary" doctor --shield machine >/dev/null 2>&1; then
        selftest --shield machine
        selftest --shield container --shield machine
        selftest --shield machine --shield container
      fi
      ;;
    win32-*)
      selftest --shield appcontainer
      if "$test_binary" doctor --shield restricted-user >/dev/null 2>&1; then
        selftest --shield restricted-user
      fi
      ;;
  esac

  printf '==> cargo clippy --features %s\n' "$features"
  "$CARGO" clippy --all-targets --features "$features"

  printf '==> cargo clippy\n'
  "$CARGO" clippy --all-targets

  # Stage a native, single-file development build for extension tests.
  printf '==> cargo build --locked\n'
  "$CARGO" build --locked --target-dir target

  printf '==> cargo fmt --check\n'
  "$CARGO" fmt --check
)

printf '==> pack local CLI, API, and platform packages (%s)\n' "$host_platform"
pack_dir="$(mktemp -d)"
trap 'rm -rf "$pack_dir"' EXIT
pack_local_packages "$pack_dir" "npm/$host_platform" \
  "target/debug/$binary_name"
printf '==> npm install local CLI, API, and platform packages\n'
"$NPM" install --package-lock=false --ignore-scripts --no-save "${local_tarballs[@]}"
"$NODE" packages/landstrip-cli/bin/landstrip.js --version >/dev/null

printf '==> build project site\n'
site=packages/landstrip.github.io
site_version="$("$NODE" -e 'process.stdout.write(require("./package.json").version)')" \
  || die "could not read the site version from package.json"
LANDSTRIP_VERSION="$site_version" \
  LANDSTRIP_MANPAGE="$repo_root/packages/landstrip/man/man1/landstrip.1" \
  LANDSTRIP_SHIELD="$repo_root/artwork/landstrip-shield.png" \
  "$NPM" run build --workspace "$site" -- --output="$pack_dir/site"
grep -Fq 'href="landstrip.1.html#POLICY"' "$pack_dir/site/index.html"
for asset in landstrip.png landstrip.ico landstrip-mokkivieras.svg; do
  cmp "$site/src/$asset" "$pack_dir/site/$asset"
done
cmp artwork/landstrip-shield.png "$pack_dir/site/landstrip-shield.png"
cmp "$site/logo.png" "$pack_dir/site/logo.png"
diff -r "$site/src/fonts" "$pack_dir/site/fonts"

export PATH="$repo_root/target/debug:$PATH"

printf '==> extension checks\n'
# npm run replaces NODE with its own executable.
CARGO="$CARGO" NODE="$NODE" NPM="$NPM" \
  ./scripts/test-extensions.sh --local-root "${local_tarballs[@]}"

if [[ -n "${CI_MSRV:-}" ]]; then
  version="$(sed -n 's/^[[:space:]]*rust-version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' Cargo.toml)"
  [[ -n "$version" ]] || die "no rust-version in Cargo.toml"
  printf '==> MSRV cargo +%s\n' "$version"
  require_command rustup
  rustup toolchain install "$version"
  (
    "$CARGO" +"$version" build
  )
fi

printf 'local CI passed on %s\n' "$host_platform"
