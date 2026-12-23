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
  cd packages/landstrip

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
  "$CARGO" run --example sandbox_interface -- --check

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
  "$CARGO" build --locked

  printf '==> cargo fmt --check\n'
  $CARGO fmt --check
)

printf '==> stage host binary for npm/%s\n' "$host_platform"
mkdir -p "npm/$host_platform/bin"
cp "packages/landstrip/target/debug/$binary_name" "npm/$host_platform/bin/$binary_name"
chmod 755 "npm/$host_platform/bin/$binary_name" 2>/dev/null || true
if [[ "$host_platform" == darwin-* ]]; then
  codesign -s - -f "npm/$host_platform/bin/$binary_name" 2>/dev/null || true
fi

printf '==> npm install local CLI, API, and platform packages\n'
pack_dir="$(mktemp -d)"
trap 'rm -rf "$pack_dir"' EXIT
local_tarballs=()
for package_dir in "npm/$host_platform" packages/landstrip-cli packages/landstrip-api; do
  tarball="$("$NPM" pack "./$package_dir" --pack-destination "$pack_dir" --silent)"
  local_tarballs+=("$pack_dir/$tarball")
done
"$NPM" install --package-lock=false --ignore-scripts --no-save "${local_tarballs[@]}"
$NODE packages/landstrip-cli/bin/landstrip.js --version >/dev/null

printf '==> build project site\n'
site=packages/landstrip.github.io
"$NPM" run build --workspace "$site" -- --output="$pack_dir/site"
grep -Fq 'href="landstrip.1.html#POLICY"' "$pack_dir/site/index.html"
cmp "$site/src/landstrip.png" "$pack_dir/site/landstrip.png"
cmp "$site/logo.png" "$pack_dir/site/logo.png"

export PATH="$repo_root/packages/landstrip/target/debug:$PATH"

printf '==> extension checks\n'
"$NPM" run ci:extensions:local -- "${local_tarballs[@]}"

if [[ -n "${CI_MSRV:-}" ]]; then
  version="$(sed -n 's/^[[:space:]]*rust-version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' packages/landstrip/Cargo.toml)"
  [[ -n "$version" ]] || die "no rust-version in Cargo.toml"
  printf '==> MSRV cargo +%s\n' "$version"
  require_command rustup
  rustup toolchain install "$version"
  (
    cd packages/landstrip
    cargo +"$version" build
  )
fi

printf 'local CI passed on %s\n' "$host_platform"
