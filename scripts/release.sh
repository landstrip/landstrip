#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) Jarkko Sakkinen 2026

set -euo pipefail

export NODE_OPTIONS="${NODE_OPTIONS:+$NODE_OPTIONS }--no-deprecation"

CARGO="${CARGO:-cargo}"
NODE="${NODE:-node}"
NPM="${NPM:-npm}"

die() {
  printf '%s\n' "$1" >&2
  exit 1
}

ver_gt() {
  if (( $1 > $4 )); then return 0
  elif (( $1 == $4 && $2 > $5 )); then return 0
  elif (( $1 == $4 && $2 == $5 && $3 > $6 )); then return 0
  else return 1
  fi
}

version_parts() {
  [[ "$1" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] \
    || die "invalid version: $1"
  VERSION_A="${BASH_REMATCH[1]}"
  VERSION_B="${BASH_REMATCH[2]}"
  VERSION_C="${BASH_REMATCH[3]}"
}

next_ver="${1:-}"
[[ -n "$next_ver" ]] || die "usage: make release VERSION=X.Y.Z"
version_parts "$next_ver"
next_a="$VERSION_A"
next_b="$VERSION_B"
next_c="$VERSION_C"

extension_list="$(NODE="$NODE" scripts/test-extensions.sh --list)"
[[ -n "$extension_list" ]] || die "no extension workspaces found"
extension_dirs=()
while IFS= read -r extension_dir; do
  extension_dirs+=("$extension_dir")
done <<<"$extension_list"

release_files=(
  Cargo.toml
  Cargo.lock
  package.json
  package-lock.json
  packages/landstrip-cli/package.json
  packages/landstrip-api/package.json
  npm/darwin-arm64/package.json
  npm/darwin-x64/package.json
  npm/linux-x64/package.json
  npm/linux-arm64/package.json
  npm/win32-x64/package.json
  npm/win32-arm64/package.json
  packages/landstrip/man/man1/landstrip.1
)
for package_dir in "${extension_dirs[@]}"; do
  release_files+=("$package_dir/package.json" "$package_dir/package-lock.json")
done
committed=0
rollback_release_files=0
signing_check_tag=""

cleanup() {
  local status=$?

  if [[ -n "$signing_check_tag" ]] \
    && git rev-parse --verify --quiet "refs/tags/$signing_check_tag" >/dev/null; then
    git tag -d "$signing_check_tag" >/dev/null 2>&1 || true
  fi
  if (( status != 0 && rollback_release_files && !committed )); then
    git restore --staged -- "${release_files[@]}" 2>/dev/null || true
    git restore -- "${release_files[@]}" 2>/dev/null || true
  fi
  return "$status"
}

trap cleanup EXIT

branch="$(git symbolic-ref --quiet --short HEAD 2>/dev/null)" \
  || die "HEAD is detached; check out a branch before releasing"
worktree_status="$(git status --porcelain)" \
  || die "cannot check working directory status"
[[ -z "$worktree_status" ]] \
  || die "working directory is not clean"
tag_matches="$(git tag -l "$next_ver")" \
  || die "cannot check release tag: $next_ver"
[[ -z "$tag_matches" ]] \
  || die "tag $next_ver already exists"

check_tag="landstrip-signing-check-$next_ver-$$"
tag_matches="$(git tag -l "$check_tag")" \
  || die "cannot check temporary signing-check tag: $check_tag"
[[ -z "$tag_matches" ]] \
  || die "temporary signing-check tag already exists: $check_tag"
signing_check_tag="$check_tag"
git tag -s "$signing_check_tag" -m "landstrip release signing check" \
  || die "cannot sign release tags; renew or configure the Git signing key"
git tag -d "$signing_check_tag" >/dev/null
signing_check_tag=""

core_ver="$(sed -n 's/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)".*/\1/p' Cargo.toml | head -1)"
[[ -n "$core_ver" ]] || die "cannot find version in Cargo.toml"
version_parts "$core_ver"
ver_gt "$next_a" "$next_b" "$next_c" "$VERSION_A" "$VERSION_B" "$VERSION_C" \
  || die "$next_ver is not greater than Landstrip $core_ver"

for package_dir in "${extension_dirs[@]}"; do
  extension_ver="$("$NODE" -p "require('./$package_dir/package.json').version")" \
    || die "cannot find version in $package_dir/package.json"
  version_parts "$extension_ver"
  ver_gt "$next_a" "$next_b" "$next_c" "$VERSION_A" "$VERSION_B" "$VERSION_C" \
    || die "$next_ver is not greater than $package_dir $extension_ver"
done

core_log_args=(.)
for package_dir in "${extension_dirs[@]}"; do
  core_log_args+=(":(exclude)$package_dir")
done
core_log="$(git log --first-parent --format='- %s (%an)' --no-merges "$core_ver"..HEAD -- "${core_log_args[@]}")"
[[ -n "$core_log" ]] || core_log='- No source changes.'

rollback_release_files=1
"$NODE" - "$next_ver" "${extension_dirs[@]}" <<'NODE'
const fs = require('node:fs');

const [nextVersion, ...packageDirs] = process.argv.slice(2);
const corePackagePaths = [
  'packages/landstrip-cli/package.json',
  'packages/landstrip-api/package.json',
  'npm/darwin-arm64/package.json',
  'npm/darwin-x64/package.json',
  'npm/linux-x64/package.json',
  'npm/linux-arm64/package.json',
  'npm/win32-x64/package.json',
  'npm/win32-arm64/package.json',
];
const corePackages = corePackagePaths.map((packagePath) => [
  packagePath,
  JSON.parse(fs.readFileSync(packagePath, 'utf8')),
]);
const cli = corePackages[0][1];
const api = corePackages[1][1];
const cliDependency = cli.name;
const landstripDependency = api.name;

cli.version = nextVersion;
api.version = nextVersion;
api.dependencies[cliDependency] = nextVersion;
for (const [, data] of corePackages.slice(2)) {
  data.version = nextVersion;
  cli.optionalDependencies[data.name] = nextVersion;
}
for (const [packagePath, data] of corePackages) {
  fs.writeFileSync(packagePath, `${JSON.stringify(data, null, 2)}\n`);
}
const rootData = JSON.parse(fs.readFileSync('package.json', 'utf8'));
rootData.version = nextVersion;
fs.writeFileSync('package.json', `${JSON.stringify(rootData, null, 2)}\n`);

const landstripRange = `^${nextVersion}`;
const platformDependencies = Object.keys(cli.optionalDependencies);

function updateLockedPackage(lock, packageName) {
  const lockedPackage = lock.packages[`node_modules/${packageName}`];
  if (!lockedPackage) {
    throw new Error(`package-lock.json does not contain ${packageName}`);
  }

  const unscopedName = packageName.slice(packageName.indexOf('/') + 1);
  lockedPackage.version = nextVersion;
  lockedPackage.resolved =
    `https://registry.npmjs.org/${packageName}/-/${unscopedName}-${nextVersion}.tgz`;
  delete lockedPackage.integrity;
}

function updateExtensionLock(lock) {
  updateLockedPackage(lock, cliDependency);
  updateLockedPackage(lock, landstripDependency);
  for (const packageName of platformDependencies) updateLockedPackage(lock, packageName);

  const lockedCli = lock.packages[`node_modules/${cliDependency}`];
  lockedCli.bin = cli.bin;
  lockedCli.optionalDependencies = { ...cli.optionalDependencies };
  const lockedApi = lock.packages[`node_modules/${landstripDependency}`];
  lockedApi.dependencies = { ...api.dependencies };
  delete lockedApi.bin;
  delete lockedApi.optionalDependencies;
}

const rootLockPath = 'package-lock.json';
const rootLock = JSON.parse(fs.readFileSync(rootLockPath, 'utf8'));
rootLock.version = nextVersion;
rootLock.packages[''].version = nextVersion;
for (const [packageDir, data] of [
  ['packages/landstrip-cli', cli],
  ['packages/landstrip-api', api],
]) {
  const workspacePackage = rootLock.packages[packageDir];
  if (!workspacePackage) {
    throw new Error(`package-lock.json does not contain workspace ${packageDir}`);
  }
  workspacePackage.version = nextVersion;
  rootLock.packages[`node_modules/${data.name}`] = { resolved: packageDir, link: true };
}
const lockedCli = rootLock.packages['packages/landstrip-cli'];
lockedCli.bin = cli.bin;
lockedCli.optionalDependencies = { ...cli.optionalDependencies };
const lockedApi = rootLock.packages['packages/landstrip-api'];
lockedApi.dependencies = { ...api.dependencies };
delete lockedApi.bin;
delete lockedApi.optionalDependencies;
for (const packageName of platformDependencies) updateLockedPackage(rootLock, packageName);

for (const packageDir of packageDirs) {
  const workspacePackage = rootLock.packages[packageDir];
  if (!workspacePackage) {
    throw new Error(`package-lock.json does not contain workspace ${packageDir}`);
  }
  workspacePackage.version = nextVersion;
  workspacePackage.dependencies[landstripDependency] = landstripRange;
  const packagePath = `${packageDir}/package.json`;
  const data = JSON.parse(fs.readFileSync(packagePath, 'utf8'));
  data.version = nextVersion;
  data.dependencies[landstripDependency] = landstripRange;
  fs.writeFileSync(packagePath, `${JSON.stringify(data, null, 2)}\n`);

  const lockPath = `${packageDir}/package-lock.json`;
  const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
  lock.version = nextVersion;
  lock.packages[''].version = nextVersion;
  lock.packages[''].dependencies[landstripDependency] = landstripRange;
  updateExtensionLock(lock);
  fs.writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`);
}
fs.writeFileSync(rootLockPath, `${JSON.stringify(rootLock, null, 2)}\n`);
NODE

sed -E -i.bak "s/^((landstrip-[a-z]+ = \{ )?version = )\"${core_ver//./\\.}\"/\1\"$next_ver\"/" Cargo.toml
rm -f Cargo.toml.bak
grep -q "^version = \"$next_ver\"" Cargo.toml \
  || die "failed to update version in Cargo.toml"
"$CARGO" metadata --format-version 1 >/dev/null
grep -A2 '^name = "landstrip"' Cargo.lock | grep -Fx "version = \"$next_ver\"" >/dev/null \
  || die "failed to update version in Cargo.lock"

manpage=packages/landstrip/man/man1/landstrip.1
header=".TH LANDSTRIP 1 $(date -u +%Y-%m-%d) \"landstrip $next_ver\""
sed -i.bak "s/^\\.TH LANDSTRIP 1 .*/$header/" "$manpage"
rm -f "$manpage.bak"
grep -Fxq "$header" "$manpage" || die "failed to update $manpage"

"$NPM" run ci:extensions:local

(
  "$CARGO" fmt --all --check
  features=selftest
  [[ "$(uname -s)" == Linux ]] && features+=,appimage
  executable="$(
    "$CARGO" build --locked --features "$features" --bin landstrip \
      --message-format=json-render-diagnostics |
      "$NODE" packages/landstrip/scripts/landstrip-executable.mjs
  )"
  if [[ "$("$NODE" -p process.platform)" == win32 ]]; then
    "$executable" selftest --shield appcontainer
    if "$executable" doctor --shield restricted-user >/dev/null 2>&1; then
      "$executable" selftest --shield restricted-user
    fi
  elif [[ "$(uname -s)" == Darwin ]]; then
    "$executable" selftest --shield seatbelt
  else
    "$executable" selftest --shield container
    if "$executable" doctor --shield machine >/dev/null 2>&1; then
      "$executable" selftest --shield machine
      "$executable" selftest --shield container --shield machine
      "$executable" selftest --shield machine --shield container
    fi
  fi
  "$CARGO" clippy --all-targets --locked -- -D warnings
  "$CARGO" clippy --all-targets --locked --features "$features" -- -D warnings
)

git add -- "${release_files[@]}"
git commit -s -m "Bump the version to $next_ver"
committed=1

sob="Signed-off-by: $(git config user.name) <$(git config user.email)>"
release_notes="$(git rev-parse --git-path "landstrip-$next_ver-tag-message.txt")"
cat >"$release_notes" <<EOF
Landstrip $next_ver

landstrip:
$core_log
EOF

for package_dir in "${extension_dirs[@]}"; do
  package_name="$(basename "$package_dir")"
  package_log="$(git log --format='- %s (%an)' --no-merges "$core_ver"..HEAD -- "$package_dir")"
  [[ -n "$package_log" ]] || package_log="- Merged $package_name into this repository."
  {
    printf '\n%s:\n%s\n' "$package_name" "$package_log"
  } >>"$release_notes"
done

printf '\n%s\n' "$sob" >>"$release_notes"

git tag -s "$next_ver" -F "$release_notes"

printf 'tagged %s\n' "$next_ver"
printf 'push the commit and tag, check out the tag commit, then run: make ci && PACKAGE_STRICT=1 make package && make publish\n'
