#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) Jarkko Sakkinen 2026

set -euo pipefail
export RUST_LOG=off

binary=${1:?usage: check-native-run.sh LANDSTRIP}
child_binary=$binary
timer='timeout'
case "$OSTYPE" in
  linux*) platform=linux ;;
  darwin*) platform=darwin ;;
  msys*|mingw*|cygwin*|win32*)
    platform=windows
    # Use coreutils, not System32/timeout.exe. Only the child sees Windows paths.
    timer=/usr/bin/timeout
    binary=$(cygpath -au "$binary")
    child_binary=$(cygpath -aw "$binary")
    export MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1
    ;;
  *) printf 'unsupported platform: %s\n' "$OSTYPE" >&2; exit 1 ;;
esac
for tool in jq "$timer" cmp mktemp wc; do
  if ! command -v "$tool" >/dev/null; then
    printf 'required command not found: %s\n' "$tool" >&2
    exit 1
  fi
done

work=$(mktemp -d "${TMPDIR:-/tmp}/landstrip-native.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
stdout=$work/stdout
stderr=$work/stderr

fail() {
  printf '%s\n' "$1" >&2
  cat "$stdout" "$stderr" >&2
  exit 1
}

run() {
  local expected=$1 input=$2 out_bytes err_bytes
  shift 2
  printf '%s' "$input" >"$work/stdin"
  status=0
  "$timer" 15 "$binary" "$@" <"$work/stdin" >"$stdout" 2>"$stderr" || status=$?
  # Preserve the original synchronous runner's combined output limit.
  out_bytes=$(wc -c <"$stdout")
  err_bytes=$(wc -c <"$stderr")
  if (( out_bytes + err_bytes > 1024 * 1024 )); then
    printf '%s: output exceeded 1 MiB\n' "$*" >&2
    exit 1
  fi
  if [[ $expected == optional ]]; then
    # An unavailable shield is optional; a timeout or spawn failure is not.
    (( status < 124 )) || fail "$*: exit $status"
  elif (( status != expected )); then
    fail "$*: expected exit $expected, got $status"
  fi
}

check_stdout() {
  printf '%s' "$1" | cmp - "$stdout" || fail 'unexpected stdout'
}

# Doctor and check return NUL-delimited Varlink frames. Parse only the first.
reply() {
  jq -Rsec 'split("\u0000")[0] | fromjson' <"$stdout" || fail 'invalid reply'
}

run_with_policy() {
  local shield=$1 policy=$2
  shift 2
  set -- -p - --policy-format json "$@"
  if [[ -n $shield ]]; then
    set -- -s "$shield" "$@"
  fi
  run 0 "$policy" run "$@"
}

if [[ $platform == windows ]]; then
  run 37 '' run -- cmd.exe /d /s /c '<nul set /p "=native"&exit /b 37'
else
  run 37 '' run -- /bin/sh -c 'printf "%s" "$1"; exit 37' -- native
fi
check_stdout native
[[ ! -s $stderr ]] || fail 'unexpected stderr'

run 0 '' doctor
reply >"$work/doctor"
jq -e --arg platform "$platform" '
  .parameters | .ok == true and .shields == [] and .available == {
    filesystemTiers: [], networkMediation: false, unixSocketFiltering: false,
    processIsolation: ($platform == "linux")
  }
' <"$work/doctor" >/dev/null || fail 'unexpected native capabilities'

policy='{"linux":{"limits":{"memory":0}}}'
run 1 "$policy" check -p - --policy-format json
reply | jq -e '.error == "io.github.landstrip.Policy.ParseFailed"' >/dev/null ||
  fail 'expected policy parse failure'
run 1 "$policy" run -p - --policy-format json -- "$child_binary" --version

policy='{"linux":{"limits":{"timeoutMs":15000}},"apple":{"limits":{"timeoutMs":15000}},"windows":{"limits":{"timeoutMs":15000}}}'
run 0 "$policy" check -p - --policy-format json
reply | jq -e '.parameters == {}' >/dev/null || fail 'expected valid policy'
run_with_policy '' "$policy" -- "$child_binary" --version

check_limit() {
  local controller=$1 policy=$2 limit=$3 shield=$4 available
  available=$(jq -r --arg name "$controller" '
    .parameters.placement.controllers | index($name) != null
  ' <"$work/doctor")
  if [[ $available == true ]]; then
    run_with_policy "$shield" "$policy" -- /bin/sh -eu -c '
      IFS=: read -r _ _ group < /proc/self/cgroup
      read -r limit < "/sys/fs/cgroup$group/$1.max"
      printf "%s" "$limit"
    ' -- "$controller"
    check_stdout "$limit"
    [[ ! -s $stderr ]] || fail 'unexpected stderr'
  else
    set -- -p - --policy-format json -- /bin/echo native
    if [[ -n $shield ]]; then set -- -s "$shield" "$@"; fi
    run optional "$policy" run "$@"
    (( status != 0 )) || fail "accepted an unavailable $controller controller"
    check_stdout ''
  fi
}

commit_memory() {
  local shield=$1 policy=$2 limits=$3 mib=$4 outcome=$5 probe
  policy=$(jq -cj --argjson limits "$limits" '.windows.limits = $limits' <<<"$policy")
  probe=$(jq -ncj --argjson mib "$mib" '{CommitMemory: {bytes: ($mib * 1024 * 1024)}}')
  run_with_policy "$shield" "$policy" --cwd "$cwd" -- "$cwd\\probe.exe" __worker "$probe"
  jq -Rse --arg outcome "$outcome" '
    fromjson | if $outcome == "Allowed" then . == {Allowed: {output: []}}
    else .Denied != null and .Denied != false and .Denied != 0 and .Denied != "" end
  ' <"$stdout" >/dev/null || fail "${shield:-native}: expected $outcome for $mib MiB"
}

case "$platform" in
  linux)
    jq -e '
      .parameters.placement |
      (.tier == "systemd" or .tier == "cgroup") and
      (.controllers | type == "array")
    ' <"$work/doctor" >/dev/null || fail 'unexpected native placement'
    check_limit pids '{"linux":{"limits":{"pids":2}}}' 2 ''
    for shield in '' container; do
      check_limit memory '{"linux":{"limits":{"memory":"128M"}}}' 134217728 "$shield"
    done
    ;;
  darwin)
    for shield in '' seatbelt; do
      run_with_policy "$shield" '{"apple":{"limits":{"timeoutMs":15000,"graceMs":0}}}' \
        -- /bin/echo native
      check_stdout $'native\n'
    done
    ;;
  windows)
    mkdir "$work/memory"
    cp "$binary" "$work/memory/probe.exe"
    cwd=$(cygpath -aw "$work/memory")
    shields=('' appcontainer)
    run optional '' doctor -s restricted-user
    if (( status == 0 )); then shields+=(restricted-user); fi
    for shield in "${shields[@]}"; do
      policy='{}'
      if [[ -n $shield ]]; then
        # Keep the drive or UNC share root, including its trailing separator.
        policy=$(jq -ncj --arg cwd "$cwd" --arg shield "$shield" '
          ($cwd | split("\\") | if .[0] == "" then .[:4] else .[:1] end | join("\\") + "\\") as $root |
          {filesystem: {denyRead: [{literal: $root}], allowRead: [{literal: $cwd}]},
           windows: {allowAdditiveGrants: ($shield == "restricted-user")}}
        ')
      fi
      commit_memory "$shield" "$policy" '{}' 96 Allowed
      commit_memory "$shield" "$policy" '{"memory":"64M"}' 4 Allowed
      commit_memory "$shield" "$policy" '{"memory":"64M"}' 96 Denied
    done
    ;;
esac
