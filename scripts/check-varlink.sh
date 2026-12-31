#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (c) 2026 Jarkko Sakkinen

set -euo pipefail

binary=$1
peer=$2
export RUST_LOG=off

host=$(scripts/host-platform.sh)
case "$host" in
  darwin-*) platform=macos ;;
  linux-*) platform=linux ;;
  win32-*) platform=windows ;;
esac
work=$(mktemp -d /tmp/ls-vl-XXXXXXXX)
service=
cleanup() {
  local status=$?
  trap - EXIT
  if [[ -n "$service" ]]; then
    if ! kill "$service" 2>/dev/null; then
      printf 'Varlink service exited early\n' >&2
      status=1
    fi
    for ((i=0; i<50; i++)); do
      kill -0 "$service" 2>/dev/null || break
      sleep 0.1
    done
    if kill -KILL "$service" 2>/dev/null; then
      printf 'Varlink service did not exit after SIGTERM\n' >&2
      status=1
    fi
    wait "$service" || :
  fi
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if [[ "$platform" == windows ]]; then
  name=landstrip-ci-$$
  endpoint=pipe:$name
  cwd=$(cygpath -w "$PWD")
else
  name=$work/s
  endpoint=unix:$name
  cwd=$PWD
fi

# Check the original frame before converting its contents to shell text.
cli() {
  status=0
  timeout 15 "$binary" "$@" >"$work/output" || status=$?
  "$peer" reply <"$work/output" | jq -ce '
    if keys - ["parameters", "continues"] == [] and
       (has("continues") == false or .continues == false) and
       (.parameters | type == "object")
    then .parameters else error("invalid CLI reply") end
  ' >"$work/parameters"
}

cli doctor
report=$(<"$work/parameters")
jq -e --arg platform "$platform" --argjson status "$status" '
  .platform == $platform and .shields == [] and
  (if .ok == true then $status == 0 and (has("error") | not)
   else .ok == false and $status == 1 and (.error | type == "string" and length > 0) end)
' <<<"$report" >/dev/null

probe='{"method":"io.github.landstrip.Diagnostics.Probe","parameters":{"shields":[]}}'
info='{"method":"org.varlink.service.GetInfo"}'
status_call='{"method":"io.github.landstrip.Windows.Status"}'
check_client() {
  local request=$1 parameters=$2 expected=$3
  shift 3
  jq -nc --argjson request "$request" --argjson parameters "$parameters" \
    '{$request, $parameters}' |
    timeout 15 "$peer" mock "$name-client" | {
      read -r ready
      [[ "$ready" == ready ]]
      cli "$@" --endpoint "$endpoint-client"
      [[ "$status" == "$expected" ]]
      jq -e --argjson expected "$parameters" '. == $expected' "$work/parameters" >/dev/null
    }
}

# Exercise status reporting independently of the actual host's health.
unavailable=$(jq -c '. + {ok:false, error:"test host unavailable", available:{
  filesystemTiers:[], networkMediation:false, unixSocketFiltering:false,
  processIsolation:false
}}' <<<"$report")
check_client "$probe" "$unavailable" 1 doctor
if [[ "$platform" == windows ]]; then
  for code in 0 1; do
    for kind in appContainer restrictedUser; do
      fixture=$(jq -nc --arg kind "$kind" --argjson code "$code" '
        (if $code == 0 then {} else {error:"test host unavailable"} end) as $error |
        {($kind): ($error + if $kind == "appContainer" then {} else {
          version:3, complete:true, restrictedAccounts:4, unrestrictedAccounts:1,
          proxyPortLow:40000, proxyPortHigh:40015, runner:"C:\\landstrip\\runner.exe",
          runnerHealthy:true, accountsHealthy:($code == 0)
        } end)}
      ')
      check_client "$status_call" "$fixture" "$code" windows status
    done
  done
fi

"$binary" serve --listen "$endpoint" &
service=$!
timeout 15 "$peer" incomplete "$name" <<<"$info"

jq -nc --arg platform "$platform" --arg cwd "$cwd" --argjson info "$info" \
  --argjson probe "$probe" --argjson status "$status_call" '
  def describe($interface):
    {method:"org.varlink.service.GetInterfaceDescription",
     parameters:{interface:("io.github.landstrip." + $interface)}};
  {cwd:$cwd, sources:[{format:"json",document:"{}"}]} as $input |
  {method:"io.github.landstrip.Policy.Check",parameters:{$input,shields:[]}} as $check |
  {method:"io.github.landstrip.Policy.Resolve",parameters:{$input}} as $resolve |
  [{method:"org.example.Missing.Ping"}, {method:"org.varlink.service.Unknown"},
   ($probe | .parameters = {unexpected:true})] as $errors |
  [$info, (([$probe] + $errors)[] + {oneway:true}), $errors[],
   ($probe + {more:true}), describe("Diagnostics"), describe("Jobs"),
   {method:"io.github.landstrip.Jobs.List"},
   {method:"io.github.landstrip.Jobs.Start",parameters:{program:42}},
   describe("Policy"), $check, $resolve, ($check | del(.parameters.shields)),
   ($resolve | .parameters.shields = []),
   if $platform == "linux" then {method:"io.github.landstrip.Attestation.List"}
   elif $platform == "windows" then
     describe("Windows"), $status, ($status + {parameters:{unexpected:true}})
   else empty end]
' | timeout 15 "$peer" exchange "$name" >"$work/replies"

jq -es --arg platform "$platform" --argjson report "$report" '
  def expect($test; $what): if $test then . else error($what) end;
  def interface($name): .[0].parameters.interfaces | index("io.github.landstrip." + $name) != null;
  def methods: [.parameters.description | split("\n")[] | scan("^method (\\w+)\\(") | .[0]];
  def invalid: .error == "org.varlink.service.InvalidParameter";
  expect(interface("Diagnostics") and interface("Jobs") and interface("Policy") and
         interface("Attestation") == ($platform == "linux") and
         interface("Windows") == ($platform == "windows") and
         (interface("Sandbox") or interface("Instances") | not); "GetInfo") |
  expect(.[1].error == "org.varlink.service.InterfaceNotFound" and
         .[2].error == "org.varlink.service.MethodNotFound" and (.[3] | invalid);
         "Varlink errors or unexpected oneway reply") |
  expect(.[4].continues != true and .[4].parameters == $report; "Probe") |
  expect(.[5].parameters.description | contains("method Probe(shields: []string)"); "Diagnostics") |
  expect((.[6] | methods) == ["Start","List","Get","Stop","Wait"] and
         (.[7].parameters.jobs | type == "array") and (.[8] | invalid); "Jobs") |
  expect(.[9].parameters.description |
         contains("method Check(input: Input, shields: []string)") and
         contains("method Resolve(input: Input)"); "Policy description") |
  expect(.[10] == {parameters:{}} and (.[11].parameters.policy.writeRoots | type == "array")
         and (.[12] | invalid) and (.[13] | invalid); "Policy replies") |
  if $platform == "linux" then
    expect(.[14].parameters.records | type == "array"; "Attestation.List")
  elif $platform == "windows" then
    expect((.[14] | methods) == ["Status"] and (.[15].parameters | length == 1) and
           (.[15].parameters | .restrictedUser // .appContainer) and
           (.[16] | invalid); "Windows.Status")
  else . end
' "$work/replies" >/dev/null

if [[ "$platform" == windows ]]; then
  expected=$(jq -sc '.[15].parameters' "$work/replies")
  code=$(jq -j 'if (.restrictedUser // .appContainer | has("error")) then 1 else 0 end' <<<"$expected")
  for mode in stdio endpoint; do
    if [[ "$mode" == stdio ]]; then
      cli windows status
    else
      cli windows status --endpoint "$endpoint"
    fi
    [[ "$status" == "$code" ]]
    jq -e --argjson expected "$expected" '. == $expected' "$work/parameters" >/dev/null
  done
fi
