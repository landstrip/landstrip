#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) Landstrip Contributors

set -euo pipefail

# Cargo writes one JSON object per line, including artifacts for dependencies.
windows=false
case "$OSTYPE" in msys*|cygwin*) windows=true ;; esac
jq -neRj --arg name "${1:-landstrip}" --arg kind "${2:-bin}" --argjson windows "$windows" '
  reduce (inputs | fromjson) as $msg (null;
    $msg.target as $target |
    if ($msg.reason | type) != "string" then error("Invalid Cargo message")
    elif $msg.reason != "compiler-artifact" then .
    elif ($target.name | type) != "string" or ($target.kind | type) != "array"
    then error("Invalid Cargo artifact target")
    elif $target.name != $name or ($target.kind | index($kind)) == null then .
    elif . != null then error("Cargo reported multiple \($name) executables")
    else $msg.executable |
      if type == "string" and (test("[\u0000\r\n]") | not) and
         (if $windows then test("^([A-Za-z]:)?[/\\\\]") else startswith("/") end)
      then . else error("Invalid \($name) executable path from Cargo") end
    end
  ) // error("Cargo did not report a \($name) executable")
'
