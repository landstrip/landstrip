# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) 2026 Orgwide Contributors

def read_json($file):
  try fromjson catch error("\($file): invalid JSON");

def valid_host:
  if startswith("[") then
    .[1:-1] | split("::") as $parts |
    [$parts[] | split(":")[]] |
    all(.[]; test("^[0-9a-f]{1,4}$"; "i")) and
    ((($parts | length) == 1 and length == 8) or
     (($parts | length) == 2 and length < 8))
  elif test("(^|[.])[0-9]+[.]?$") then
    rtrimstr(".") | split(".") |
    length == 4 and all(.[]; test("^[0-9]+$") and tonumber <= 255)
  else true end;

# Match the tarball against the path, never the query or fragment.
def registry($source; $filename):
  ("(?<base>https?://(?:[^/?#\\s]*@)?" +
   "(?<host>[a-z0-9._-]+|\\[[0-9a-f:]+\\])(?::(?<port>[0-9]+))?" +
   "/(?:[^?#\\s]*/)?)(?<file>[^/?#]*)(?:[?#].*)?\\z") as $pattern |
  [strings | capture("\\A" + $pattern; "i")][0] as $url |
  if $url.file != $filename or ($url.host | valid_host | not) or
     ($url.port // "0" | tonumber) > 65535
  then error("\($source): resolved must be a registry URL for " +
             $filename)
  else $url.base end;
