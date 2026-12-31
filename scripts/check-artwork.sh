#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) Jarkko Sakkinen 2026

set -euo pipefail
export LC_ALL=C
CDPATH='' cd "$(dirname "$0")/.."

artwork() {
  local path image
  image='^.+\.(ai|apng|avif|bmp|cur|eps|gif|heic|heif|ico|jfif|jpeg|jpg|jxl|'
  image+='png|psd|svg|svgz|tif|tiff|webp|xbm|xcf|xpm)$'
  shopt -s nocasematch
  while IFS= read -r -d '' path; do
    [[ -e $path ]] || continue
    if [ "$path" = README.md ]; then
      jq -Rsj '
        select(test("(^|[\r\n\u2028\u2029])```mermaid[ \t]*($|[\r\n\u2028\u2029])"))
        | "README.md\u0000"
      ' < "$path"
    elif [[ ${path##*/} =~ $image ]]; then
      printf '%s\0' "$path"
    fi
  done
}

git ls-files -z --cached --others --exclude-standard | artwork |
  jq -Rs --rawfile manifest ARTWORK.md '
  def report($message): .errors += ["ARTWORK.md: \($message)"];

  # JSON.stringify leaves DEL unescaped, unlike jq.
  def quoted:
    split("\u007f") | map(tojson | .[1:-1]) | join("\u007f") | "\"\(.)\"";

  # Match Markdown cell whitespace, including Unicode spaces and the BOM.
  def space: "\\p{Z}\t-\r\ufeff";
  def trim: gsub("^[" + space + "]+|[" + space + "]+$"; "");

  def local_path:
    capture("^\\[(?<title>[^\\[\\]]+)\\]" +
            "\\((?:<(?<angle>[^<>]+)>|(?<bare>[^" + space + "()<>]+))\\)$")
    | select((.title | trim) != "")
    | (.angle // .bare)
    | select(test("[\\\\#?%:\u0000-\u001f]") | not)
    | select(split("/") | all(. != "" and . != "." and . != ".."));

  def check_row($artwork; $number; $line):
    ($line | split("|") | map(trim)) as $cells
    | ($cells[1] // "" | local_path // null) as $path
    | if ($cells | length) != 6 or $cells[0] != "" or $cells[5] != "" then
        report("\($number): malformed artwork row; expected four table cells")
      elif $path == null then
        report("\($number): malformed artwork row; expected an exact local Markdown link")
      else
        if .notices[$path] then
          report("\($number): duplicate notice for \($path | quoted)")
        else . end
        | .notices[$path] = true
        | if $artwork[$path] == null then
            report("\($number): stale notice for \($path | quoted)")
          else . end
        | if ($cells[2] | test("^© [0-9]{4} [^" + space + "]") | not)
             or $cells[3] != "CC-BY-SA-4.0" or $cells[4] == "" then
            report("\($number): expected © YEAR HOLDER, CC-BY-SA-4.0, and a license scope")
          else . end
      end;

  def check_table($artwork; $lines; $start):
    ($lines | length) as $n
    | ($start | until(. >= $n or ($lines[.] | trim) != ""; . + 1)) as $header
    | if ($lines[$header] // "" | test("^\\| *Artwork *\\| *Copyright *\\| *License *\\| *Scope *\\| *$") | not)
         or ($lines[$header + 1] // "" | test("^\\|(?: *-{3,} *\\|){4} *$") | not) then
        report("\($header + 1): expected the Artwork, Copyright, License, and Scope table")
      else
        ($header + 2 | until(. >= $n or ($lines[.] | test("^#{1,2} ")); . + 1)) as $boundary
        | ($boundary | until(. <= $header + 2 or ($lines[. - 1] | trim) != ""; . - 1)) as $stop
        | reduce range($header + 2; $stop) as $i (.; check_row($artwork; $i + 1; $lines[$i]))
      end;

  INDEX(split("\u0000")[] | select(length > 0); .) as $artwork
  | [$manifest | splits("\r?\n")] as $lines
  | ($lines | indices("## Artwork notices")) as $headings
  | {notices: {}, errors: []}
  | if ($headings | length) != 1 then
      report("expected exactly one \"## Artwork notices\" section")
    else
      check_table($artwork; $lines; $headings[0] + 1)
    end
  | reduce ($artwork | keys_unsorted[]) as $path (.;
      if .notices[$path] then . else report("missing notice for \($path | quoted)") end)
  | .errors | select(length > 0) | join("\n") + "\n" | halt_error(1)
'