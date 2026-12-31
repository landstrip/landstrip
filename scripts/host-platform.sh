#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) Jarkko Sakkinen 2026

set -euo pipefail

system=$(uname -s)
machine=$(uname -m)
case "$system" in
  Darwin) os=darwin ;;
  Linux) os=linux ;;
  MINGW*|MSYS*|CYGWIN*)
    os=win32
    machine=${PROCESSOR_ARCHITEW6432:-${PROCESSOR_ARCHITECTURE:-$machine}}
    ;;
  *) printf 'unsupported host: %s\n' "$system" >&2; exit 1 ;;
esac
case "$machine" in
  x86_64|amd64|AMD64) arch=x64 ;;
  arm64|aarch64|ARM64) arch=arm64 ;;
  *) printf 'unsupported host CPU: %s\n' "$machine" >&2; exit 1 ;;
esac
printf '%s-%s\n' "$os" "$arch"
