#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) Landstrip Contributors
# Assemble and smoke-test the type-2 AppImage inside the build container.

set -euo pipefail
export LC_ALL=C

die() {
  printf '%s\n' "$1" >&2
  exit 1
}

check_arch() {
  local header
  header="$(readelf -hW "$1")"
  [[ "$header" == *ELF64* && "$header" == *"little endian"* &&
    "$header" == *"$machine"* ]] || die "wrong ELF architecture for $target: $1"
}

target="${1:?missing Rust target}"
case "$target" in
  x86_64-unknown-linux-gnu) machine='Advanced Micro Devices X86-64' ;;
  aarch64-unknown-linux-gnu) machine=AArch64 ;;
  *) die "unsupported Linux target: $target" ;;
esac

runner=()
list_dependencies=(ldd)
if [[ "${BUILDARCH:?}" != "${TARGETARCH:?}" ]]; then
  arch="${target%%-*}"
  runner=("qemu-$arch" -L "/usr/$arch-linux-gnu")
  list_dependencies=("${runner[@]}" -E LD_TRACE_LOADED_OBJECTS=1)
fi

release="../../target/$target/release"
appdir="$PWD/AppDir"
host="$appdir/usr/bin/landstrip"
broker="$appdir/usr/bin/landstrip-broker"
licenses="$appdir/usr/share/licenses/landstrip"
mkdir -p "$appdir/usr/bin" "$licenses" /out
install -m 755 "$release/landstrip" "$release/landstrip-broker" "$appdir/usr/bin/"
ln -s usr/bin/landstrip "$appdir/AppRun"

check_arch /runtime
openssl_dso='lib(crypto|ssl)\.so'
for binary in "$host" "$broker"; do
  check_arch "$binary"
  [[ "$(readelf -p .comment "$binary")" == *'mold '* ]] \
    || die "$binary was not linked with mold"
  dynamic="$(readelf -dW "$binary")"
  if [[ "$binary" == "$host" && "$dynamic" != *'Shared library: [libc.so.6]'* ]]; then
    die 'host must use glibc'
  fi
  if [[ "$dynamic" =~ \((RPATH|RUNPATH)\) || "$dynamic" =~ $openssl_dso ]]; then
    die "$binary must not have RPATH, RUNPATH or OpenSSL dependencies"
  fi
  [[ "$dynamic" == *'(NEEDED)'* ]] || continue
  libs="$("${list_dependencies[@]}" "$binary")"
  if [[ "$libs" =~ $openssl_dso || "$libs" == *'not found'* ]]; then
    die "invalid dependency tree for $binary: $libs"
  fi
done

# Exercise the empty-environment resume entry point without requiring KVM.
status=0
resume="$(env -i "${runner[@]}" "$broker" --kvm-resume 0 2>&1)" || status=$?
[[ $status == 127 && "$resume" == 'broker restart: invalid broker handoff descriptor: 0' ]] \
  || die "broker failed to reach handoff validation: $resume"

cp LICENSE scripts/appimage-runtime.LICENSE "$licenses/"
cat >"$appdir/landstrip.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=landstrip
Exec=landstrip
Icon=landstrip
Categories=Development;
Terminal=true
EOF
base64 -d >"$appdir/landstrip.png" <<'EOF'
iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==
EOF
ln -s landstrip.png "$appdir/.DirIcon"

# Use gzip for compatibility with the pinned runtime and AppImageLauncher.
env -u SOURCE_DATE_EPOCH mksquashfs "$appdir" payload.squashfs \
  -comp gzip -noappend -all-root -all-time "$SOURCE_DATE_EPOCH" -mkfs-time "$SOURCE_DATE_EPOCH"
cat /runtime payload.squashfs >/out/landstrip
chmod 755 /out/landstrip
[[ "$(od -An -tx1 -j8 -N3 /out/landstrip | tr -d ' \n')" == 414902 ]] \
  || die 'not a type-2 AppImage'
if ((${#runner[@]} == 0)); then
  APPIMAGE_EXTRACT_AND_RUN=1 /out/landstrip --version
else
  # Foreign ELF handlers may reject the AppImage marker in the ELF header.
  # Run the payload extracted from the finished image, not the staging tree.
  unsquashfs -o "$(stat -c %s /runtime)" -d extracted /out/landstrip
  cmp "$broker" extracted/usr/bin/landstrip-broker
  "${runner[@]}" extracted/AppRun --version
fi
