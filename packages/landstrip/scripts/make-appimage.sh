#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) Landstrip Contributors
# Assemble and smoke-test the type-2 AppImage inside the target container.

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

release="target/$target/release"
appdir="$PWD/AppDir"
host="$appdir/usr/bin/landstrip"
broker="$appdir/usr/bin/landstrip-broker"
licenses="$appdir/usr/share/licenses/landstrip"
mkdir -p "$appdir/usr/bin" "$appdir/usr/lib" "$licenses" /out
install -m 755 "$release/landstrip" "$release/landstrip-broker" "$appdir/usr/bin/"
ln -s usr/bin/landstrip "$appdir/AppRun"

check_arch /runtime
check_arch "$host"
check_arch "$broker"
host_dynamic="$(readelf -dW "$host")"
broker_dynamic="$(readelf -dW "$broker")"
[[ "$host_dynamic" == *'Shared library: [libc.so.6]'* ]] || die 'host must use glibc'
paths="$(awk '/\((RPATH|RUNPATH)\)/ { print $2, $NF }' <<<"$host_dynamic")"
[[ "$paths" == "(RUNPATH) [\$ORIGIN/../lib]" ]] || die "unexpected host search path: $paths"
if [[ "$broker_dynamic" =~ \((RPATH|RUNPATH)\) ||
  "$broker_dynamic" =~ lib(crypto|ssl)\.so ]]; then
  die 'landstrip-broker must not have RPATH, RUNPATH or OpenSSL dependencies'
fi
if [[ "$broker_dynamic" == *'(NEEDED)'* ]]; then
  broker_libs="$(ldd "$broker")"
  if [[ "$broker_libs" =~ lib(crypto|ssl)\.so || "$broker_libs" == *'not found'* ]]; then
    die "invalid landstrip-broker dependency tree: $broker_libs"
  fi
fi
# Exercise the empty-environment resume entry point without requiring KVM.
status=0
resume="$(env -i "$broker" --kvm-resume 0 2>&1)" || status=$?
[[ $status == 127 && "$resume" == 'broker restart: invalid broker handoff descriptor: 0' ]] \
  || die "broker failed to reach handoff validation: $resume"

# RUNPATH applies only to direct dependencies. Require both DT_NEEDED entries
# and check the loader actually selects the bundled copies, not system DSOs.
libdir="/usr/lib/$(gcc -print-multiarch)"
for lib in libcrypto.so.3 libssl.so.3; do
  [[ "$host_dynamic" == *"Shared library: [$lib]"* ]] || die "host does not need $lib"
  dso="$appdir/usr/lib/$lib"
  install -m 644 "$libdir/$lib" "$dso"
  check_arch "$dso"
  dynamic="$(readelf -dW "$dso")"
  [[ "$dynamic" == *"Library soname: [$lib]"* ]] || die "invalid SONAME for $lib"
  if [[ "$dynamic" =~ \((RPATH|RUNPATH)\) ]]; then
    die "unexpected search path in $lib"
  fi
done
loaded="$(ldd "$host")"
for lib in libcrypto.so.3 libssl.so.3; do
  path="$(awk -v lib="$lib" '$1 == lib { print $3 }' <<<"$loaded")"
  [[ "$path" -ef "$appdir/usr/lib/$lib" ]] || die "host resolved $lib to $path"
done

cp LICENSE scripts/appimage-runtime.LICENSE /usr/share/common-licenses/Apache-2.0 "$licenses/"
cp /usr/share/doc/libssl3/copyright "$licenses/OpenSSL.copyright"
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
if [[ "${BUILDARCH:?}" == "${TARGETARCH:?}" ]]; then
  APPIMAGE_EXTRACT_AND_RUN=1 /out/landstrip --version
else
  # Foreign ELF handlers may reject the AppImage marker in the ELF header.
  # Run the payload extracted from the finished image, not the staging tree.
  unsquashfs -o "$(stat -c %s /runtime)" -d extracted /out/landstrip
  cmp "$broker" extracted/usr/bin/landstrip-broker
  extracted/AppRun --version
fi
