#!/usr/bin/env bash
# SPDX-License-Identifier: FSL-1.1-MIT
# Copyright (c) 2026 Cua AI, Inc.
set -euo pipefail

work="${1:?work directory}"
out="${2:?output directory}"
init="${3:?static x86_64 cua-microvm-init}"
tag=linux-msft-wsl-6.18.54.1
revision=d504d40ab83839cb61942a812a99d183c42227b9
source_url=https://github.com/microsoft/WSL2-Linux-Kernel.git
mkdir -p "$work" "$out"
source_dir="$work/source"
stage="$work/stage"

# Static PIE is also valid for PID 1. Check ELF metadata directly.
if ! LC_ALL=C readelf -h "$init" | grep -E 'Machine:.*X86-64$'; then
  echo "expected an x86-64 ELF guest init: $init" >&2
  exit 1
fi
program_headers=$(readelf -lW "$init")
dynamic_section=$(readelf -dW "$init")
if [[ "$program_headers" == *INTERP* || "$dynamic_section" == *NEEDED* ]]; then
  echo "guest init requires a dynamic loader or libraries: $init" >&2
  exit 1
fi
git init -q "$source_dir"
git -C "$source_dir" fetch -q --depth=1 "$source_url" "refs/tags/$tag"
test "$(git -C "$source_dir" rev-parse 'FETCH_HEAD^{commit}')" = "$revision"
git -C "$source_dir" checkout -q --detach "$revision"

# Build the VMBus drivers and the filesystems PID 1 needs directly into the kernel.
cp "$source_dir/arch/x86/configs/config-wsl" "$source_dir/.config"
options=(HYPERV SCSI BLK_DEV_SD HYPERV_STORAGE HYPERV_NET HYPERV_VSOCKETS DXGKRNL VSOCKETS
         BLK_DEV_INITRD DEVTMPFS EXT4_FS SQUASHFS SQUASHFS_ZLIB OVERLAY_FS
         NET_9P NET_9P_FD 9P_FS)
config=()
for option in "${options[@]}"; do config+=(-e "$option"); done
"$source_dir/scripts/config" --file "$source_dir/.config" "${config[@]}" \
  -d MODULES -d DEBUG_INFO -e DEBUG_INFO_NONE -d DEBUG_INFO_BTF
make -C "$source_dir" ARCH=x86_64 olddefconfig
for option in "${options[@]}"; do
  grep -qx "CONFIG_$option=y" "$source_dir/.config" || {
    echo "kernel configuration did not enable CONFIG_$option" >&2
    exit 1
  }
done
export KBUILD_BUILD_TIMESTAMP='Thu Jan 1 00:00:00 UTC 1970'
export KBUILD_BUILD_USER=flip KBUILD_BUILD_HOST=release KBUILD_BUILD_VERSION=1
make -C "$source_dir" ARCH=x86_64 -j "${HCS_KERNEL_JOBS:-4}" bzImage

mkdir -p "$stage"
install -m 0644 "$source_dir/arch/x86/boot/bzImage" "$stage/kernel"
install -m 0644 "$source_dir/.config" "$stage/kernel.config"
install -m 0644 "$source_dir/COPYING" "$stage/COPYING.linux"
for notice in LICENSES/preferred/GPL-2.0 LICENSES/exceptions/Linux-syscall-note; do
  install -D -m 0644 "$source_dir/$notice" "$stage/$notice"
done
install -m 0644 "$(dirname "$0")/../../../../LICENSE.md" "$stage/LICENSE.cua"
{
  printf 'kernel_tag=%s\nkernel_revision=%s\nkernel_source=%s\n' "$tag" "$revision" "$source_url"
} > "$stage/BUILD"
# Use the kernel's newc generator so the archive can carry /dev/console without
# requiring a privileged builder. Mirror the Cua microVM initramfs mountpoints.
{
  for dir in dev proc sys base rw newroot; do printf 'dir /%s 0755 0 0\n' "$dir"; done
  printf 'nod /dev/console 0600 0 0 c 5 1\n'
  printf 'file /init %s 0755 0 0\n' "$(realpath "$init")"
} > "$work/initrd.list"
cc -O2 "$source_dir/usr/gen_init_cpio.c" -o "$work/gen_init_cpio"
"$work/gen_init_cpio" -t 0 "$work/initrd.list" > "$stage/initrd.cpio"
test -s "$stage/initrd.cpio"

name=flip-hcs-guest-x86_64.tar.gz
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 \
  -C "$stage" -czf "$out/$name" BUILD COPYING.linux LICENSE.cua LICENSES initrd.cpio kernel kernel.config
(cd "$out" && sha256sum "$name" > "$name.sha256")
