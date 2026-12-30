#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p initramfs/lib initramfs/bin
cp /usr/lib/x86_64-linux-musl/libc.so initramfs/lib/ld-musl-x86_64.so.1
musl-gcc -O2 -o initramfs/bin/hello-dyn userland/linux/hello-dyn.c

echo "--- hello-dyn ---"
readelf -h initramfs/bin/hello-dyn | grep -E 'Type|Entry'
readelf -l initramfs/bin/hello-dyn | grep -E 'INTERP|LOAD|DYNAMIC' 
readelf -p .interp initramfs/bin/hello-dyn | tail -2
echo "--- ld-musl ---"
ls -l initramfs/lib/ld-musl-x86_64.so.1
