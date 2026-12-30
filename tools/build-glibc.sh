#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p initramfs/bin
gcc -static-pie -O2 -o initramfs/bin/hello-glibc userland/linux/hello-glibc.c

echo "--- hello-glibc ---"
readelf -h initramfs/bin/hello-glibc | grep -E 'Type|Entry'
readelf -l initramfs/bin/hello-glibc | grep -E 'LOAD|INTERP' || true
ls -l initramfs/bin/hello-glibc
