#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# 打包 initramfs：staging = initramfs/ 内容 + 内核/用户态产物，再用 mkcpio 打成 newc。
# 产出：out/initramfs.cpio
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="$ROOT/out"
STAGING="$OUT/initramfs-root"

rm -rf "$STAGING"
mkdir -p "$STAGING" "$STAGING/bin" "$STAGING/opt/wenkernel/bin"

# cp -a 保留符号链接（busybox 等由 tools/build-busybox.sh 生成，可能缺席）
cp -a "$ROOT/initramfs/." "$STAGING/"

cp "$OUT/linux.elf" "$STAGING/bin/linux.elf"
cp "$OUT/hellok" "$STAGING/bin/hellok"
cp "$OUT/hello-threads" "$STAGING/bin/hello-threads"
cp "$OUT/hello-signals" "$STAGING/bin/hello-signals"
cp "$OUT/hello-fpu" "$STAGING/bin/hello-fpu"
cp "$OUT/hello-wn" "$STAGING/opt/wenkernel/bin/hello.wn"

# M29：Linux .ko 验收模块（insmod/rmmod/lsmod 用）。
mkdir -p "$STAGING/lib/modules"
cp "$OUT/linux_hello.ko" "$STAGING/lib/modules/wenko_hello.ko"

"$OUT/mkcpio" "$STAGING" "$OUT/initramfs.cpio"