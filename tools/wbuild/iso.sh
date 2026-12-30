#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# 打包 BIOS+EFI 混合 ISO。
# WENKERNEL_DISKROOT -> GRUB default=2；WENKERNEL_BLK_TEST -> default=3。
# 这两个环境变量不参与 WBuild 指纹：切换后需 `wbuild build --force`。
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="$ROOT/out"
ISODIR="$OUT/iso"

rm -rf "$ISODIR"
mkdir -p "$ISODIR/boot/grub"

cp "$OUT/wenkernel.bzImage" "$ISODIR/boot/wenkernel.bzImage"

cfg="$(cat "$ROOT/config/grub.cfg")"
if [[ -n "${WENKERNEL_DISKROOT:-}" ]]; then
    cfg="${cfg/set default=0/set default=2}"
elif [[ -n "${WENKERNEL_BLK_TEST:-}" ]]; then
    cfg="${cfg/set default=0/set default=3}"
fi
printf '%s' "$cfg" > "$ISODIR/boot/grub/grub.cfg"

# M24：gfxterm 需要字体才会真正切换到线性帧缓冲（否则 GRUB 留在文本模式，
# 内核 screen_info.lfb_* 全 0，fbcon 禁用 → 图形窗口黑屏）。字体随 ISO 一起带。
font_src=""
for f in /usr/share/grub/unicode.pf2 /usr/share/grub2/unicode.pf2 \
         /boot/grub/fonts/unicode.pf2 /boot/grub2/fonts/unicode.pf2; do
    if [[ -f "$f" ]]; then
        font_src="$f"
        break
    fi
done
if [[ -n "$font_src" ]]; then
    mkdir -p "$ISODIR/boot/grub/fonts"
    cp "$font_src" "$ISODIR/boot/grub/fonts/unicode.pf2"
else
    echo "warning: unicode.pf2 not found; GRUB stays in text mode and fbcon will be disabled" >&2
fi

if [[ -f "$OUT/alpine-boot.cpio" ]]; then
    cp "$OUT/alpine-boot.cpio" "$ISODIR/boot/alpine.cpio"
else
    printf 'SKIP!' > "$ISODIR/boot/alpine.cpio"
fi

grub-mkrescue -o "$OUT/wenkernel.iso" "$ISODIR"