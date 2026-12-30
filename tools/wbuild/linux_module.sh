#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# 构建 Linux ABI .ko 验收模块（M29）。
#
# 用法：linux_module.sh <name> <src>
#   <name>  输出文件名（out/<name>.ko）
#   <src>   模块源文件（相对仓库根）
#
# 默认（无 WENKERNEL_KO_KDIR）：用 modules/linux/linux_module_shim.h 做
# standalone 构建，产出与真实 .ko 同形的 ELF64 ET_REL：
#   -mcmodel=kernel（对内核符号生成 PC32/PLT32，验证低地址装载路径）
#   .modinfo(name=/vermagic=/license=) + .gnu.linkonce.this_module + init_module
#
# 真 kbuild（可选）：
#   WENKERNEL_KO_KDIR=/lib/modules/$(uname -r)/build \
#       bash tools/wbuild/linux_module.sh linux_hello modules/linux/hello_linux.c
# 环境变量不参与 WBuild 指纹；切换构建方式后需要 `wbuild build --force`。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
name="${1:?module name}"
src="${2:?source path}"
mkdir -p "$ROOT/out"

if [[ -n "${WENKERNEL_KO_KDIR:-}" && -d "${WENKERNEL_KO_KDIR}" ]]; then
    builddir="$ROOT/out/linux_ko_build"
    rm -rf "$builddir"
    mkdir -p "$builddir"
    cp "$ROOT/modules/linux/"* "$builddir/"
    make -C "$WENKERNEL_KO_KDIR" M="$builddir" modules
    cp "$builddir/hello_linux.ko" "$ROOT/out/$name.ko"
else
    exec "${CC:-gcc}" -c -O2 \
        -ffreestanding -fno-stack-protector -fno-builtin -fno-omit-frame-pointer \
        -fno-unwind-tables -fno-asynchronous-unwind-tables -fcf-protection=none \
        -mno-red-zone -mgeneral-regs-only -mcmodel=kernel -fno-pic -fno-pie \
        -DWENKERNEL_KO_STANDALONE -I "$ROOT/modules/linux" \
        -o "$ROOT/out/$name.ko" "$ROOT/$src"
fi
