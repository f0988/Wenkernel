#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# 编译一个内核模块（ELF64 ET_REL）。
# 用法：module.sh <name> <src>
# WENKERNEL_NO_ACCEL 设置时给 accel 模块加 -DWENKERNEL_NO_NET_ACCEL。
# 注意：环境变量不参与 WBuild 指纹，切换后需 `wbuild build --force`。
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
name="${1:?module name}"
src="${2:?source path}"

common=(
    -c -O2
    -ffreestanding -fno-stack-protector -fno-builtin -fno-omit-frame-pointer
    -fno-unwind-tables -fno-asynchronous-unwind-tables -fcf-protection=none
    -mno-red-zone -mgeneral-regs-only -mcmodel=large -fno-pic -fno-pie
    -I "$ROOT"
)

case "$src" in
    *.cpp)
        compiler="${CXX:-g++}"
        common+=(-fno-exceptions -fno-rtti -fno-threadsafe-statics)
        ;;
    *)
        compiler="${CC:-gcc}"
        ;;
esac

if [[ "$name" == "accel" && -n "${WENKERNEL_NO_ACCEL:-}" ]]; then
    common+=(-DWENKERNEL_NO_NET_ACCEL)
fi

mkdir -p "$ROOT/out"
exec "$compiler" "${common[@]}" -o "$ROOT/out/$name.ko" "$ROOT/$src"