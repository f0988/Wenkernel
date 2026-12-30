#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# 把日志里的裸地址批量翻译成 函数 + 源文件:行号。
#
# 用法（仓库根目录，WSL）：
#   bash tools/symbolize.sh out/test-bios.log
#   bash tools/symbolize.sh < out/test-bios.log
#   WENKERNEL_ELF=out/wenkernel bash tools/symbolize.sh out/test-bios.log
#
# 前提：out/wenkernel 未 strip（wbuild.toml 不 strip 内核产物），
# set_strip("none")），并安装了 binutils 的 addr2line/nm。
set -u

ELF="${WENKERNEL_ELF:-out/wenkernel}"

if [ "${1:-}" = "-e" ]; then
    ELF="${2:-}"
    shift 2 || true
fi

LOG="${1:-}"

if [ ! -f "$ELF" ]; then
    echo "symbolize: ELF 不存在: $ELF（先运行 wbuild build）" >&2
    exit 1
fi

if ! command -v addr2line >/dev/null 2>&1; then
    echo "symbolize: 找不到 addr2line（安装 binutils）" >&2
    exit 1
fi

if command -v nm >/dev/null 2>&1; then
    if ! nm "$ELF" 2>/dev/null | grep -q ' [tT] '; then
        echo "symbolize: $ELF 没有符号表（可能被 strip）；请检查是否有额外的 strip 步骤" >&2
    fi
fi

if [ -n "$LOG" ]; then
    if [ ! -f "$LOG" ]; then
        echo "symbolize: 日志不存在: $LOG" >&2
        exit 1
    fi
    ADDRS="$(grep -oE '0x[0-9a-fA-F]+' "$LOG")"
else
    ADDRS="$(cat)"
fi

# 去重但保留首次出现顺序。
ADDRS="$(printf '%s\n' "$ADDRS" | awk 'NF && !seen[$0]++')"

if [ -z "$ADDRS" ]; then
    echo "symbolize: 没有找到 0x... 形式的地址"
    exit 0
fi

while IFS= read -r addr; do
    [ -z "$addr" ] && continue
    echo "== $addr"
    addr2line -e "$ELF" -f -C -i "$addr" 2>/dev/null | sed 's/^/   /'
done <<< "$ADDRS"