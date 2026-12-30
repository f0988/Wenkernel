#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# One-shot tool: compare wenkernel syscall.rs numbers against Linux x86_64 authoritative table.
# Usage (WSL): bash tools/cmp-syscalls.sh   (reads source only, no file modifications)
set -euo pipefail

SRC=rust/wenkernel-sys/src/syscall.rs
HDR=/usr/include/x86_64-linux-gnu/asm/unistd_64.h

grep -oE '^const SYS_[A-Z0-9_]+: u64 = [0-9]+' "$SRC" \
  | awk '{ n = $NF; name = $2; sub(/^const SYS_/, "", name); sub(/:$/, "", name); print n, name }' \
  | sort -n | uniq > /tmp/wenkernel_nums.txt

grep -oE '^#define __NR_[a-z0-9_]+ [0-9]+$' "$HDR" \
  | awk '{ print $3, $2 }' \
  | sed 's/__NR_//' | sort -n > /tmp/linux_nums.txt

echo "== wenkernel numbers: $(wc -l < /tmp/wenkernel_nums.txt)  linux numbers: $(wc -l < /tmp/linux_nums.txt) =="
echo

awk '
  NR == FNR { have[$1] = 1; next }
  !($1 in have) { print $1, $2 }
' /tmp/wenkernel_nums.txt /tmp/linux_nums.txt > /tmp/missing.txt

echo "== Linux has but wenkernel missing ($(wc -l < /tmp/missing.txt) total, sorted by number) =="
cat /tmp/missing.txt

echo
echo "== wenkernel declared but not in Linux table (possible typo or private number) =="
awk '
  NR == FNR { linux[$1] = 1; next }
  !($1 in linux) { print $1, $2 }
' /tmp/linux_nums.txt /tmp/wenkernel_nums.txt
