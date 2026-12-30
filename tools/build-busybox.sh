#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#构建 static-PIE (ET_DYN) busybox（musl），产物拷入 initramfs/bin/busybox。
#坑点（勿回退）：
#  - defconfig 后必须 CONFIG_PIE=y；SKIP_STRIP=y 保调试段与 PIE 可靠性。
#  - musl-gcc specs 不含 /usr/include，EXTRA_CFLAGS 需 -idirafter 补内核头。
#  - CONFIG_TC 依赖被移除的 CBQ 内核常量，必须禁。
#  - `ld -r`（applets/built-in.o 等中间步骤）与 -pie 冲突，故主 make 不传
#    static-pie（出的是 ET_EXEC）；最终链接用 .busybox_unstripped.cmd 重演
#    （把 LDFLAGS 参数位换成 -static-pie），make busybox_unstripped 会
#    递归重建依赖并漏传该 flag，不可用。
#工作目录默认 /var/tmp（/tmp 会被 WSL 清空丢缓存）。
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=${BUSYBOX_WORK:-/var/tmp/wenkernel-busybox}
VER=1.37.0
BB="$WORK/busybox-$VER"

if [ ! -x "$BB/.busybox_unstripped.cmd" ]; then
  mkdir -p "$WORK"
  if [ ! -d "$BB" ]; then
    curl -fL --max-time 180 -o "$WORK/bb.tar.bz2" "https://busybox.net/downloads/busybox-$VER.tar.bz2"
    tar -C "$WORK" -xjf "$WORK/bb.tar.bz2"
  fi
  cd "$BB"
  make CC=musl-gcc HOSTCC=gcc defconfig >/dev/null
  sed -i 's|# CONFIG_PIE is not set|CONFIG_PIE=y|' .config
  sed -i 's|# CONFIG_STATIC is not set|CONFIG_STATIC=y|' .config
  sed -i 's|^CONFIG_TC=.*|# CONFIG_TC is not set|' .config
  make CC=musl-gcc HOSTCC=gcc \
    EXTRA_CFLAGS='-fPIC -idirafter /usr/include -idirafter /usr/include/x86_64-linux-gnu' \
    SKIP_STRIP=y -j"$(nproc)" > /var/tmp/busybox-build.log 2>&1
fi

cd "$BB"
raw=$(cat .busybox_unstripped.cmd)
raw=${raw#cmd_busybox_unstripped := }
raw=${raw/\" \" /\" -static-pie\" }
echo "$raw" > relink.sh
sh relink.sh >/var/tmp/busybox-relink.log 2>&1
rm -f relink.sh

echo "built: $(file busybox_unstripped | head -1)"
./busybox_unstripped echo HOSTTEST-ok
cp busybox_unstripped "$ROOT/initramfs/bin/busybox"
echo "installed: $(ls -la "$ROOT/initramfs/bin/busybox")"
