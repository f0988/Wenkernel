#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Alpine 第二段 cpio（M10.3 启动层）。
# - out/alpine-rootfs 存在：cp -a 保留符号链接，覆盖 inittab/resolv.conf/shebang 自测脚本，重新打包
# - 缺席：写 <4KiB 占位文本，内核按非 newc 魔数 SKIP
# 注意：注入内容变化靠脚本内容哈希（脚本在 inputs 里）；树内容也在 inputs 里。
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="$ROOT/out"
TREE="$OUT/alpine-rootfs"
STAGING="$OUT/alpine-boot-root"
CPIO="$OUT/alpine-boot.cpio"
STAMP="$OUT/alpine-boot.rev"
REV="m24-fbcon-vt"

mkdir -p "$OUT"

if [[ -d "$TREE" ]]; then
    rm -rf "$STAGING"
    mkdir -p "$STAGING"
    # 必须用 cp -a：普通 cp 会把 /bin/sh、/lib/* 等符号链接拉平成实体文件
    cp -a "$TREE/." "$STAGING"

    # Alpine minirootfs 的 root 在 /etc/shadow 里是锁定态（密码字段 '*'），
    # busybox login 会直接 Login incorrect。QEMU 验证形态清空密码字段，
    # root 免密登录（与发行版安全策略的偏差，只影响本镜像）。
    # 注意：磁盘根 tools/mkrootfs-ext2.sh 有同样的处理，两份必须同步。
    if [[ -f "$STAGING/etc/shadow" ]]; then
        sed -i 's/^root:[*!]:/root::/' "$STAGING/etc/shadow"
    fi

    cat > "$STAGING/etc/inittab" <<'EOF'
# WenKernel dist inittab: busybox init + six fbcon VTs
::sysinit:/etc/init.d/rcS
# 探针：init 走到"派发作业"阶段才会执行。屏幕上看到这行说明 init 本身没问题，
# 问题在 getty/login；看不到说明 init 根本没跑起来（回到内核/serial 去查）。
::once:echo [init] job phase reached
::respawn:/sbin/getty -L tty1 115200 linux
::respawn:/sbin/getty -L tty2 115200 linux
::respawn:/sbin/getty -L tty3 115200 linux
::respawn:/sbin/getty -L tty4 115200 linux
::respawn:/sbin/getty -L tty5 115200 linux
::respawn:/sbin/getty -L tty6 115200 linux
::restart:/sbin/init
::ctrlaltdel:/sbin/reboot
EOF

    # M25：getty 的欢迎语（六个 VT 共用）。文件里放的是真实 ESC 字节（宿主
    # printf 展开），不依赖 getty 对 issue 的反斜杠转义处理；fbcon 解析 SGR，
    # 串口看到的是原始控制字节（与 Linux colored console 一致）。顺手替换掉
    # Alpine 自带的 issue，登录屏才是 WenKernel 的样子。
    printf '\033[90mWelcome to \033[0m\033[1;36mWenKernel 2.0\033[0m\033[90m (x86_64)\033[0m\n\033[90mCtrl+Alt+F1..F6 switch virtual terminals\033[0m\n\n' \
        > "$STAGING/etc/issue"

    mkdir -p "$STAGING/etc/init.d"
    cat > "$STAGING/etc/init.d/rcS" <<'EOF'
#!/bin/sh
# WenKernel dist sysinit: tmpfs /tmp, hostname, mdev, klogd
#
# 关键：busybox init 对 ::sysinit: 是 waitfor 语义——rcS 不返回，六个 getty
# 就一个都不会启动。所以重活整体丢进后台子 shell，rcS 立刻返回。
# 每步仍打一行：万一子 shell 卡住，屏幕（tty1）能直接看出停在哪一步。
#
# M25：输出对齐发行版启动日志（绿色 [  OK  ] / 红色 [FAILED]）。printf 的
# \033 是 ESC，fbcon 支持 SGR 后这行在屏幕上是彩色的；串口侧看到的是同一
# 份字节，转义序列会被当成普通控制码（与 Linux 的 colored console 一致）。
ok()   { printf '\033[1;32m[  OK  ]\033[0m %s\n' "$1"; }
fail() { printf '\033[1;31m[FAILED]\033[0m %s\n' "$1"; }
(
ok "Reached sysinit"
mkdir -p /tmp /var/run /var/log /run
if mount -t tmpfs -o mode=1777 tmpfs /tmp; then
    ok "Mounting tmpfs on /tmp"
else
    fail "Mounting tmpfs on /tmp"
fi
if hostname WenKernel 2>/dev/null; then
    ok "Setting hostname to WenKernel"
fi
if [ -x /sbin/mdev ]; then
    /sbin/mdev -s >/dev/null 2>&1
    ok "Populating /dev (mdev -s)"
fi
if [ -x /sbin/klogd ] && [ -c /dev/kmsg ]; then
    /sbin/klogd -c 4 2>/dev/null &
    ok "Starting klogd"
fi
ok "Sysinit complete"
) &
exit 0
EOF
    chmod 755 "$STAGING/etc/init.d/rcS"

    cat > "$STAGING/etc/resolv.conf" <<'EOF'
# injected by WenKernel build (QEMU user-net DNS)
nameserver 10.0.2.3
EOF

    # 登录 shell 在打印第一个提示符之前会 source /etc/profile。Alpine 原版
    # 用了 $(hostname) 和 $(id -u) 两个命令替换——每个都要 fork + 管道，
    # 这条路径一旦出问题，表现就是"login 成功、motd 打完、永远没有提示符"。
    # 这里换成纯参数展开，零 fork。
    cat > "$STAGING/etc/profile" <<'EOF'
# WenKernel dist profile (no command substitution on purpose)
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PAGER=less
umask 022
: "${HOSTNAME:=WenKernel}"
PS1='${HOSTNAME}:${PWD}# '
EOF

    # root 的家目录在 minirootfs 里是空的。login 成功后会 chdir 到 /root，
    # 于是 `ls` 什么都不打印——看起来像"命令没反应"，其实是空目录的正常行为。
    # 这里放两个文件：既是发行版该有的样子，也是 getdents/readdir 的冒烟测试。
    mkdir -p "$STAGING/root"
    cat > "$STAGING/root/README" <<'EOF'
WenKernel 2.0
==============

You are on a real console: six virtual terminals on the framebuffer.

  Ctrl+Alt+F1 .. Ctrl+Alt+F6   switch VT (each one is an independent login)
  Ctrl+Alt+Del                 reboot

Useful first commands:

  uname -a        kernel / hostname
  ls /            root filesystem (this one has content)
  ls /dev         device nodes served by devfs
  mount           mounted filesystems
  dmesg           kernel log ring

This file exists partly so `ls` in /root has something to show.
EOF
    cat > "$STAGING/root/hello.txt" <<'EOF'
If you can read this, the VFS, the console and the shell all work.
EOF

    # M10.5 shebang 自测：解释器是 `busybox echo`（无附加参数）。
    # 内核 shebang 生效 -> busybox echo <脚本>，退出 0；
    # 若 execve 返回 -ENOEXEC 由 sh 兜底 -> 执行 exit 9。
    cat > "$STAGING/etc/wenkernel-shebang.sh" <<'EOF'
#!/bin/busybox echo
# fallback marker: interpreted by sh only when execve returned ENOEXEC
exit 9
EOF
    chmod 755 "$STAGING/etc/wenkernel-shebang.sh"

    "$OUT/mkcpio" "$STAGING" "$CPIO"
    printf '%s' "$REV" > "$STAMP"
else
    printf 'not-a-cpio placeholder (run tools/fetch-alpine-rootfs.sh)\n' > "$CPIO"
    rm -f "$STAMP"
fi