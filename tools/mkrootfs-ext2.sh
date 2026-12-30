#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# M10.11：把 out/alpine-rootfs 树打成可启动的 ext2 磁盘镜像（磁盘根形态）。
#
# 用法：
#   tools/fetch-alpine-rootfs.sh        # 先跑：生成 out/alpine-rootfs
#   tools/mkrootfs-ext2.sh              # 再跑：生成 out/rootfs.ext2
#   WENKERNEL_ROOTFS_EXT4=1 tools/mkrootfs-ext2.sh   # M11.2：ext4 形态（extents+HTree）
#   WENKERNEL_ROOTFS_EXT4=1 WENKERNEL_ROOTFS_EXT4_RW=1 tools/mkrootfs-ext2.sh
#                                       # M11.16：可写挂载的 ext4（extents+HTree+
#                                       # journal，但关掉内核写路径不维护的
#                                       # metadata_csum / 64bit / orphan_file）。
#                                       # 不加 EXT4_RW 时 ext4 默认形态仍只读。
#   WENKERNEL_ROOTFS_NOJOURNAL=1 tools/mkrootfs-ext2.sh  # M11.3：无 journal 形态（验证
#                                       # 「无日志卷直写 home」路径；ext2 本就无日志）
#   WENKERNEL_DISKROOT=1 wbuild run qemu          # QEMU 以 virtio-blk 挂该镜像做根
#
# 产物（out/ 下，gitignore）：
#   out/rootfs.ext2                     ext2 根镜像（M10.11 只读挂载；M10.14 的
#                                       `rw` cmdline 由内核整树克隆进 tmpfs 作
#                                       RAM 根，镜像本身不被写回）
#
# 依赖：mke2fs（e2fsprogs；busybox mkfs.ext2 亦可）。刻意的与 WBuild 构建
# 链解耦：镜像内容变化靠 mtime 重新运行本脚本，内核不嵌入该镜像。

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/out"
SRC="${OUT}/alpine-rootfs"
STAGING="${OUT}/rootfs-ext2-staging"
IMG="${OUT}/rootfs.ext2"

die() { echo "error: $*" >&2; exit 1; }

command -v mke2fs >/dev/null 2>&1 || die "mke2fs 不在 PATH（安装 e2fsprogs）"
[[ -d "${SRC}" ]] || die "缺少 ${SRC}；先跑 tools/fetch-alpine-rootfs.sh"

# ---- staging：cp -a 保留符号链接/权限；镜像内目录在解包树已存在则沿用 ----
rm -rf "${STAGING}"
mkdir -p "${STAGING}"
cp -a "${SRC}/." "${STAGING}/"

# 挂载点目录：devfs/procfs 挂到 /dev、/proc，ext2 镜像里必须有这两个目录。
mkdir -p "${STAGING}/dev" "${STAGING}/proc" "${STAGING}/sys"

# 与 alpine-boot.cpio 同源的发行版注入件（tmpfs 灌入路径由 wbuild 的 alpine 目标做，
# 磁盘根路径在这里做）：inittab 定义 sysinit/respawn 作业；resolv.conf 供
# libc 解析器使用（QEMU user-net DNS 10.0.2.3）。
mkdir -p "${STAGING}/etc"
cat > "${STAGING}/etc/inittab" <<'EOF'
# /etc/inittab -- WenKernel dist boot (busybox init)
# M24：六个 VT 各起一个 getty；Ctrl+Alt+F1..F6 在 fbcon 上切换。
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
::shutdown:/bin/umount -a -r
EOF
# M25：getty 欢迎语（六个 VT 共用）。文件里放真实 ESC 字节（宿主 printf
# 展开），fbcon 解析 SGR 上色；串口看到原始控制字节（与 Linux colored
# console 一致）。替换 Alpine 自带 issue，登录屏才是 WenKernel 的样子。
printf '\033[90mWelcome to \033[0m\033[1;36mWenKernel 2.0\033[0m\033[90m (x86_64)\033[0m\n\033[90mCtrl+Alt+F1..F6 switch virtual terminals\033[0m\n\n' \
    > "${STAGING}/etc/issue"
cat > "${STAGING}/etc/resolv.conf" <<'EOF'
nameserver 10.0.2.3
options timeout:30 attempts:5
EOF
# options 行的来历：QEMU user-net 的 slirp 把 DNS 转发给宿主解析器，宿主
# 侧偶发慢过 musl 默认 5s timeout，apk update 首查报 DNS transient error、
# 重试后成功。实测（2026-10-30）带 30s 超时后 apk update 全绿（2 repos、
# 28668 distinct packages，https/TLS 握手通过）。

# 登录 shell 在打印第一个提示符之前会 source /etc/profile。Alpine 原版用了
# $(hostname) 和 $(id -u) 两个命令替换——每个都要 fork + 管道，这条路径一旦
# 出问题，表现就是"login 成功、motd 打完、永远没有提示符"。换成纯参数展开。
cat > "${STAGING}/etc/profile" <<'EOF'
# WenKernel dist profile (no command substitution on purpose)
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PAGER=less
umask 022
: "${HOSTNAME:=WenKernel}"
PS1='${HOSTNAME}:${PWD}# '
EOF

# 与 tools/wbuild/alpine.sh 同步：minirootfs 的 /root 是空的，login 后
# chdir 到 /root 再 `ls` 什么都不打印，容易被误当成"命令没反应"。
mkdir -p "${STAGING}/root"
cat > "${STAGING}/root/README" <<'EOF'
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
cat > "${STAGING}/root/hello.txt" <<'EOF'
If you can read this, the VFS, the console and the shell all work.
EOF

# M10.15：apk 安装链路的镜像侧准备——仓库统一改 http（TLS 依赖尚未验证；
# QEMU user-net 不限制协议），分支号取 /etc/alpine-release 去掉 patch 段。
# minirootfs 自带 repositories 时就地改写，缺失时按分支生成 main/community。
ALPINE_REL="$(cat "${STAGING}/etc/alpine-release" 2>/dev/null || true)"
ALPINE_BRANCH="${ALPINE_REL%.*}"
[[ -n "${ALPINE_BRANCH}" ]] || ALPINE_BRANCH="3.24"
mkdir -p "${STAGING}/etc/apk"
if [[ -f "${STAGING}/etc/apk/repositories" ]]; then
    sed -i 's#https://#http://#g' "${STAGING}/etc/apk/repositories"
else
    cat > "${STAGING}/etc/apk/repositories" <<EOF
http://dl-cdn.alpinelinux.org/alpine/v${ALPINE_BRANCH}/main
http://dl-cdn.alpinelinux.org/alpine/v${ALPINE_BRANCH}/community
EOF
fi

# Alpine minirootfs 的 root 在 /etc/shadow 里是锁定态（密码字段 '*'），
# busybox login 会直接 Login incorrect。QEMU 验证形态清空密码字段，
# root 免密登录（与发行版安全策略的偏差，只影响本镜像）。
sed -i 's/^root:[*!]:/root::/' "${STAGING}/etc/shadow"

# inittab 的 sysinit 作业（M24）：挂 /tmp tmpfs、设 hostname、跑 mdev -s，
# 再拉起可用的基础服务。失败一律忽略：用户态是验收环境，不该因某个 applet
# 缺席而卡住 getty。/dev /proc /sys 由内核自动挂，这里不重复。
mkdir -p "${STAGING}/etc/init.d"
cat > "${STAGING}/etc/init.d/rcS" <<'EOF'
#!/bin/sh
# WenKernel dist boot sysinit
#
# busybox init 对 ::sysinit: 是 waitfor 语义——rcS 不返回，六个 getty 就一个
# 都不会启动。重活整体丢进后台子 shell，rcS 立刻返回。
# 每步打一行：子 shell 卡住时屏幕（tty1）能直接看出停在哪一步。
#
# M25：输出对齐发行版启动日志（绿色 [  OK  ] / 红色 [FAILED]）。printf 的
# \033 是 ESC，fbcon 支持 SGR 后这行在屏幕上是彩色的。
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
chmod 755 "${STAGING}/etc/init.d/rcS"

# ---- 打镜像：ext2、块大小 1024（内核后端支持 1024/2048/4096）。
# 显式容量：256 MiB 足够 minirootfs + apk 工作留量。
# M11.2：WENKERNEL_ROOTFS_EXT4=1 打 ext4 镜像（mke2fs -t ext4 默认开
# extents + HTree），验证内核 ext4 读兼容路径；产物名固定 rootfs.ext2，
# 与 wbuild/test-qemu 的挂载约定（root=/dev/vda → out/rootfs.ext2）不变。
FS_TYPE="ext2"
[[ "${WENKERNEL_ROOTFS_EXT4:-0}" == "1" ]] && FS_TYPE="ext4"
# M11.12：ext4 默认带 journal，内核 rw 挂载会先装载/重放 jbd2 日志再开放写
# 路径（日志不可用时拒绝 rw，回退 RAM 克隆）。WENKERNEL_ROOTFS_NOJOURNAL=1 可
# 打「无日志 ext4」，用于对照验证无日志写路径（M11.3 形态）。
IMG_BLOCKS=$((256 * 1024))
rm -f "${IMG}"

# M11.16：内核写路径只维护 32 字节组描述符与前缀计数，凡它做不到的特性位一律
# 拒绝可写挂载（ext2.rs::prepare_rw 返 -EROFS，kmain 回退只读/克隆）。默认的
# `mke2fs -t ext4` 开着 metadata_csum + 64bit，所以「ext4 可写」必须显式关掉
# 这两位，否则镜像只能只读使用：
#   WENKERNEL_ROOTFS_EXT4=1 WENKERNEL_ROOTFS_EXT4_RW=1 tools/mkrootfs-ext2.sh
# 保留 extents + dir_index（HTree）+ has_journal——真正的 ext4 写路径（extent
# 树增长/分裂 + jbd2 事务）都能被这一档镜像覆盖。
#
# 只写这两位是因为它们的名字在 ext4 诞生起就存在；较新 e2fsprogs 还会自动加
# metadata_csum_seed / orphan_file，名字不是所有版本都认，用下面这个口子按需补
# （例如 WENKERNEL_ROOTFS_EXT4_RW_EXTRA=',^orphan_file,^metadata_csum_seed'）。
FS_FEATURES=""
if [[ "${FS_TYPE}" == "ext4" && "${WENKERNEL_ROOTFS_EXT4_RW:-0}" == "1" ]]; then
    FS_FEATURES="-O ^metadata_csum,^64bit${WENKERNEL_ROOTFS_EXT4_RW_EXTRA:-}"
    [[ "${WENKERNEL_ROOTFS_NOJOURNAL:-0}" == "1" ]] && FS_FEATURES="${FS_FEATURES},^has_journal"
fi

# shellcheck disable=SC2086  # FS_FEATURES 需要按空格/逗号原样展开
mke2fs -q -t "${FS_TYPE}" -b 1024 ${FS_FEATURES} -d "${STAGING}" -F "${IMG}" "${IMG_BLOCKS}"

# ---- 特性自检：打一行实际特性位，并在「要求可写」时硬性拦下不兼容形态 ----
# 内核侧门禁只看三个 32 位特性字与 s_desc_size（ext2.rs::prepare_rw），这里用
# 同一套判据预检，避免打出一个启动后才发现只能只读的镜像。
if command -v dumpe2fs >/dev/null 2>&1; then
    # 特性行可能跨多行续写（长列表按 tab 缩进），续行一并接上。
    FEATURES="$(dumpe2fs -h "${IMG}" 2>/dev/null | awk '
        /^Filesystem features:/ {
            collecting = 1
            sub(/^Filesystem features:[[:space:]]*/, "")
            print
            next
        }
        collecting && /^[[:space:]]/ { sub(/^[[:space:]]+/, ""); print; next }
        collecting { collecting = 0 }
    ' | tr '\n' ' ')"
    echo "[mkrootfs] features: ${FEATURES}"
    if [[ "${WENKERNEL_ROOTFS_EXT4_RW:-0}" == "1" || "${FS_TYPE}" == "ext2" ]]; then
        for bad in metadata_csum metadata_csum_seed gdt_csum 64bit meta_bg inline_data ea_inode; do
            case " ${FEATURES} " in
                *" ${bad} "*)
                    die "镜像带 ${bad}，内核拒绝可写挂载（ext2.rs::prepare_rw）；本档要求可写；用 WENKERNEL_ROOTFS_EXT4_RW_EXTRA 追加 -O 去掉它"
                    ;;
            esac
        done
    fi
fi

echo "[mkrootfs] ${IMG} ($(stat -c %s "${IMG}") bytes, ${FS_TYPE}, 256 MiB)"