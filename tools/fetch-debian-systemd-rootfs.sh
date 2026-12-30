# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/out"
TREE="${WENKERNEL_DEBIAN_TREE:-${OUT}/debian-systemd-rootfs}"
SUITE="${WENKERNEL_DEBIAN_SUITE:-trixie}"
MIRROR="${WENKERNEL_DEBIAN_MIRROR:-https://deb.debian.org/debian}"
MODE="${WENKERNEL_DEBIAN_MODE:-auto}"
FORCE="${WENKERNEL_DEBIAN_FORCE:-0}"

die() { echo "error: $*" >&2; exit 1; }

# systemd-sysv 提供 /sbin/init；dbus 是 systemd 的硬依赖（logind/udev 通过
# sd-bus 通信）；udev 负责设备单元；kmod 给 modules-load；iproute2 给静态网络。
PKGS="systemd,systemd-sysv,dbus,libpam-systemd,udev,kmod,util-linux,e2fsprogs,procps,iproute2,iputils-ping,ca-certificates,tzdata,less,nano"

# 只有「完整」的树才跳过：上一次 mmdebstrap 中途失败/被中断会在 TREE 里
# 留下 etc/var 等残骸，仅用 -d 判断会把残骸当成成品（debian_version=unknown、
# 没有 /bin/sh 与 /sbin/init），启动后 exec /sbin/init 只会得到 -ENOENT。
TREE_COMPLETE=0
if [[ -d "${TREE}" && -f "${TREE}/etc/debian_version" &&
      -s "${TREE}/var/lib/dpkg/status" && -e "${TREE}/bin/sh" ]]; then
    TREE_COMPLETE=1
fi

if [[ "${TREE_COMPLETE}" == "1" && "${FORCE}" != "1" ]]; then
    echo "[debian-rootfs] ${TREE} exists; skip (WENKERNEL_DEBIAN_FORCE=1 to rebuild)"
else
    if [[ -d "${TREE}" ]]; then
        echo "[debian-rootfs] incomplete ${TREE}; rebuilding"
    fi
    rm -rf "${TREE}" 2>/dev/null || \
        die "无法删除 ${TREE}（可能由上次 mmdebstrap unshare 以子 uid 创建）；请 sudo rm -rf 或换 WENKERNEL_DEBIAN_TREE"
    mkdir -p "${OUT}"

    if command -v mmdebstrap >/dev/null 2>&1; then
        echo "[debian-rootfs] mmdebstrap ${SUITE} -> ${TREE} (mode=${MODE})"
        # --variant=minbase：Essential + apt，不装 tasksel/文档；
        # --components=main：只主仓，避免 non-free-firmware 拉固件；
        # --include：systemd 闭包 + 最小工具。
        #
        # 输出成 tar 再在宿主侧解包，而不是 --format=directory 直出 TREE：
        # 非 root 的 unshare 模式下 mmdebstrap 以子 uid（100000）创建整棵树，
        # 宿主用户（uid 1000）连自己的 /etc/machine-id 都写不进去（EACCES），
        # /root 0700 也读不了（mke2fs -d 会失败）。tar 解包（--no-same-owner）
        # 后所有文件归当前用户，权限位/setuid 保留，后续固化与 fakeroot 打盘
        # 都能正常读写——与 Alpine 树同一形态。
        TREE_TAR="${TREE}.tar"
        rm -f "${TREE_TAR}"
        mmdebstrap \
            --variant=minbase \
            --mode="${MODE}" \
            --format=tar \
            --components=main \
            --include="${PKGS}" \
            "${SUITE}" "${TREE_TAR}" "${MIRROR}"
        [[ -s "${TREE_TAR}" ]] || die "mmdebstrap 没有产出 ${TREE_TAR}"
        rm -rf "${TREE}"
        mkdir -p "${TREE}"
        # pax 头里的 security.capability 等 xattr 非 root 无法落盘（EPERM），
        # 直接忽略；设备节点同理（minbase 不含）。setuid 位随 mode 保留。
        tar --no-same-owner --no-xattrs -xf "${TREE_TAR}" -C "${TREE}" || true
        rm -f "${TREE_TAR}"
    elif command -v debootstrap >/dev/null 2>&1; then
        echo "[debian-rootfs] debootstrap ${SUITE} -> ${TREE}"
        debootstrap --variant=minbase --include="${PKGS}" "${SUITE}" "${TREE}" "${MIRROR}"
    else
        die "需要 mmdebstrap 或 debootstrap（apt install mmdebstrap / debootstrap）"
    fi
fi

[[ -d "${TREE}/etc" ]] || die "rootfs 不完整：${TREE}/etc 不存在"

# ---- 镜像侧固化：机器身份 / 主机名 / DNS ----
if [[ ! -s "${TREE}/etc/machine-id" ]]; then
    # 32 位小写十六进制，systemd 的 sd_id128 格式。
    od -An -N16 -tx1 /dev/urandom | tr -d ' \n' > "${TREE}/etc/machine-id"
    printf '\n' >> "${TREE}/etc/machine-id"
fi
printf 'wenkernel-systemd\n' > "${TREE}/etc/hostname"
cat > "${TREE}/etc/hosts" <<'EOF'
127.0.0.1	localhost wenkernel-systemd
::1		localhost ip6-localhost ip6-loopback
EOF
cat > "${TREE}/etc/resolv.conf" <<'EOF'
nameserver 10.0.2.3
options timeout:30 attempts:5
EOF

# QEMU 验证形态：root 免密（与 Alpine 镜像同一偏差，只影响测试镜像）。
sed -i 's/^root:[*!]:/root::/' "${TREE}/etc/shadow" 2>/dev/null || true

# ---- getty：不硬依赖 udev 生成的 dev-tty1.device ----
# systemd 的 getty@.service 带 BindsTo=dev-%i.device。设备单元由 udev 从
# /sys/class/tty/tty1 生成；本内核的 udev 面还在补（见 docs/systemd_minimal.md），
# 这里把 BindsTo/After 清空，只保留 /dev/tty1 存在性条件——devfs 始终提供它。
mkdir -p "${TREE}/etc/systemd/system/getty@tty1.service.d"
cat > "${TREE}/etc/systemd/system/getty@tty1.service.d/10-wenkernel.conf" <<'EOF'
[Unit]
# dev-tty1.device 由 udev 生成；devfs 保证 /dev/tty1 始终存在，因此不绑定设备单元。
BindsTo=
After=
ConditionPathExists=/dev/tty1
EOF
mkdir -p "${TREE}/etc/systemd/system/getty.target.wants"
ln -sf /lib/systemd/system/getty@.service \
    "${TREE}/etc/systemd/system/getty.target.wants/getty@tty1.service"

# 串口 getty：cmdline 带 console=ttyS0 时 systemd-getty-generator 也会生成；
# 显式 enable 一份，保证 QEMU 串口日志里能看到登录提示。
mkdir -p "${TREE}/etc/systemd/system/getty.target.wants"
ln -sf /lib/systemd/system/serial-getty@.service \
    "${TREE}/etc/systemd/system/getty.target.wants/serial-getty@ttyS0.service"

# ---- QEMU user-net 静态配置 ----
mkdir -p "${TREE}/etc/systemd/system"
cat > "${TREE}/etc/systemd/system/wenkernel-net.service" <<'EOF'
[Unit]
Description=WenKernel QEMU user-net static configuration
After=network-pre.target
Before=network.target
Wants=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'ip link set lo up; ip link set eth0 up; ip addr add 10.0.2.15/24 dev eth0 2>/dev/null || true; ip route add default via 10.0.2.2 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOF
mkdir -p "${TREE}/etc/systemd/system/multi-user.target.wants"
ln -sf /etc/systemd/system/wenkernel-net.service \
    "${TREE}/etc/systemd/system/multi-user.target.wants/wenkernel-net.service"

# ---- 首轮 bring-up 的降噪：屏蔽需要 device-mapper 的 e2scrub ----
# e2scrub_reap.service 在没有 LVM/快照的 virtio 盘上会失败，污染
# `systemctl --failed` 的硬验收。镜像里没有需要 scrub 的卷，屏蔽是安全且可逆的。
ln -sf /dev/null "${TREE}/etc/systemd/system/e2scrub_reap.service"

# ---- 指纹 ----
FP="${OUT}/debian-systemd-rootfs.fingerprint.txt"
{
    echo "suite=${SUITE}"
    echo "mirror=${MIRROR}"
    echo "debian_version=$(cat "${TREE}/etc/debian_version" 2>/dev/null || echo unknown)"
    echo "machine_id=$(cat "${TREE}/etc/machine-id" 2>/dev/null || echo unknown)"
    echo "packages:"
    grep -h '^Package: ' "${TREE}/var/lib/dpkg/status" 2>/dev/null | sed 's/^Package: //' | sort -u
} > "${FP}"

echo "[debian-rootfs] ready: ${TREE}"
echo "[debian-rootfs] fingerprint: ${FP}"
echo "[debian-rootfs] next: tools/mkrootfs-debian-ext2.sh"
