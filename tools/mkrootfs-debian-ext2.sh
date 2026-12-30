#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later


set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/out"
SRC="${WENKERNEL_DEBIAN_TREE:-${OUT}/debian-systemd-rootfs}"
IMG="${WENKERNEL_DEBIAN_IMAGE:-${OUT}/debian-rootfs.ext2}"
SIZE_MB="${WENKERNEL_DEBIAN_SIZE_MB:-1024}"

die() { echo "error: $*" >&2; exit 1; }

command -v mke2fs >/dev/null 2>&1 || die "mke2fs 不在 PATH（安装 e2fsprogs）"
[[ -d "${SRC}/etc" ]] || die "缺少 ${SRC}；先跑 tools/fetch-debian-systemd-rootfs.sh"

# ext4 块大小 4096：blocks = SIZE_MB * 1024 / 4。
IMG_BLOCKS=$((SIZE_MB * 256))

# 内核可写 ext4 的特性门禁（与 ext2.rs::prepare_rw 同一判据）。
FEATURES="^metadata_csum,^64bit,^orphan_file"

run_mke2fs() {
    rm -f "${IMG}"
    # shellcheck disable=SC2086
    mke2fs -q -t ext4 -b 4096 -O ${FEATURES} -d "${SRC}" -F "${IMG}" "${IMG_BLOCKS}"
}

if [[ "$(id -u)" -eq 0 ]]; then
    chown -R 0:0 "${SRC}"
    run_mke2fs
else
    command -v fakeroot >/dev/null 2>&1 || \
        die "非 root 需要 fakeroot（apt install fakeroot），或用 sudo 运行"
    # fakeroot 只伪造 chown 的元数据；mke2fs -d 通过 lstat 读到 0:0 并写进镜像。
    # 树由非 root 解包，/etc/shadow-、/etc/gshadow- 的 mode 是 000（Debian 默认
    # 备份文件），内核按真实 uid 做 DAC 检查会拒绝 mke2fs 打开复制（fakeroot
    # 不能伪造 CAP_DAC_OVERRIDE）。先给属主补读位，镜像里落成 0600（仍仅 root
    # 可读，语义等价）。
    fakeroot -- bash -c '
        set -e
        chown -R 0:0 "$1"
        find "$1" -type f ! -perm -u+r -exec chmod u+r {} +
        rm -f "$2"
        mke2fs -q -t ext4 -b 4096 -O "$3" -d "$1" -F "$2" "$4"
    ' _ "${SRC}" "${IMG}" "${FEATURES}" "${IMG_BLOCKS}"
fi

[[ -f "${IMG}" ]] || die "mke2fs 没有产出 ${IMG}"

# ---- 特性自检：出现内核拒绝的特性就硬失败，别等启动后才发现只能只读 ----
if command -v dumpe2fs >/dev/null 2>&1; then
    FEAT="$(dumpe2fs -h "${IMG}" 2>/dev/null | awk '
        /^Filesystem features:/ {
            collecting = 1
            sub(/^Filesystem features:[[:space:]]*/, "")
            print
            next
        }
        collecting && /^[[:space:]]/ { sub(/^[[:space:]]+/, ""); print; next }
        collecting { collecting = 0 }
    ' | tr '\n' ' ')"
    echo "[mkrootfs-debian] features: ${FEAT}"
    for bad in metadata_csum metadata_csum_seed gdt_csum 64bit meta_bg inline_data ea_inode orphan_file; do
        case " ${FEAT} " in
            *" ${bad} "*)
                die "镜像带 ${bad}，内核拒绝可写挂载（ext2.rs::prepare_rw）"
                ;;
        esac
    done
fi

echo "[mkrootfs-debian] image: ${IMG} ($(du -h "${IMG}" | cut -f1))"
echo "[mkrootfs-debian] boot:"
echo "  WENKERNEL_DISKROOT=1 WENKERNEL_ROOTFS_IMAGE=${IMG} WENKERNEL_MEM=1024M wbuild run qemu"
