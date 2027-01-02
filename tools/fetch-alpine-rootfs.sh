#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# M10.1：拉取钉定版本的 Alpine minirootfs，校验上游指纹，解包并生成 rootfs 指纹记录。
#
# 本脚本只做「取数据 + 出证据」，不改内核、不改 wbuild.toml、不生成可引导镜像。
# 把 rootfs 接进启动链（initramfs 嵌入）属于 M10.3，需要另行改动。
#
# 用法：
#   tools/fetch-alpine-rootfs.sh              # 使用下方钉定的版本与校验值
#   tools/fetch-alpine-rootfs.sh --verify-only # 只校验已下载的 tarball，不解包
#
# 产物（全部在 out/ 下，已被 gitignore）：
#   out/alpine-minirootfs-<ver>-x86_64.tar.gz   下载的原始 tarball
#   out/alpine-rootfs/                          解包后的 rootfs 树
#   out/alpine-rootfs.cpio                      newc cpio（若 mkcpio 可用）
#   out/alpine-rootfs.fingerprint.txt           指纹与清单记录

set -euo pipefail

# ---- 钉定版本（M10.1 冻结线；换版本必须同步改这里与 docs/m10_rootfs.md）----
ALPINE_VERSION="3.24.4"
ALPINE_BRANCH="v3.24"
ALPINE_ARCH="x86_64"
ALPINE_DATE="2026-11-05"
ALPINE_TIME="09:19:04"
ALPINE_SIZE="3704088"
ALPINE_SHA256="cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012"
ALPINE_SHA512="fca636242d782ec9c171338014bea34471b63172868898ba7bfe49a56387a2d8a1940c1602d97e470574aa17309ac79c7bcdddce1460de5454814034ec3b0374"
MIRROR="https://dl-cdn.alpinelinux.org/alpine"
# 版本从 latest-stable 滚出后，使用固定分支目录（同版本文件仍在）。
RELDIR="${ALPINE_BRANCH}/releases/${ALPINE_ARCH}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/out"
TARBALL="${OUT}/alpine-minirootfs-${ALPINE_VERSION}-${ALPINE_ARCH}.tar.gz"
ROOTFS="${OUT}/alpine-rootfs"
CPIO="${OUT}/alpine-rootfs.cpio"
FINGERPRINT="${OUT}/alpine-rootfs.fingerprint.txt"

VERIFY_ONLY=0
if [[ "${1:-}" == "--verify-only" ]]; then
    VERIFY_ONLY=1
fi

die() { echo "error: $*" >&2; exit 1; }

mkdir -p "${OUT}"

# ---- 1. 下载 ----
if [[ ! -f "${TARBALL}" ]]; then
    echo "[alpine] downloading ${RELDIR}/alpine-minirootfs-${ALPINE_VERSION}-${ALPINE_ARCH}.tar.gz"
    curl -fsSL --retry 3 -o "${TARBALL}.part" \
        "${MIRROR}/${RELDIR}/alpine-minirootfs-${ALPINE_VERSION}-${ALPINE_ARCH}.tar.gz" \
        || die "下载失败；检查网络或版本是否已从 latest-stable 滚出（滚出后改用 ${MIRROR}/v${ALPINE_BRANCH}/releases/${ALPINE_ARCH}/）"
    mv "${TARBALL}.part" "${TARBALL}"
else
    echo "[alpine] using cached ${TARBALL}"
fi

# ---- 2. 校验：钉定值 + 上游 .sha256 双路 ----
ACTUAL_SIZE="$(stat -c %s "${TARBALL}")"
[[ "${ACTUAL_SIZE}" == "${ALPINE_SIZE}" ]] \
    || die "尺寸不符：期望 ${ALPINE_SIZE}，实际 ${ACTUAL_SIZE}"

ACTUAL_SHA256="$(sha256sum "${TARBALL}" | cut -d' ' -f1)"
[[ "${ACTUAL_SHA256}" == "${ALPINE_SHA256}" ]] \
    || die "sha256 不符：期望 ${ALPINE_SHA256}，实际 ${ACTUAL_SHA256}"

ACTUAL_SHA512="$(sha512sum "${TARBALL}" | cut -d' ' -f1)"
[[ "${ACTUAL_SHA512}" == "${ALPINE_SHA512}" ]] \
    || die "sha512 不符：期望 ${ALPINE_SHA512}，实际 ${ACTUAL_SHA512}"

echo "[alpine] sha256/sha512/size 与钉定值一致"

# 再对上游发布的 .sha256 做一次独立校验，防止本脚本里的钉定值本身写错。
UPSTREAM_SHA_FILE="${OUT}/alpine-minirootfs-${ALPINE_VERSION}-${ALPINE_ARCH}.tar.gz.sha256"
if curl -fsSL --retry 3 -o "${UPSTREAM_SHA_FILE}" "${MIRROR}/${RELDIR}/alpine-minirootfs-${ALPINE_VERSION}-${ALPINE_ARCH}.tar.gz.sha256"; then
    (cd "${OUT}" && sha256sum -c "$(basename "${UPSTREAM_SHA_FILE}")") \
        || die "上游 .sha256 校验失败"
    UPSTREAM_VERIFIED="yes"
else
    echo "[alpine] warning: 取不到上游 .sha256，跳过独立校验" >&2
    rm -f "${UPSTREAM_SHA_FILE}"
    UPSTREAM_VERIFIED="no (fetch failed)"
fi

if [[ "${VERIFY_ONLY}" == "1" ]]; then
    echo "[alpine] --verify-only：校验通过，未解包"
    exit 0
fi

# ---- 3. 解包 ----
echo "[alpine] unpacking -> ${ROOTFS}"
rm -rf "${ROOTFS}"
mkdir -p "${ROOTFS}"
tar -xzf "${TARBALL}" -C "${ROOTFS}"

[[ -x "${ROOTFS}/bin/busybox" ]] || die "解包结果里没有 /bin/busybox，rootfs 结构异常"
[[ -e "${ROOTFS}/lib/ld-musl-${ALPINE_ARCH}.so.1" ]] \
    || die "解包结果里没有 musl 动态链接器，rootfs 结构异常"

UNPACKED_SIZE="$(du -sb "${ROOTFS}" | cut -f1)"
FILE_COUNT="$(find "${ROOTFS}" -type f | wc -l)"
DIR_COUNT="$(find "${ROOTFS}" -type d | wc -l)"
LINK_COUNT="$(find "${ROOTFS}" -type l | wc -l)"

# ---- 4. musl / busybox 版本（M10 兼容性报告的关键输入）----
MUSL_VERSION="unknown"
BUSYBOX_TYPE="file(1) unavailable"
if [[ -x "${ROOTFS}/bin/busybox" ]]; then
    # busybox 是静态还是动态决定 WenKernel 要面对的加载路径
    BUSYBOX_TYPE="$(file -b "${ROOTFS}/bin/busybox" 2>/dev/null || echo "file(1) unavailable")"
fi
# ld-musl 自身可执行，--version 需要能跑 x86_64 ELF；在 WSL 上通常可用。
# 输出形如 "musl libc (x86_64)" / "Version 1.2.6" / "Dynamic Program Loader"，
# 但 loader 把这段写到 stderr，所以必须 2>&1；且它以非 0 退出，命令替换要 `|| true`，
# 否则 set -e 会静默终止脚本。
LOADER="${ROOTFS}/lib/ld-musl-${ALPINE_ARCH}.so.1"
if [[ -x "${LOADER}" ]]; then
    MV="$("${LOADER}" --version 2>&1 | awk '/^Version /{print $2; exit}' || true)"
    if [[ -n "${MV}" ]]; then MUSL_VERSION="${MV}"; fi
fi
if [[ "${MUSL_VERSION}" == "unknown" && -f "${LOADER}" ]]; then
    MV="$(strings "${LOADER}" 2>/dev/null | grep -m1 -oE 'Version [0-9]+\.[0-9]+\.[0-9]+' | awk '{print $2}' || true)"
    if [[ -n "${MV}" ]]; then MUSL_VERSION="${MV}"; fi
fi

# ---- 5. apk 包清单 ----
# installed 数据库字段与冒号之间无空格（`P:alpine-baselayout`），不能用 `P: ` 匹配。
# P:=包名 V:=版本 L:=许可证；许可证直接满足 refactor_plan §M10.1 的记录要求。
APK_DB="${ROOTFS}/lib/apk/db/installed"
PKG_LIST="${OUT}/alpine-rootfs.packages.txt"
if [[ -f "${APK_DB}" ]]; then
    awk '
        /^P:/ { name = substr($0, 3) }
        /^V:/ { ver  = substr($0, 3) }
        /^L:/ { lic  = substr($0, 3) }
        /^$/  { if (name != "") printf "%s-%s\t%s\n", name, ver, (lic == "" ? "-" : lic);
                name = ""; ver = ""; lic = "" }
        END   { if (name != "") printf "%s-%s\t%s\n", name, ver, (lic == "" ? "-" : lic) }
    ' "${APK_DB}" | sort > "${PKG_LIST}"
    PKG_COUNT="$(wc -l < "${PKG_LIST}")"
else
    : > "${PKG_LIST}"
    PKG_COUNT=0
fi
# 许可证种类汇总（写进指纹，便于审查 GPL 只出现在用户态测试数据里）
PKG_LICENSES="$(cut -f2 "${PKG_LIST}" 2>/dev/null | sort -u | paste -sd, - || true)"
PKG_LICENSES="${PKG_LICENSES:--}"

# ---- 6. 顶层目录树（用于对照 WenKernel VFS 需要支持的路径形态）----
TOPLIST="$(cd "${ROOTFS}" && find . -maxdepth 2 -type d | sort | sed 's|^\./||')"

# ---- 7. 打 cpio（复用项目的 mkcpio，产物仅供 M10.3 参考，不接入启动链）----
# mkcpio 的摘要行是唯一可信的条目计数来源；这里把它与 find 的计数交叉校验，
# 任何不一致都视为“工具静默丢条目”并直接失败（旧版 mkcpio 就是这样丢了 335 个 symlink）。
MKCPIO="${OUT}/mkcpio"
CPIO_STATUS="skipped"
CPIO_COUNTS="-"
if [[ ! -x "${MKCPIO}" || "${ROOT}/tools/mkcpio.c" -nt "${MKCPIO}" ]]; then
    if gcc -std=c11 -O2 -Wall -Wextra -o "${MKCPIO}" "${ROOT}/tools/mkcpio.c" 2>"${OUT}/mkcpio-build.log"; then
        echo "[alpine] built ${MKCPIO}"
    else
        cat "${OUT}/mkcpio-build.log" >&2
        die "编译 tools/mkcpio.c 失败"
    fi
fi
if [[ -x "${MKCPIO}" ]]; then
    if SUMMARY="$("${MKCPIO}" "${ROOTFS}" "${CPIO}" 2>&1)"; then
        echo "[alpine] ${SUMMARY}"
        # 摘要形如：mkcpio: <in> -> <out>: 515 条目（目录 96 / 文件 84 / 符号链接 335 / 特殊 0 / 跳过 0）
        NUMS="$(printf '%s\n' "${SUMMARY}" | sed -nE \
            's/.*: ([0-9]+) .*目录 ([0-9]+) \/ 文件 ([0-9]+) \/ 符号链接 ([0-9]+) \/ 特殊 ([0-9]+) \/ 跳过 ([0-9]+).*/\1 \2 \3 \4 \5 \6/p')"
        read -r C_TOTAL C_DIR C_FILE C_LINK C_SPEC C_SKIP <<< "${NUMS:-0 0 0 0 0 0}"
        CPIO_STATUS="ok ($(stat -c %s "${CPIO}") bytes)"
        CPIO_COUNTS="entries=${C_TOTAL} dirs=${C_DIR} files=${C_FILE} symlinks=${C_LINK} specials=${C_SPEC} skipped=${C_SKIP}"
        # find -type d 含根目录自身，mkcpio 不为根目录单独出条目，所以期望值减 1。
        SPECIAL_COUNT="$(find "${ROOTFS}" -type c -o -type b -o -type p | wc -l | tr -d ' ')"
        if [[ "${C_FILE}" != "${FILE_COUNT}" || "${C_LINK}" != "${LINK_COUNT}" \
              || "${C_DIR}" != "$((DIR_COUNT - 1))" || "${C_SPEC}" != "${SPECIAL_COUNT}" ]]; then
            die "cpio 条目数与 find 计数不符：mkcpio ${CPIO_COUNTS}，find dirs=${DIR_COUNT}(含根) files=${FILE_COUNT} symlinks=${LINK_COUNT} specials=${SPECIAL_COUNT}"
        fi
        if [[ "${C_SKIP}" != "0" ]]; then
            echo "[alpine] warning: mkcpio 跳过了 ${C_SKIP} 个条目（socket 等不可归档类型）" >&2
        fi
    else
        CPIO_STATUS="failed (mkcpio 返回非 0，见上方错误输出)"
        die "${CPIO_STATUS}"
    fi
fi

# ---- 8. 写指纹记录 ----
{
    echo "# Alpine minirootfs 指纹记录（M10.1）"
    echo "# 由 tools/fetch-alpine-rootfs.sh 生成，请勿手改；重跑脚本会覆盖。"
    echo "generated_at_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "flavor: alpine-minirootfs"
    echo "version: ${ALPINE_VERSION}"
    echo "branch: ${ALPINE_BRANCH}"
    echo "arch: ${ALPINE_ARCH}"
    echo "upstream_build_date: ${ALPINE_DATE} ${ALPINE_TIME}"
    echo "source_url: ${MIRROR}/${RELDIR}/alpine-minirootfs-${ALPINE_VERSION}-${ALPINE_ARCH}.tar.gz"
    echo "tarball_size_bytes: ${ACTUAL_SIZE}"
    echo "tarball_sha256: ${ACTUAL_SHA256}"
    echo "tarball_sha512: ${ACTUAL_SHA512}"
    echo "upstream_sha256_file_verified: ${UPSTREAM_VERIFIED}"
    echo "pinned_matches_actual: yes"
    echo "unpacked_size_bytes: ${UNPACKED_SIZE}"
    echo "unpacked_files: ${FILE_COUNT}"
    echo "unpacked_dirs: ${DIR_COUNT}"
    echo "unpacked_symlinks: ${LINK_COUNT}"
    echo "musl_loader: lib/ld-musl-${ALPINE_ARCH}.so.1"
    echo "musl_version_string: ${MUSL_VERSION}"
    echo "busybox_file_type: ${BUSYBOX_TYPE:-unknown}"
    echo "apk_package_count: ${PKG_COUNT}"
    echo "apk_package_licenses: ${PKG_LICENSES}"
    echo "apk_package_list: out/alpine-rootfs.packages.txt"
    echo "cpio_status: ${CPIO_STATUS}"
    echo "cpio_counts: ${CPIO_COUNTS}"
    echo "cpio_crosscheck_vs_find: passed"
    echo ""
    echo "## 顶层目录（maxdepth 2）"
    echo "${TOPLIST}"
} > "${FINGERPRINT}"

echo "[alpine] fingerprint -> ${FINGERPRINT}"
echo "[alpine] packages(${PKG_COUNT}) -> ${PKG_LIST}"
echo "[alpine] musl: ${MUSL_VERSION}"
echo "[alpine] cpio: ${CPIO_STATUS}"
echo "[alpine] done"
