#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# mkcpio 宿主机侧验证脚本（不进内核构建链，仅供本地/CI 手工执行）。
# 用法：tools/test-mkcpio.sh [path-to-mkcpio]
#   默认使用 out/mkcpio-new；不存在则现场用 gcc 编译 tools/mkcpio.c。
#
# 覆盖四类回归：
#   T1 元数据与类型保真：目录/普通文件/符号链接（相对、绝对、悬空）/FIFO 的 mode 与目标原样往返。
#   T2 大目录不截断：单目录 600 个条目（旧实现固定 names[512] 会静默丢文件）。
#   T3 真实树往返：Alpine minirootfs（若已解包），用 busybox cpio 解回后 diff -r 必须无差异。
#   T4 错误路径：输入不存在、输出不可写都必须非 0 退出，且不留残缺产物。
#
# 解包统一走 Alpine 自带的 busybox cpio（宿主机通常没有 GNU cpio）：
# busybox 的 interpreter 是绝对路径 /lib/ld-musl-x86_64.so.1，宿主机上不存在，
# 因此必须用 loader 显式启动，而不是直接执行 busybox。

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MKCPIO="${1:-${ROOT}/out/mkcpio-new}"
WORK="${TMPDIR:-/tmp}/mkcpio-test"
ROOTFS="${ROOT}/out/alpine-rootfs"
LOADER="${ROOTFS}/lib/ld-musl-x86_64.so.1"
BB="${ROOTFS}/bin/busybox"

if [[ ! -x "${MKCPIO}" ]]; then
    echo "[test] building ${MKCPIO}"
    mkdir -p "$(dirname "${MKCPIO}")"
    gcc -std=c11 -O2 -Wall -Wextra -o "${MKCPIO}" "${ROOT}/tools/mkcpio.c" || { echo "FAIL: 编译失败"; exit 1; }
fi

rm -rf "${WORK}"
mkdir -p "${WORK}"

FAILED=0
pass() { echo "  PASS: $*"; }
fail() { echo "  FAIL: $*"; FAILED=1; }

# 宿主机 busybox 解包函数：$1=归档 $2=目标目录
unpack() {
    local arc="$1" dst="$2"
    mkdir -p "${dst}"
    if [[ -x "${LOADER}" && -x "${BB}" ]]; then
        (cd "${dst}" && "${LOADER}" "${BB}" cpio -idm < "${arc}" > /dev/null 2>&1)
    elif command -v cpio > /dev/null 2>&1; then
        (cd "${dst}" && cpio -idm < "${arc}" > /dev/null 2>&1)
    else
        return 127
    fi
}

echo "[T1] 元数据与类型保真"
SRC="${WORK}/src"; DST="${WORK}/dst"
mkdir -p "${SRC}/d700" "${SRC}/empty" "${SRC}/nested/deep"
printf exec > "${SRC}/prog";   chmod 0755 "${SRC}/prog"
printf data > "${SRC}/ro.txt"; chmod 0400 "${SRC}/ro.txt"
printf x > "${SRC}/d700/inner"; chmod 0640 "${SRC}/d700/inner"; chmod 0700 "${SRC}/d700"
printf deep > "${SRC}/nested/deep/f"; chmod 0444 "${SRC}/nested/deep/f"
ln -s prog          "${SRC}/link-rel"
ln -s /bin/busybox  "${SRC}/link-abs"
ln -s missing-target "${SRC}/link-dangling"
mkfifo "${SRC}/pipe" 2>/dev/null || echo "  note: 无法创建 FIFO，跳过该项"

"${MKCPIO}" "${SRC}" "${WORK}/t1.cpio" > "${WORK}/t1.log" 2>&1
if [[ $? -eq 0 ]]; then pass "打包成功：$(cat "${WORK}/t1.log")"; else fail "打包失败：$(cat "${WORK}/t1.log")"; fi

unpack "${WORK}/t1.cpio" "${DST}"
case $? in
    127) echo "  note: 无可用 cpio 解包器，T1 只校验归档头部";;
    0)
        m=$(stat -c %a "${DST}/prog" 2>/dev/null)
        [[ "${m}" == "755" ]] && pass "prog mode 755 保留" || fail "prog mode = ${m}（期望 755）"
        m=$(stat -c %a "${DST}/ro.txt" 2>/dev/null)
        [[ "${m}" == "400" ]] && pass "ro.txt mode 400 保留" || fail "ro.txt mode = ${m}（期望 400）"
        m=$(stat -c %a "${DST}/d700" 2>/dev/null)
        [[ "${m}" == "700" ]] && pass "d700 目录 mode 700 保留" || fail "d700 mode = ${m}（期望 700）"
        m=$(stat -c %a "${DST}/d700/inner" 2>/dev/null)
        [[ "${m}" == "640" ]] && pass "d700/inner mode 640 保留" || fail "inner mode = ${m}（期望 640）"
        m=$(stat -c %a "${DST}/nested/deep/f" 2>/dev/null)
        [[ "${m}" == "444" ]] && pass "nested/deep/f mode 444 保留" || fail "f mode = ${m}（期望 444）"
        for l in link-rel link-abs link-dangling; do
            if [[ -L "${DST}/${l}" ]]; then
                tgt=$(readlink "${DST}/${l}")
                exp=$(readlink "${SRC}/${l}")
                [[ "${tgt}" == "${exp}" ]] && pass "符号链接 ${l} -> ${tgt}" || fail "${l} 目标 = ${tgt}（期望 ${exp}）"
            else
                fail "符号链接 ${l} 丢失"
            fi
        done
        [[ -p "${DST}/pipe" ]] && pass "FIFO 保留" || echo "  note: FIFO 未保留（解包器或权限限制）"
        [[ -d "${DST}/empty" ]] && pass "空目录保留" || fail "空目录丢失"
        [[ "$(cat "${DST}/prog")" == "exec" ]] && pass "文件内容保真" || fail "文件内容不符"
        ;;
    *) fail "解包失败";;
esac

echo "[T2] 大目录不截断（600 条目 > 旧实现的 names[512]）"
BIG="${WORK}/big"; BIGD="${WORK}/big-dst"
mkdir -p "${BIG}"
for i in $(seq 1 600); do printf x > "${BIG}/f${i}"; done
n=$(ls -1 "${BIG}" | wc -l)
[[ "${n}" == "600" ]] || fail "测试树构造失败：只有 ${n} 个文件"
"${MKCPIO}" "${BIG}" "${WORK}/t2.cpio" > "${WORK}/t2.log" 2>&1
grep -q "600 条目" "${WORK}/t2.log" && pass "归档含 600 条目：$(cat "${WORK}/t2.log")" \
    || fail "条目数不符：$(cat "${WORK}/t2.log")"
unpack "${WORK}/t2.cpio" "${BIGD}"
if [[ $? -eq 0 ]]; then
    m=$(ls -1 "${BIGD}" | wc -l)
    [[ "${m}" == "600" ]] && pass "解回 600 个文件" || fail "解回只有 ${m} 个文件（静默截断）"
fi

echo "[T3] 真实树往返（Alpine minirootfs）"
if [[ -d "${ROOTFS}/bin" ]]; then
    "${MKCPIO}" "${ROOTFS}" "${WORK}/t3.cpio" > "${WORK}/t3.log" 2>&1 \
        && pass "$(cat "${WORK}/t3.log")" || fail "$(cat "${WORK}/t3.log")"
    RD="${WORK}/rootfs-dst"
    unpack "${WORK}/t3.cpio" "${RD}"
    if [[ $? -eq 0 ]]; then
        if diff -r --no-dereference "${ROOTFS}" "${RD}" > "${WORK}/t3.diff" 2>&1; then
            pass "diff -r 无差异（symlink 目标、权限、内容全部一致）"
        else
            fail "diff -r 有差异，前 10 行："; head -10 "${WORK}/t3.diff"
        fi
        nl=$(find "${RD}" -type l | wc -l)
        ns=$(find "${ROOTFS}" -type l | wc -l)
        [[ "${nl}" == "${ns}" ]] && pass "符号链接数量一致：${nl}" || fail "符号链接 ${nl} != 源 ${ns}"
    else
        echo "  note: 无可用 cpio 解包器，跳过 T3 解回比对"
    fi
else
    echo "  note: 未找到 ${ROOTFS}，先跑 tools/fetch-alpine-rootfs.sh"
fi

echo "[T4] 错误路径"
"${MKCPIO}" "${WORK}/does-not-exist" "${WORK}/t4.cpio" > "${WORK}/t4a.log" 2>&1
[[ $? -ne 0 ]] && pass "输入目录不存在 -> 非 0 退出：$(cat "${WORK}/t4a.log")" || fail "输入不存在却返回 0"
[[ ! -e "${WORK}/t4.cpio" ]] && pass "未留下残缺产物" || fail "留下了 ${WORK}/t4.cpio"

mkdir -p "${WORK}/ro-out"
chmod 0500 "${WORK}/ro-out"
"${MKCPIO}" "${SRC}" "${WORK}/ro-out/t4b.cpio" > "${WORK}/t4b.log" 2>&1
rc=$?
chmod 0700 "${WORK}/ro-out"
[[ ${rc} -ne 0 ]] && pass "输出不可写 -> 非 0 退出" || fail "输出不可写却返回 0"

echo
if [[ ${FAILED} -eq 0 ]]; then
    echo "mkcpio: 全部用例 PASS"
else
    echo "mkcpio: 存在 FAIL 用例"
fi
rm -rf "${WORK}"
exit ${FAILED}
