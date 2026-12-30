#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# WenKernel M10 集成测试：从根文件系统启动原生程序（QEMU）
#
# 验收内容（对应 kernel/init/kmain.cpp 的 [rootfs-exec] 段与 userland/hello-wn.c）：
#   1. /opt/wenkernel/bin/hello.wn（原生 ABI 独立文件，非内核内嵌镜像）经内核
#      VFS 可执行加载流程启动；
#   2. 该程序完成 argv/getpid/write/VFS 检查后打印 [hello-wn] RESULT PASS
#      并 exit(42)，内核侧 [rootfs-exec] native program from rootfs -> PASS；
#   3. 对非 ELF 文件 /opt/wenkernel/bin/not-elf.txt 走同一路径必须拒绝加载
#      （[rootfs-exec] invalid ELF rejected -> PASS）。
#
# 步骤：wbuild 全量构建 → timeout 下 wbuild run qemu 抓 COM1 串口日志 → 断言日志标记。
# QEMU 不自行退出（kmain 末尾 hlt 死循环），timeout 属正常；判定只看串口标记。
#
# 用法：tools/test-rootfs-exec.sh
# 环境变量：
#   WENKERNEL_ROOTFS_EXEC_TIMEOUT  QEMU 运行超时秒数（默认 300；TCG 慢机可调大）
# 失败时：打印首个失败断言与串口日志尾部，完整日志保留在
#   out/rootfs-exec-serial.log（构建日志在 out/rootfs-exec-build.log），退出码 1。
set -euo pipefail
cd "$(dirname "$0")/.."

BUILD_LOG=out/rootfs-exec-build.log
SERIAL_LOG=out/rootfs-exec-serial.log
QEMU_TIMEOUT="${WENKERNEL_ROOTFS_EXEC_TIMEOUT:-300}"

echo "[rootfs-exec-test] building (full wbuild) ..."
if ! wbuild build >"$BUILD_LOG" 2>&1; then
    echo "[rootfs-exec-test] FAIL: build failed, log: $BUILD_LOG" >&2
    tail -n 40 "$BUILD_LOG" >&2
    exit 1
fi

echo "[rootfs-exec-test] booting QEMU (timeout ${QEMU_TIMEOUT}s) ..."
set +e
timeout "$QEMU_TIMEOUT" wbuild run qemu >"$SERIAL_LOG" 2>&1
status=$?
set -e
# 124 = timeout：预期（内核不退出）；其余非零也只告警，判定交给串口标记。
if [ "$status" -ne 0 ] && [ "$status" -ne 124 ]; then
    echo "[rootfs-exec-test] WARN: QEMU exited with status $status (see $SERIAL_LOG)" >&2
fi

fail() {
    echo "[rootfs-exec-test] FAIL: $1" >&2
    echo "[rootfs-exec-test] serial log: $SERIAL_LOG (tail 80):" >&2
    tail -n 80 "$SERIAL_LOG" >&2
    exit 1
}

grep -F -q '[user] bootstrap exec /opt/wenkernel/bin/hello.wn (from VFS)' "$SERIAL_LOG" \
    || fail "kernel did not attempt to exec /opt/wenkernel/bin/hello.wn from VFS"
grep -F -q '[hello-wn] RESULT PASS' "$SERIAL_LOG" \
    || fail "the independent program from the root filesystem did not run its own checks"
grep -F -q '[user] ring3 program called exit(42)' "$SERIAL_LOG" \
    || fail "hello.wn did not exit with code 42"
grep -F -q '[user] ELF identity: WenKernel native (PT_NOTE "WenKernel", type 1)' "$SERIAL_LOG" \
    || fail "kernel did not report the WenKernel native PT_NOTE identity for hello.wn"
grep -F -q '[rootfs-exec] native program from rootfs -> PASS' "$SERIAL_LOG" \
    || fail "kernel-side rootfs exec verdict is not PASS"
grep -F -q '[rootfs-exec] invalid ELF rejected -> PASS' "$SERIAL_LOG" \
    || fail "kernel did not reject the non-ELF file /opt/wenkernel/bin/not-elf.txt"
if grep -E -q '^\[rootfs-exec\][^\r]*FAIL' "$SERIAL_LOG"; then
    fail "at least one [rootfs-exec] kernel check reported FAIL"
fi

echo "[rootfs-exec-test] PASS: native program launched from rootfs; invalid ELF rejected"
echo "[rootfs-exec-test] serial log: $SERIAL_LOG"
exit 0