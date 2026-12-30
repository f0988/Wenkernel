#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# WenKernel QEMU 一键回归：一次构建 + 多路直接 QEMU（不经过 wbuild run qemu，避免重复编译）。
#
# 用法（WSL，仓库根目录）：
#   bash tools/test-qemu.sh            # quick：grub / bios / diskroot / diskroot-uuid / ahci / ide / nvme
#   bash tools/test-qemu.sh --all      # 追加 virtio-net / TCP hostfwd / UEFI
#
# 环境变量：
#   WENKERNEL_TEST_TIMEOUT=30   单路 QEMU 最长秒数（QEMU 不会自行退出，超时属正常收尾）
#
# 说明：
#   - 除 grub 用例外，其余用例都用 `-kernel out/wenkernel.bzImage -initrd
#     out/alpine-boot.cpio -append ...` 直接引导，cmdline 直传内核，
#     设备参数与 tools/wbuild/qemu.sh 保持一致（-m 256M -serial stdio 等）。
#   - 块设备 selftest 会写测试盘最后一个 LBA，只由 cmdline
#     `wenkernel_blk_selftest=1 wenkernel_blk_fault=1` 显式开启（ahci/ide/nvme 用例），
#     真机默认不跑。
set -u

cd "$(dirname "$0")/.." || exit 1

ALL=0
if [ "${1:-}" = "--all" ]; then
    ALL=1
fi

TIMEOUT="${WENKERNEL_TEST_TIMEOUT:-30}"
OUT=out
QEMU=qemu-system-x86_64
BZIMAGE="$OUT/wenkernel.bzImage"
INITRD="$OUT/alpine-boot.cpio"
mkdir -p "$OUT"

failures=0
results=()

# 需要 32 MiB 测试盘的用例先建盘（幂等）。
mkimg() {
    local img="$1"
    if [ ! -f "$img" ]; then
        dd if=/dev/zero of="$img" bs=1M count=32 status=none
    fi
}

# run_case <name> <cmdline> [额外 QEMU 参数...] —— 之后跟“必须命中的正则”。
# 分隔约定：第一个 '--' 之前是 QEMU 参数，之后是判定正则。
run_case() {
    local name="$1"
    local cmdline="$2"
    shift 2
    local qemu_args=()
    local pats=()
    local seen_sep=0
    local a
    for a in "$@"; do
        if [ "$a" = "--" ]; then
            seen_sep=1
        elif [ "$seen_sep" -eq 0 ]; then
            qemu_args+=("$a")
        else
            pats+=("$a")
        fi
    done

    local log="$OUT/test-$name.log"
    printf '== %-10s cmdline=[%s]\n' "$name" "$cmdline"

    # QEMU 不自行退出：timeout(124)/SIGTERM(143) 都算正常收尾。
    timeout "$TIMEOUT" "$QEMU" \
        -kernel "$BZIMAGE" -initrd "$INITRD" -append "$cmdline" \
        -m 256M -serial stdio -display none -no-reboot \
        "${qemu_args[@]}" >"$log" 2>&1
    local rc=$?

    local verdict=PASS
    local detail=""
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ] && [ "$rc" -ne 143 ]; then
        verdict=FAIL
        detail="qemu exit $rc"
    fi

    local pat
    for pat in "${pats[@]}"; do
        if ! grep -Eq -- "$pat" "$log"; then
            verdict=FAIL
            detail="${detail:+$detail; }missing /$pat/"
        fi
    done

    # 任何显式 FAIL、内核异常/panic 都算该路失败。
    if grep -Eq -- '\-> FAIL|selftest fail|\[exc\]|Kernel panic|PANIC' "$log"; then
        verdict=FAIL
        detail="${detail:+$detail; }fatal line"
    fi

    if [ "$verdict" = FAIL ] && [ -f tools/symbolize.sh ]; then
        bash tools/symbolize.sh "$log" >"$log.sym" 2>/dev/null || true
        if [ -s "$log.sym" ]; then
            detail="${detail:+$detail; }sym=$log.sym"
        fi
    fi

    printf '   %-4s log=%s%s\n' "$verdict" "$log" "${detail:+ ($detail)}"
    results+=("$name|$verdict|$detail")
    if [ "$verdict" = FAIL ]; then
        failures=$((failures + 1))
    fi
}

# 每一路都必须通过的基础自测（启动链上无条件执行）。
base=(
    '\[guardian\] self-test -> PASS'
    '\[wrc\] core self-test -> PASS'
    '\[wrc\] accounting self-test -> PASS'
    '\[net\] accelerator self-test -> PASS'
    '\[dev\] device model -> PASS'
    '\[net\] ipv4 stack -> PASS'
    # M14：分区表与 FAT 后端在内存后端上无条件自测（不碰真实磁盘）；
    # loop 自测依赖 tmpfs 可建文件，失败会以 "-> FAIL" 被通用规则抓到，
    # 但允许 SKIP，所以不在这里强制 PASS。
    '\[blk\] partition parser self-test -> PASS'
    # M14.5：root= 身份解析（名字/UUID/卷标/PARTUUID/PARTLABEL）自测。
    '\[blk\] blkid self-test -> PASS'
    '\[vfat\] backend self-test -> PASS'
    # 三遍 FAT 各跑一套语义，逐遍断言（FAT32 用稀疏 33 MiB 虚拟盘）。
    '\[vfat\] self-test FAT16 (spc=1) -> PASS'
    '\[vfat\] self-test FAT12 (spc=2) -> PASS'
    '\[vfat\] self-test FAT32 (spc=1) -> PASS'
)

printf '== 构建（仅此一次，后面全部直接 QEMU）\n'
build_cmd=(wbuild build)
if ! "${build_cmd[@]}"; then
    echo "构建失败，终止。" >&2
    exit 1
fi

if [ ! -f "$BZIMAGE" ] || [ ! -f "$INITRD" ]; then
    echo "缺少 $BZIMAGE 或 $INITRD，终止。" >&2
    exit 1
fi

# GRUB/ISO 启动链（BIOS，默认入口；验证 grub-mkrescue 产物本身）。
run_grub_case() {
    local log="$OUT/test-grub.log"
    printf '== %-10s -cdrom out/wenkernel.iso\n' "grub"
    timeout "$TIMEOUT" "$QEMU" \
        -cdrom "$OUT/wenkernel.iso" \
        -m 256M -serial stdio -display none -no-reboot \
        >"$log" 2>&1
    local rc=$?
    local verdict=PASS
    local detail=""
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ] && [ "$rc" -ne 143 ]; then
        verdict=FAIL
        detail="qemu exit $rc"
    fi
    if ! grep -Eq -- '\[boot\] mode=' "$log"; then
        verdict=FAIL
        detail="${detail:+$detail; }no [boot] line (GRUB?)"
    fi
    local pat
    for pat in "${base[@]}"; do
        if ! grep -Eq -- "$pat" "$log"; then
            verdict=FAIL
            detail="${detail:+$detail; }missing /$pat/"
        fi
    done
    if grep -Eq -- '\-> FAIL|selftest fail|\[exc\]|Kernel panic|PANIC' "$log"; then
        verdict=FAIL
        detail="${detail:+$detail; }fatal line"
    fi
    if [ "$verdict" = FAIL ] && [ -f tools/symbolize.sh ]; then
        bash tools/symbolize.sh "$log" >"$log.sym" 2>/dev/null || true
        if [ -s "$log.sym" ]; then
            detail="${detail:+$detail; }sym=$log.sym"
        fi
    fi
    printf '   %-4s log=%s%s\n' "$verdict" "$log" "${detail:+ ($detail)}"
    results+=("grub|$verdict|$detail")
    if [ "$verdict" = FAIL ]; then
        failures=$((failures + 1))
    fi
}

# ---- quick ----

run_grub_case

run_case bios '' \
    -- "${base[@]}"

if [ -f "$OUT/rootfs.ext2" ]; then
    run_case diskroot 'root=/dev/vda rw' \
        -drive "id=vd0,format=raw,if=none,file=$OUT/rootfs.ext2" \
        -device virtio-blk-pci,drive=vd0 \
        -- '\[rootfs\] disk root device /dev/vda -> PASS' "${base[@]}"

    # M14.5：root=UUID= 集成回归。ext2/3/4 的 s_uuid 固定在超级块偏移
    # 0x68（绝对偏移 1024+0x68），直接按字节取出再拼成 8-4-4-4-12，
    # 不依赖宿主是否有 blkid/dumpe2fs。
    root_uuid="$(od -An -tx1 -v -j $((1024 + 0x68)) -N 16 "$OUT/rootfs.ext2" 2>/dev/null | tr -d ' \r\n')"
    if [ "${#root_uuid}" -eq 32 ]; then
        root_uuid="${root_uuid:0:8}-${root_uuid:8:4}-${root_uuid:12:4}-${root_uuid:16:4}-${root_uuid:20:12}"
        run_case diskroot-uuid "root=UUID=$root_uuid rw" \
            -drive "id=vd0,format=raw,if=none,file=$OUT/rootfs.ext2" \
            -device virtio-blk-pci,drive=vd0 \
            -- "\\[rootfs\\] disk root device UUID=$root_uuid -> /dev/vda -> PASS" "${base[@]}"
    else
        printf '== %-10s SKIP（无法从 rootfs.ext2 读出 UUID）\n' "diskroot-uuid"
    fi
else
    printf '== %-10s SKIP（缺 out/rootfs.ext2，先跑 tools/mkrootfs-ext2.sh）\n' "diskroot"
    printf '== %-10s SKIP（缺 out/rootfs.ext2，先跑 tools/mkrootfs-ext2.sh）\n' "diskroot-uuid"
fi

mkimg "$OUT/ahci-test.img"
run_case ahci 'wenkernel_blk_selftest=1 wenkernel_blk_fault=1' \
    -machine q35 \
    -drive "id=ad0,if=none,format=raw,file=$OUT/ahci-test.img" \
    -device ich9-ahci,id=sata0 \
    -device ide-hd,drive=ad0,bus=sata0.0 \
    -- '\[sata\] self-test -> PASS' \
    '\[blk\] fault recover self-test -> PASS' \
    '\[sata\] reset ok'

mkimg "$OUT/ide-test.img"
run_case ide 'wenkernel_blk_selftest=1 wenkernel_blk_fault=1' \
    -drive "file=$OUT/ide-test.img,format=raw,if=ide" \
    -- '\[ide\] self-test -> PASS' \
    '\[blk\] fault recover self-test -> PASS' \
    '\[ide\] reset ok'

mkimg "$OUT/nvme-test.img"
run_case nvme 'wenkernel_blk_selftest=1 wenkernel_blk_fault=1' \
    -drive "id=nd0,if=none,format=raw,file=$OUT/nvme-test.img" \
    -device nvme,serial=wenkernel0,drive=nd0 \
    -- '\[nvme\] self-test -> PASS' \
    '\[blk\] fault recover self-test -> PASS' \
    '\[nvme\] reset ok'

# ---- --all ----

if [ "$ALL" -eq 1 ]; then
    run_case net '' \
        -netdev user,id=n0 \
        -device virtio-net-pci,netdev=n0 \
        -- '\[net\] link layer -> PASS' \
        '\[net\] ipv4 stack -> PASS' \
        '\[net\] accelerator self-test -> PASS'

    run_case tcp '' \
        -netdev user,id=n0,hostfwd=tcp::46200-:46200 \
        -device virtio-net-pci,netdev=n0 \
        -- '\[net\] tcp echo service 0.0.0.0:46200 -> PASS'

    run_case uefi '' \
        -bios "${WENKERNEL_OVMF:-/usr/share/ovmf/OVMF.fd}" \
        -- "${base[@]}"
fi

printf '\n%-10s %-5s %s\n' CASE RESULT DETAIL
final=0
for r in "${results[@]}"; do
    IFS='|' read -r n v d <<<"$r"
    printf '%-10s %-5s %s\n' "$n" "$v" "$d"
    if [ "$v" = FAIL ]; then
        final=1
    fi
done

if [ "$final" -eq 0 ]; then
    printf '\n全部通过（日志在 %s/test-*.log）\n' "$OUT"
else
    printf '\n存在失败：%d 路（先看对应 out/test-*.log）\n' "$failures"
fi
exit "$final"