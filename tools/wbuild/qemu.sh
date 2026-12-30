#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# QEMU 启动（环境变量开关的唯一实现）。
# 用法：bash tools/wbuild/qemu.sh   或   wbuild run qemu
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="$ROOT/out"

# M24：默认把图形窗口打开（登录界面在 QEMU 窗口里），串口日志写进
# out/serial.log。需要看启动日志时 `tail -f out/serial.log`，或者显式
# WENKERNEL_SERIAL_STDIO=1 把串口接到宿主终端；回归脚本仍走自己的
# headless 参数，不受这里影响。
#
# 注意用 `-serial file:...` / `null` 而不是 `none`：`none` 会把 COM1 设备
# 整个从虚拟机里去掉，内核 uart_probe() 读到 0xFF 判定"无串口"，于是 tty
# 的 output_ok/input_ok 全为 false。file/null 保留设备、只是把字节送到
# 文件或丢弃，内核照常把 COM1 当控制台，行规程与作业控制都走正常路径。
serial_opt="file:$OUT/serial.log"
if [[ -n "${WENKERNEL_SERIAL_STDIO:-}" ]]; then
    serial_opt="stdio"
fi
if [[ -n "${WENKERNEL_MONITOR_STDIO:-}" ]]; then
    serial_opt="mon:stdio"
fi

# M36：out/serial.log 在 WSL 的 /mnt/c（drvfs）上，QEMU 的 `-serial file:`
# 后端逐字节 write()，每个字节都要走一次 virtio-fs 往返；宿主写盘一拥塞就
# 把 vCPU 卡在设备写里，表现为内核日志停在行中途（[usys] #77 ... 半行）——
# 内核没死，是 QEMU 阻塞在写日志。这里让 QEMU 先写 WSL 本地 /tmp，再由
# 后台循环镜像到 out/serial.log：drvfs 再慢也只拖慢镜像进程。设
# WENKERNEL_SERIAL_DIRECT=1 可恢复直写。
serial_mirror_src=""
serial_mirror_dst=""
if [[ "$serial_opt" == file:* && -z "${WENKERNEL_SERIAL_DIRECT:-}" ]]; then
    serial_mirror_dst="${serial_opt#file:}"
    serial_mirror_src="${TMPDIR:-/tmp}/wenkernel-serial.$$.log"
    : > "$serial_mirror_dst" 2>/dev/null || true
    : > "$serial_mirror_src"
    serial_opt="file:$serial_mirror_src"
fi

display="${WENKERNEL_DISPLAY:-gtk}"
if [[ -n "${WENKERNEL_HEADLESS:-}" ]]; then
    display="none"
fi

args=(
    -cdrom "$OUT/wenkernel.iso"
    # M36：systemd 发行版（journald/udev/dbus + apt）在 256M 下偏紧；
    # 默认值保持不变，需要时用 WENKERNEL_MEM=1024M 覆盖。
    -m "${WENKERNEL_MEM:-256M}"
    -serial "$serial_opt"
    -display "$display"
    -no-reboot
)

use_q35=0
if [[ -n "${WENKERNEL_Q35:-}" ]]; then
    use_q35=1
fi

if [[ -n "${WENKERNEL_VIRTIO_BLK:-}" ]]; then
    image="$OUT/virtio-test.img"
    [[ -f "$image" ]] || dd if=/dev/zero of="$image" bs=1M count=16 status=none
    args+=(-drive "id=vd0,if=none,format=raw,file=$image")
    args+=(-device "virtio-blk-pci,drive=vd0")
    use_q35=1
fi

if [[ -n "${WENKERNEL_DISKROOT:-}" ]]; then
    # M36：默认仍是 Alpine 的 out/rootfs.ext2；systemd 镜像用
    # WENKERNEL_ROOTFS_IMAGE=$OUT/debian-rootfs.ext2 覆盖。
    rootimg="${WENKERNEL_ROOTFS_IMAGE:-$OUT/rootfs.ext2}"
    if [[ ! -f "$rootimg" ]]; then
        echo "missing ${rootimg} (run tools/mkrootfs-ext2.sh or tools/mkrootfs-debian-ext2.sh first)" >&2
        exit 1
    fi
    args+=(-drive "id=vd0,format=raw,if=none,file=$rootimg")
    args+=(-device "virtio-blk-pci,drive=vd0")
fi

tcp_hostfwd="${WENKERNEL_TCP_HOSTFWD:-}"
if [[ -n "${WENKERNEL_VIRTIO_NET:-}" || -n "$tcp_hostfwd" ]]; then
    # M35：显式打开 slirp 的 IPv6（网段 fec0::/64，网关 fec0::2、客户机
    # fec0::15），否则 ipv6_init() 的静态回退地址在 QEMU 上没有对端可 ping。
    netdev="user,id=n0,ipv6=on"
    if [[ -n "$tcp_hostfwd" ]]; then
        if [[ "$tcp_hostfwd" =~ ^([0-9]+):([0-9]+)$ ]]; then
            host_port="${BASH_REMATCH[1]}"
            guest_port="${BASH_REMATCH[2]}"
        else
            host_port="$tcp_hostfwd"
            guest_port="$tcp_hostfwd"
        fi
        netdev="$netdev,hostfwd=tcp::$host_port-:$guest_port"
    fi
    args+=(-netdev "$netdev")
    args+=(-device "virtio-net-pci,netdev=n0")
    if [[ -n "${WENKERNEL_NET_DUMP:-}" ]]; then
        args+=(-object "filter-dump,id=f0,netdev=n0,file=$OUT/net.pcap")
    fi
fi

if [[ -n "${WENKERNEL_E1000:-}" && -z "${WENKERNEL_VIRTIO_NET:-}" && -z "$tcp_hostfwd" ]]; then
    args+=(-netdev "user,id=n0,ipv6=on")
    args+=(-device "e1000,netdev=n0")
    if [[ -n "${WENKERNEL_NET_DUMP:-}" ]]; then
        args+=(-object "filter-dump,id=f0,netdev=n0,file=$OUT/net.pcap")
    fi
fi

if [[ -n "${WENKERNEL_RNG:-}" ]]; then
    args+=(-device "virtio-rng-pci")
fi

if [[ -n "${WENKERNEL_AHCI:-}" ]]; then
    image="$OUT/ahci-test.img"
    [[ -f "$image" ]] || dd if=/dev/zero of="$image" bs=1M count=32 status=none
    args+=(-drive "id=ad0,if=none,format=raw,file=$image")
    args+=(-device "ich9-ahci,id=sata0")
    args+=(-device "ide-hd,drive=ad0,bus=sata0.0")
    use_q35=1
fi

if [[ -n "${WENKERNEL_IDE:-}" && -z "${WENKERNEL_Q35:-}" ]]; then
    image="$OUT/ide-test.img"
    [[ -f "$image" ]] || dd if=/dev/zero of="$image" bs=1M count=32 status=none
    args+=(-drive "file=$image,format=raw,if=ide")
fi

if [[ -n "${WENKERNEL_VGPU:-}" ]]; then
    args+=(-device "virtio-gpu-pci")
fi

# M11.13：virtio-fs 需要宿主侧先起 virtiofsd（--socket-path=...），
# 这里只挂 vhost-user-fs 设备；socket 缺席时明确报错而不是静默跳过。
if [[ -n "${WENKERNEL_VIRTIOFS:-}" ]]; then
    vfs_sock="${WENKERNEL_VIRTIOFS_SOCK:-$OUT/virtiofsd.sock}"
    if [[ ! -S "$vfs_sock" ]]; then
        echo "missing virtiofsd socket: $vfs_sock (start virtiofsd first)" >&2
        exit 1
    fi
    vfs_tag="${WENKERNEL_VIRTIOFS_TAG:-host}"
    args+=(-chardev "socket,id=vfs0,path=$vfs_sock")
    args+=(-device "vhost-user-fs-pci,chardev=vfs0,tag=$vfs_tag")
fi

if [[ -n "${WENKERNEL_NVME:-}" ]]; then
    image="$OUT/nvme-test.img"
    [[ -f "$image" ]] || dd if=/dev/zero of="$image" bs=1M count=32 status=none
    args+=(-drive "id=nd0,if=none,format=raw,file=$image")
    args+=(-device "nvme,serial=wenkernel0,drive=nd0")
fi

if [[ -n "${WENKERNEL_XHCI:-}" ]]; then
    args+=(-device "qemu-xhci,id=xhci0")
    args+=(-device "usb-kbd,bus=xhci0.0,port=1")
    if [[ -n "${WENKERNEL_XHCI_MOUSE:-}" ]]; then
        args+=(-device "usb-mouse,bus=xhci0.0,port=2")
    fi
fi

if [[ -n "${WENKERNEL_GOP:-}" ]]; then
    args+=(-device "virtio-gpu-pci")
    args+=(-vga none)
fi

if [[ -n "${WENKERNEL_QMP:-}" ]]; then
    args+=(-qmp "unix:$OUT/qmp.sock,server=on,wait=off")
fi

if [[ "$use_q35" == "1" ]]; then
    args+=(-machine q35)
fi

if [[ -n "${WENKERNEL_NO_ACPI:-}" ]]; then
    args+=(-no-acpi)
fi

if [[ -n "${WENKERNEL_TTY_COM2:-}" ]]; then
    args+=(-serial "tcp:127.0.0.1:4444,server=on,wait=off")
fi

if [[ "${WENKERNEL_BOOT:-}" == "uefi" ]]; then
    ovmf="${WENKERNEL_OVMF:-/usr/share/ovmf/OVMF.fd}"
    args=(-bios "$ovmf" "${args[@]}")
fi

if [[ -n "${WENKERNEL_SMP:-}" ]]; then
    args+=(-smp "$WENKERNEL_SMP")
fi

if [[ -n "${WENKERNEL_GDB:-}" ]]; then
    args+=(-S -s)
fi

# WENKERNEL_TRACE_INT=1：把每次中断/异常写进 out/qemu-int.log。用途是判断
# 「冻结之后时钟中断是否还在投递」（每 10ms 一条，冻结前该日志会持续增长），
# 以及是否陷入 #PF/#GP 风暴。运行时开关，不需要重建。
if [[ -n "${WENKERNEL_TRACE_INT:-}" ]]; then
    args+=(-d "int,guest_errors" -D "$OUT/qemu-int.log")
fi

if [[ -n "$serial_mirror_src" ]]; then
    mirror_pid=""
    cleanup_serial_mirror() {
        if [[ -n "$mirror_pid" ]]; then
            kill "$mirror_pid" 2>/dev/null || true
            wait "$mirror_pid" 2>/dev/null || true
        fi
        cp -f "$serial_mirror_src" "$serial_mirror_dst" 2>/dev/null || true
        rm -f "$serial_mirror_src"
    }
    trap cleanup_serial_mirror EXIT
    ( while :; do cp -f "$serial_mirror_src" "$serial_mirror_dst" 2>/dev/null || true; sleep 0.5; done ) &
    mirror_pid=$!
    qemu-system-x86_64 "${args[@]}"
    exit $?
fi
exec qemu-system-x86_64 "${args[@]}"