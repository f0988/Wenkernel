/* SPDX-License-Identifier: GPL-3.0-or-later */
/* M14.3：loop 设备（把普通文件挂成块设备）。
 *
 * 背景：分区表（M14.1）与 FAT（M14.2）落地后，剩下的常见用法是「把一个镜像
 * 文件挂起来」——发行版里是 `mount -o loop disk.img /mnt`。没有 loop 设备时
 * 镜像必须先写到裸盘或用 dd 灌进分区，验收和日常使用都不方便。
 *
 * 实现方式：loop 设备是又一个普通块设备——LoopCtx{fd,bytes,rw} 记住内核 VFS
 * 打开的文件描述符，loop_io 把 LBA 窗口翻译成 `lseek + read/write` 的文件偏移。
 * 因此 FAT/ext2 后端、devfs/sysfs 枚举、mount、root=/swap= 全部不需要知道
 * loop 的存在；挂上 loop0 与挂上 vda1 是同一条路径。
 *
 * 有意不做（记入 docs/refactor_plan.md §5 M14.3 偏差）：
 *   - 没有 /dev/loop-control 与 ioctl(LOOP_SET_FD/LOOP_SET_STATUS)（用户态接口），
 *     挂载入口是内核侧的 `mount(<file>, ..., "vfat"|"ext2")` 自动 loop 与
 *     `wenkernel_loop_attach()` 桥；
 *   - 不支持偏移/只映射文件的一段（Linux 的 LOOP_SET_STATUS64 语义）；
 *   - 卸载挂载点时不会自动 detach（loop 设备活到重启或显式 detach）；
 *   - 不缓存：每次 I/O 都走一遍 VFS，没有 page cache 加速。
 */

#include "config/build.h"
#include "kernel/blk/blkdev.h"

#include "config/serial.h"
#include "kernel/fs/vfs.h"
#include "kernel/lib/klog.h"
#include "kernel/lib/memory.h"

namespace wenkernel::blk {
namespace {

constexpr unsigned kMaxLoops = 4;
constexpr unsigned kLoopSector = 512;

struct LoopCtx {
    int fd;
    uint64_t bytes;
    bool rw;
    bool used;
};

LoopCtx s_loops[kMaxLoops];

bool ctx_is_loop(const void* ctx) {
    for (unsigned i = 0; i < kMaxLoops; i++) {
        if (s_loops[i].used && &s_loops[i] == ctx) {
            return true;
        }
    }
    return false;
}

LoopCtx* find_ctx(const void* ctx) {
    for (unsigned i = 0; i < kMaxLoops; i++) {
        if (s_loops[i].used && &s_loops[i] == ctx) {
            return &s_loops[i];
        }
    }
    return nullptr;
}

LoopCtx* alloc_ctx() {
    for (unsigned i = 0; i < kMaxLoops; i++) {
        if (!s_loops[i].used) {
            s_loops[i] = LoopCtx{};
            s_loops[i].used = true;
            return &s_loops[i];
        }
    }
    return nullptr;
}

void free_ctx(LoopCtx* c) {
    if (c == nullptr) {
        return;
    }
    if (c->fd >= 0) {
        wenkernel_vfs_close(c->fd);
        c->fd = -1;
    }
    *c = LoopCtx{};
}

/* 后备文件的读/写。VFS 的 fd 偏移由 lseek 设置，所以每次 I/O 都是
 * 「lseek 到位置 → read/write 整段」，并校验实际字节数（短读=文件被截断）。 */
long loop_io(void* ctx, uint64_t lba, void* buf, unsigned sectors, bool write) {
    LoopCtx* c = find_ctx(ctx);
    if (c == nullptr || c->fd < 0) {
        return -WENKERNEL_EIO;
    }
    const uint64_t off = lba * kLoopSector;
    const uint64_t len = static_cast<uint64_t>(sectors) * kLoopSector;
    if (len == 0) {
        return 0;
    }
    if (off >= c->bytes || off + len > c->bytes) {
        return -WENKERNEL_EIO;
    }
    if (write && !c->rw) {
        return -WENKERNEL_EIO;
    }
    if (wenkernel_vfs_lseek(c->fd, static_cast<long>(off), 0 /* SEEK_SET */) < 0) {
        return -WENKERNEL_EIO;
    }
    const long n = write ? wenkernel_vfs_write(c->fd, buf, len)
                         : wenkernel_vfs_read(c->fd, buf, len);
    if (n < 0 || static_cast<uint64_t>(n) != len) {
        return -WENKERNEL_EIO;
    }
    return 0;
}

} // namespace

/** 把 `path` 上的普通文件挂成 loopN 块设备；成功时写回槽位号。 */
int loop_attach(const char* path, unsigned* out_index) {
    if (path == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    struct wenkernel_vfs_attr at {};
    if (wenkernel_vfs_stat(path, &at) < 0) {
        return -WENKERNEL_ENOENT;
    }
    if (at.type != WENKERNEL_NODE_FILE) {
        return -WENKERNEL_EINVAL;
    }
    if (at.size < kLoopSector) {
        return -WENKERNEL_EINVAL;
    }
    const uint64_t bytes = at.size - (at.size % kLoopSector);
    /* 先试读写，失败退回只读（镜像可能是只读介质/权限受限）。 */
    int fd = static_cast<int>(wenkernel_vfs_open(path, WENKERNEL_O_RDWR, 0));
    bool rw = fd >= 0;
    if (fd < 0) {
        fd = static_cast<int>(wenkernel_vfs_open(path, WENKERNEL_O_RDONLY, 0));
    }
    if (fd < 0) {
        return -WENKERNEL_EACCES;
    }
    LoopCtx* c = alloc_ctx();
    if (c == nullptr) {
        wenkernel_vfs_close(fd);
        return -WENKERNEL_ENOSPC;
    }
    c->fd = fd;
    c->bytes = bytes;
    c->rw = rw;

    char name[24] = {'l', 'o', 'o', 'p'};
    for (unsigned i = 0; i < kMaxLoops; i++) {
        if (&s_loops[i] == c) {
            name[4] = static_cast<char>('0' + i);
            name[5] = '\0';
            break;
        }
    }
    const int slot = blk_register(name, bytes / kLoopSector, kLoopSector, loop_io, c);
    if (slot < 0) {
        free_ctx(c);
        return slot;
    }
    serial_write_str("[loop] ");
    serial_write_str(name);
    serial_write_str(rw ? " rw <- " : " ro <- ");
    serial_puts_line(path);
    if (out_index != nullptr) {
        *out_index = static_cast<unsigned>(slot);
    }
    return slot;
}

/** 注销 loop 设备并关掉后备文件。 */
int loop_detach(unsigned index) {
    const BlockDevice* dev = blk_at(index);
    if (dev == nullptr || !ctx_is_loop(dev->ctx)) {
        return -WENKERNEL_EINVAL;
    }
    blk_unregister(index); /* blk_unregister 调 loop_on_unregister 释放 ctx */
    return 0;
}

/** blk_unregister 的级联钩子：loop 设备的后备 fd 要在这里关。 */
void loop_on_unregister(unsigned index) {
    const BlockDevice* dev = blk_at(index);
    if (dev == nullptr) {
        return;
    }
    if (LoopCtx* c = find_ctx(dev->ctx)) {
        free_ctx(c);
    }
}

/** 自测：在 tmpfs 上造一个 128 KiB 镜像文件，挂成 loop 设备并验证读写。 */
#if WENKERNEL_SELFTEST
bool loop_selftest() {
    const char* path = "/loop-selftest.img";
    constexpr uint64_t kBytes = 128 * 1024;

    int fd = static_cast<int>(wenkernel_vfs_open(
        path, WENKERNEL_O_RDWR | WENKERNEL_O_CREAT | WENKERNEL_O_TRUNC, 0644));
    if (fd < 0) {
        serial_puts_line("[loop] self-test -> SKIP (cannot create image file)");
        return false;
    }
    unsigned char chunk[4096];
    for (unsigned i = 0; i < sizeof(chunk); i++) {
        chunk[i] = static_cast<unsigned char>(i * 11 + 7);
    }
    for (uint64_t off = 0; off < kBytes; off += sizeof(chunk)) {
        if (wenkernel_vfs_write(fd, chunk, sizeof(chunk)) != static_cast<long>(sizeof(chunk))) {
            wenkernel_vfs_close(fd);
            serial_puts_line("[loop] self-test -> FAIL (fill image)");
            return false;
        }
    }
    wenkernel_vfs_close(fd);

    unsigned idx = 0;
    if (loop_attach(path, &idx) < 0) {
        serial_puts_line("[loop] self-test -> FAIL (attach)");
        return false;
    }

    bool ok = blk_capacity_bytes(idx) == kBytes;
    unsigned char rbuf[kLoopSector];
    unsigned char wbuf[kLoopSector];
    for (unsigned i = 0; i < kLoopSector; i++) {
        wbuf[i] = static_cast<unsigned char>(i ^ 0xA5);
    }
    /* 写-读-回写：验证 loop_io 的偏移翻译与写入路径。 */
    ok = ok && blk_write(idx, 3 * kLoopSector, wbuf, kLoopSector) ==
                   static_cast<long>(kLoopSector);
    memset(rbuf, 0, sizeof(rbuf));
    ok = ok && blk_read(idx, 3 * kLoopSector, rbuf, kLoopSector) ==
                   static_cast<long>(kLoopSector);
    for (unsigned i = 0; i < kLoopSector; i++) {
        ok = ok && rbuf[i] == wbuf[i];
    }
    /* 越界访问：blk 层的契约是「夹取到容量内并返回短传输」，offset 已达
     * 容量时返回 0 字节而不是负 errno——原先这里断言 < 0，是一条永远
     * 不成立的断言，让整条 selftest 恒 FAIL（并靠 && 短路把下面的 detach
     * 一起跳掉了，loop0 与它的后端 fd 就一直漏在表里）。这里改为验证真实
     * 契约：返回 0 且不改写调用方缓冲区，镜像尾部不会被悄悄写坏。 */
    memset(rbuf, 0x5A, sizeof(rbuf));
    ok = ok && blk_read(idx, kBytes, rbuf, kLoopSector) == 0;
    for (unsigned i = 0; i < kLoopSector; i++) {
        ok = ok && rbuf[i] == 0x5A;
    }
    ok = ok && blk_write(idx, kBytes, wbuf, kLoopSector) == 0;
    /* 落到文件里：重新打开读回同一位置。 */
    fd = static_cast<int>(wenkernel_vfs_open(path, WENKERNEL_O_RDONLY, 0));
    ok = ok && fd >= 0 && wenkernel_vfs_lseek(fd, 3 * kLoopSector, 0) >= 0;
    memset(rbuf, 0, sizeof(rbuf));
    ok = ok && wenkernel_vfs_read(fd, rbuf, kLoopSector) ==
                   static_cast<long>(kLoopSector);
    for (unsigned i = 0; i < kLoopSector; i++) {
        ok = ok && rbuf[i] == wbuf[i];
    }
    if (fd >= 0) {
        wenkernel_vfs_close(fd);
    }
    /* 清理必须无条件执行：原来 detach 挂在 && 链上，前面任何一项失败都会
     * 短路掉它，留下一个仍注册的 loop0（占用块设备槽位 + 一个打开的 fd）
     * 和一个随后被 unlink 的活 inode。 */
    const bool detached = loop_detach(idx) == 0 && blk_at(idx) == nullptr;
    ok = ok && detached;
    wenkernel_vfs_unlink(path);
    serial_write_str("[loop] self-test -> ");
    serial_puts_line(ok ? "PASS" : "FAIL");
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::blk

/* M14.3：C ABI 桥（rust/wenkernel-sys 的 mount 自动 loop 路径用）。 */
extern "C" int wenkernel_loop_attach(const char* path, unsigned* out_index) {
    return wenkernel::blk::loop_attach(path, out_index);
}

extern "C" int wenkernel_loop_detach(unsigned index) {
    return wenkernel::blk::loop_detach(index);
}


