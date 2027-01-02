/* SPDX-License-Identifier: GPL-3.0-or-later */
/* M15 第十二批：fanotify 实现（设计说明见 fanotify.h）。
 *
 * 关键点：
 *  - 事件入队只存 mask / pid / ino / 路径；read(2) 时才按路径打开对象并填 fd，
 *    这样 fd 一定落在读取者自己的 fd 表里（Linux 也是给监听者一个新 fd）。
 *  - read 期间打开对象会让 vfs_open 再投一次 FAN_OPEN；用 `g_in_read` 闸门
 *    把「读事件时自我产生的 open」挡掉，避免队列自喂。
 *  - 状态全部在 `g_insts`，用「保存 IF → cli」保护，退出时按原 IF 恢复。 */
#include "config/build.h"
#include "kernel/fs/fanotify.h"

#include "kernel/fs/vfs.h"

extern "C" unsigned long long wenkernel_current_pid(void);

namespace wenkernel::vfs {

namespace {

struct FanMark {
    bool used;
    uint64_t ino;
    uint64_t mask;
};

struct FanEvent {
    uint64_t mask;
    uint64_t ino;
    uint32_t pid;
    bool used;
    char path[kFanotifyPathMax];
};

struct FanInst {
    bool used;
    uint32_t flags;
    int event_f_flags;
    bool overflowed;
    FanMark marks[kFanotifyMaxMarks];
    FanEvent queue[kFanotifyQueueEvents];
    int head;
    int tail;
};

FanInst g_insts[kFanotifyMaxInstances];
/* 0 时投递路径直接短路（与 inotify 同一手法：只用于判断「肯定没有」）。 */
int g_active_instances = 0;
/* 读事件期间打开对象会产生新的 FAN_OPEN；置位期间不投递。 */
volatile int g_in_read = 0;

constexpr int kQueueSlots = kFanotifyQueueEvents - 1;

inline unsigned long long irq_save_flags() {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags));
    __asm__ volatile("cli" ::: "memory");
    return flags;
}

inline void irq_restore_flags(unsigned long long flags) {
    if (flags & (1ULL << 9)) {
        __asm__ volatile("sti" ::: "memory");
    }
}

struct IrqGuard {
    unsigned long long flags;
    IrqGuard() : flags(irq_save_flags()) {}
    ~IrqGuard() { irq_restore_flags(flags); }
};

void copy_path(char* dst, const char* src) {
    if (src == nullptr) {
        dst[0] = 0;
        return;
    }
    int i = 0;
    while (src[i] != 0 && i < kFanotifyPathMax - 1) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = 0;
}

void put32(unsigned char* p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xFF);
    p[1] = (unsigned char)((v >> 8) & 0xFF);
    p[2] = (unsigned char)((v >> 16) & 0xFF);
    p[3] = (unsigned char)((v >> 24) & 0xFF);
}

void put64(unsigned char* p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (unsigned char)((v >> (8 * i)) & 0xFF);
    }
}

bool inst_valid(int slot) {
    return slot >= 0 && slot < kFanotifyMaxInstances && g_insts[slot].used;
}

/* 事件入队；队列满则置溢出标志并丢弃新事件（与 Linux 默认行为一致：报
 * FAN_Q_OVERFLOW 而不是阻塞产生者）。 */
void queue_push(FanInst* inst, uint64_t mask, uint64_t ino, const char* path) {
    const int next = (inst->tail + 1) % kFanotifyQueueEvents;
    if (next == inst->head) {
        inst->overflowed = true;
        return;
    }
    FanEvent& ev = inst->queue[inst->tail];
    ev.mask = mask;
    ev.ino = ino;
    ev.pid = (uint32_t)wenkernel_current_pid();
    ev.used = true;
    copy_path(ev.path, path);
    inst->tail = next;
}

/* 该 inode 在本实例里被关注的事件集合。 */
uint64_t matching_mask(FanInst* inst, uint64_t ino) {
    uint64_t want = 0;
    for (int i = 0; i < kFanotifyMaxMarks; i++) {
        FanMark& m = inst->marks[i];
        if (m.used && m.ino == ino) {
            want |= m.mask;
        }
    }
    return want;
}

} // namespace

int fanotify_inst_create(uint32_t flags, int event_f_flags, int* out_fd) {
    if (out_fd == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    /* fd 模式：FID / DIR_FID / NAME 三种模式都需要 file handle，本批不支持。 */
    if ((flags & (kFanReportFid | kFanReportDirFid | kFanReportName)) != 0) {
        return -WENKERNEL_EINVAL;
    }
    constexpr uint32_t kAllowed =
        kFanCloexec | kFanNonblock | kFanClassContent | kFanClassPreContent |
        kFanUnlimitedQueue | kFanUnlimitedMarks | kFanEnableAudit | kFanReportTid;
    if ((flags & ~kAllowed) != 0) {
        return -WENKERNEL_EINVAL;
    }
    IrqGuard g;
    for (int i = 0; i < kFanotifyMaxInstances; i++) {
        FanInst& inst = g_insts[i];
        if (inst.used) {
            continue;
        }
        inst.used = true;
        inst.flags = flags;
        inst.event_f_flags = event_f_flags;
        inst.overflowed = false;
        inst.head = 0;
        inst.tail = 0;
        for (int k = 0; k < kFanotifyMaxMarks; k++) {
            inst.marks[k].used = false;
            inst.marks[k].ino = 0;
            inst.marks[k].mask = 0;
        }
        for (int k = 0; k < kFanotifyQueueEvents; k++) {
            inst.queue[k].used = false;
        }
        g_active_instances++;
        *out_fd = i;
        return 0;
    }
    return -WENKERNEL_ENOSPC;
}

int fanotify_inst_mark(int slot, uint32_t flags, uint64_t mask, const char* path,
                       int* out_wd) {
    if (!inst_valid(slot)) {
        return -WENKERNEL_EINVAL;
    }
    if (path == nullptr || path[0] != '/') {
        return -WENKERNEL_EINVAL;
    }
    const int ops = (flags & (kFanMarkAdd | kFanMarkRemove | kFanMarkFlush));
    if (ops == 0 || (ops & (ops - 1)) != 0) {
        /* 必须且只能给 ADD / REMOVE / FLUSH 之一。 */
        return -WENKERNEL_EINVAL;
    }
    /* 挂载级标记与忽略掩码需要挂载对象与忽略状态机，本批不做。 */
    if ((flags & (kFanMarkMount | kFanMarkIgnoredMask | kFanMarkIgnoredSurvModify |
                  kFanMarkIgnore | kFanMarkEvictable)) != 0) {
        return -WENKERNEL_EINVAL;
    }
    if ((mask & ~kFanSupportedEvents) != 0) {
        return -WENKERNEL_EINVAL;
    }
    Inode in{};
    const int rc = vfs_resolve(path, &in);
    if (rc < 0) {
        return rc;
    }
    const bool is_dir = (in.type == WENKERNEL_NODE_DIR);
    if ((flags & kFanMarkOnlydir) != 0 && !is_dir) {
        return -WENKERNEL_ENOTDIR;
    }

    IrqGuard g;
    FanInst& inst = g_insts[slot];
    if ((flags & kFanMarkFlush) != 0) {
        for (int i = 0; i < kFanotifyMaxMarks; i++) {
            inst.marks[i].used = false;
        }
        if (out_wd != nullptr) {
            *out_wd = 0;
        }
        return 0;
    }
    if ((flags & kFanMarkRemove) != 0) {
        for (int i = 0; i < kFanotifyMaxMarks; i++) {
            FanMark& m = inst.marks[i];
            if (m.used && m.ino == in.ino) {
                m.used = false;
                if (out_wd != nullptr) {
                    *out_wd = 0;
                }
                return 0;
            }
        }
        /* Linux 对未标记的路径 REMOVE 返回 -ENOENT。 */
        return -WENKERNEL_ENOENT;
    }
    /* ADD：同一 inode 合并掩码（目录挂 FAN_ONDIR 才有目录事件）。 */
    uint64_t want = mask;
    if (is_dir) {
        want |= kFanOndir;
    }
    for (int i = 0; i < kFanotifyMaxMarks; i++) {
        FanMark& m = inst.marks[i];
        if (m.used && m.ino == in.ino) {
            m.mask |= want;
            if (out_wd != nullptr) {
                *out_wd = i + 1;
            }
            return 0;
        }
    }
    for (int i = 0; i < kFanotifyMaxMarks; i++) {
        FanMark& m = inst.marks[i];
        if (m.used) {
            continue;
        }
        m.used = true;
        m.ino = in.ino;
        m.mask = want;
        if (out_wd != nullptr) {
            *out_wd = i + 1;
        }
        return 0;
    }
    return -WENKERNEL_ENOSPC;
}

bool fanotify_inst_readable(int slot) {
    if (!inst_valid(slot)) {
        return false;
    }
    IrqGuard g;
    FanInst& inst = g_insts[slot];
    return inst.overflowed || inst.head != inst.tail;
}

/* 读一条事件：24 字节元数据（fd 指向按路径新打开的对象）。
 * 缓冲不足 -EINVAL；没有事件 -EAGAIN；路径已消失时跳过该事件继续找下一条
 * （Linux 不会丢事件，但本内核的事件里没有可用的对象身份，只能按路径重开，
 * 这是一条记入文档的偏差）。 */
int64_t fanotify_inst_read(int slot, void* buf, uint64_t len) {
    if (!inst_valid(slot) || buf == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    if (len < kFanMetadataLen) {
        return -WENKERNEL_EINVAL;
    }
    uint64_t mask = 0;
    uint32_t pid = 0;
    char path[kFanotifyPathMax];
    path[0] = 0;
    for (;;) {
        {
            IrqGuard g;
            FanInst& inst = g_insts[slot];
            if (inst.overflowed) {
                /* 溢出事件优先投递（fd = -1，mask = FAN_Q_OVERFLOW）。 */
                inst.overflowed = false;
                mask = kFanQOverflow;
                pid = 0;
                path[0] = 0;
            } else if (inst.head == inst.tail) {
                return -WENKERNEL_EAGAIN;
            } else {
                FanEvent& ev = inst.queue[inst.head];
                inst.head = (inst.head + 1) % kFanotifyQueueEvents;
                mask = ev.mask;
                pid = ev.pid;
                copy_path(path, ev.path);
                ev.used = false;
            }
        }
        if (mask == kFanQOverflow) {
            unsigned char* out = (unsigned char*)buf;
            for (uint32_t i = 0; i < kFanMetadataLen; i++) {
                out[i] = 0;
            }
            put32(out + 0, kFanMetadataLen);
            out[4] = kFanMetadataVersion;
            out[5] = 0;
            out[6] = (unsigned char)(kFanMetadataLen & 0xFF);
            out[7] = (unsigned char)((kFanMetadataLen >> 8) & 0xFF);
            put64(out + 8, kFanQOverflow);
            put32(out + 16, (uint32_t)kFanNoFd);
            put32(out + 20, 0);
            return (int64_t)kFanMetadataLen;
        }
        /* 按路径把对象在当前任务的 fd 表里打开。打开期间关闭事件投递闸门，
         * 避免 vfs_open 的 FAN_OPEN 钩子把新事件塞进队列。 */
        int fd = -1;
        g_in_read = 1;
        const int rc = vfs_open(path, WENKERNEL_O_RDONLY, &fd);
        g_in_read = 0;
        if (rc < 0) {
            return rc;
        }
        unsigned char* out = (unsigned char*)buf;
        for (uint32_t i = 0; i < kFanMetadataLen; i++) {
            out[i] = 0;
        }
        put32(out + 0, kFanMetadataLen);
        out[4] = kFanMetadataVersion;
        out[5] = 0;
        out[6] = (unsigned char)(kFanMetadataLen & 0xFF);
        out[7] = (unsigned char)((kFanMetadataLen >> 8) & 0xFF);
        put64(out + 8, mask);
        put32(out + 16, (uint32_t)fd);
        put32(out + 20, pid);
        return (int64_t)kFanMetadataLen;
    }
}

void fanotify_inst_release(int slot) {
    if (slot < 0 || slot >= kFanotifyMaxInstances) {
        return;
    }
    IrqGuard g;
    FanInst& inst = g_insts[slot];
    const bool was_used = inst.used;
    inst.used = false;
    inst.overflowed = false;
    inst.head = 0;
    inst.tail = 0;
    for (int i = 0; i < kFanotifyMaxMarks; i++) {
        inst.marks[i].used = false;
    }
    for (int i = 0; i < kFanotifyQueueEvents; i++) {
        inst.queue[i].used = false;
    }
    if (was_used && g_active_instances > 0) {
        g_active_instances--;
    }
}

void fanotify_notify_ino(uint64_t ino, uint64_t mask, const char* path) {
    if (ino == 0 || mask == 0 || g_active_instances == 0 || g_in_read != 0) {
        return;
    }
    IrqGuard g;
    for (int i = 0; i < kFanotifyMaxInstances; i++) {
        FanInst& inst = g_insts[i];
        if (!inst.used) {
            continue;
        }
        const uint64_t want = matching_mask(&inst, ino);
        const uint64_t hit = want & mask;
        if (hit == 0) {
            continue;
        }
        queue_push(&inst, hit, ino, path);
    }
}

#if WENKERNEL_SELFTEST
bool fanotify_selftest() {
    int slot = -1;
    if (fanotify_inst_create(0, WENKERNEL_O_RDONLY, &slot) != 0) {
        return false;
    }
    if (slot < 0) {
        fanotify_inst_release(slot);
        return false;
    }
    /* 标记一个临时文件，然后打开它 -> 必须收到 FAN_OPEN。 */
    const char* path = "/.wenkernel-fanotify-selftest";
    if (vfs_create(path, WENKERNEL_NODE_FILE) < 0) {
        fanotify_inst_release(slot);
        return false;
    }
    int wd = 0;
    if (fanotify_inst_mark(slot, kFanMarkAdd, kFanOpen | kFanAccess | kFanModify |
                                                    kFanCloseWrite | kFanCloseNowrite,
                           path, &wd) != 0) {
        vfs_unlink(path);
        fanotify_inst_release(slot);
        return false;
    }
    bool ok = false;
    int fd = -1;
    if (vfs_open(path, WENKERNEL_O_WRONLY, &fd) == 0) {
        if (fanotify_inst_readable(slot)) {
            unsigned char ev[kFanMetadataLen];
            if (fanotify_inst_read(slot, ev, sizeof(ev)) == (int64_t)kFanMetadataLen) {
                /* mask 必须是 FAN_OPEN，且 fd 必须是有效 fd。 */
                uint64_t m = 0;
                for (int i = 7; i >= 0; i--) {
                    m = (m << 8) | ev[8 + i];
                }
                int32_t evfd = 0;
                for (int i = 3; i >= 0; i--) {
                    evfd = (evfd << 8) | (int32_t)ev[16 + i];
                }
                ok = (m == kFanOpen) && (evfd >= 0);
                if (evfd >= 0) {
                    vfs_close(evfd);
                }
            }
        }
        vfs_close(fd);
    }
    vfs_unlink(path);
    fanotify_inst_release(slot);
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::vfs

#if WENKERNEL_SELFTEST
extern "C" bool wenkernel_fanotify_selftest(void) {
    return wenkernel::vfs::fanotify_selftest();
}
#endif /* WENKERNEL_SELFTEST */


