/* SPDX-License-Identifier: GPL-3.0-or-later */
/* M15 第二批：inotify 实现（详见 inotify.h 的设计说明）。
 *
 * 线程/中断安全：所有状态都在 `g_insts` 里，用「保存 IF → cli」保护；
 * 事件投递可能来自 VFS 的任意路径（含中断上下文里的写路径不涉及文件系统，
 * 因此实际只在任务上下文），irq 状态按进入时恢复，不无条件 sti。 */
#include "config/build.h"
#include "kernel/fs/inotify.h"

#include "kernel/fs/vfs.h"
#include "kernel/lib/klog.h"

namespace wenkernel::vfs {

namespace {

struct InWatch {
    bool used;
    int wd;
    uint64_t ino;
    /* M36：inode 号只在单个超级块内唯一。只按 ino 匹配会让其它文件系统
     * 上同号 inode 的事件误投给本 watch（systemd 监听 cgroupfs 的
     * memory.events / cgroup.events 时被 /run、/proc 的普通文件活动误唤醒，
     * 进而错误触发 cgroup 空/OOM 处理）。必须同时比对 sb。 */
    const void* sb;
    uint32_t mask;
};

struct InEvent {
    int wd;
    uint32_t mask;
    uint32_t cookie;
    char name[kInotifyNameMax];
};

struct InInst {
    bool used;
    int wd_next;
    bool overflowed;
    InWatch watches[kInotifyMaxWatches];
    InEvent queue[kInotifyQueueEvents];
    int head;
    int tail;
};

InInst g_insts[kInotifyMaxInstances];
/* 活跃实例数：0 时投递路径（inotify_notify_ino/notify_path）直接短路返回。
 * 没有这条快路，每次 close/write 都要为「可能存在的监听者」解析一次路径，
 * 即便进程从未用过 inotify。读这个计数不需要加锁：只用于判断「肯定没有」。 */
int g_active_instances = 0;
/* 环形队列实际可用槽数：留一个空位区分「满」与「空」。 */
constexpr int kQueueSlots = kInotifyQueueEvents - 1;

inline unsigned long long irq_save() {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags));
    __asm__ volatile("cli" ::: "memory");
    return flags;
}

inline void irq_restore(unsigned long long flags) {
    if (flags & (1ULL << 9)) {
        __asm__ volatile("sti" ::: "memory");
    }
}

struct IrqGuard {
    unsigned long long flags;
    IrqGuard() : flags(irq_save()) {}
    ~IrqGuard() { irq_restore(flags); }
};

bool inst_valid(int slot) {
    return slot >= 0 && slot < kInotifyMaxInstances && g_insts[slot].used;
}


void copy_name(char* dst, const char* src) {
    if (src == nullptr) {
        dst[0] = 0;
        return;
    }
    int i = 0;
    while (src[i] != 0 && i < kInotifyNameMax - 1) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = 0;
}

/* 事件名线上长度：NUL 结尾后补齐到 16 字节边界（Linux 的 len 含填充）。 */
uint32_t name_span(const char* name) {
    uint32_t n = 0;
    while (n < kInotifyNameMax && name[n] != 0) {
        n++;
    }
    n += 1; /* 结尾 NUL */
    return (n + 15u) & ~15u;
}

void queue_push(InInst* inst, int wd, uint32_t mask, uint32_t cookie, const char* name) {
    int next = (inst->tail + 1) % kInotifyQueueEvents;
    if (next == inst->head) {
        inst->overflowed = true;
        return;
    }
    InEvent* ev = &inst->queue[inst->tail];
    ev->wd = wd;
    ev->mask = mask;
    ev->cookie = cookie;
    copy_name(ev->name, name);
    inst->tail = next;
}

/* 该实例是否还有 watch（one-shot 用完后若队列里只剩自己就清空）。 */
void drop_watch(InInst* inst, int idx) {
    inst->watches[idx].used = false;
    inst->watches[idx].wd = 0;
    inst->watches[idx].ino = 0;
    inst->watches[idx].mask = 0;
}

}  // namespace

int inotify_inst_create(int flags, int* out_fd) {
    (void)flags;
    if (out_fd == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    IrqGuard guard;
    for (int i = 0; i < kInotifyMaxInstances; i++) {
        if (g_insts[i].used) {
            continue;
        }
        InInst* inst = &g_insts[i];
        inst->used = true;
        inst->wd_next = 1;
        inst->overflowed = false;
        inst->head = 0;
        inst->tail = 0;
        for (int w = 0; w < kInotifyMaxWatches; w++) {
            drop_watch(inst, w);
        }
        *out_fd = i;
        g_active_instances++;
        return 0;
    }
    return -WENKERNEL_EMFILE;
}

int inotify_inst_add_watch(int fd, const char* path, uint32_t mask, int* out_wd) {
    if (out_wd == nullptr || path == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    if ((mask & kInAllEvents) == 0) {
        return -WENKERNEL_EINVAL;
    }
    Inode in{};
    int rc = vfs_resolve(path, &in);
    if (rc < 0) {
        return rc;
    }
    if ((mask & kInOnlyDir) != 0 && in.type != WENKERNEL_NODE_DIR) {
        return -WENKERNEL_ENOTDIR;
    }
    IrqGuard guard;
    if (!inst_valid(fd)) {
        return -WENKERNEL_EBADF;
    }
    InInst* inst = &g_insts[fd];
    int free_idx = -1;
    for (int w = 0; w < kInotifyMaxWatches; w++) {
        if (!inst->watches[w].used) {
            if (free_idx < 0) {
                free_idx = w;
            }
            continue;
        }
        if (inst->watches[w].ino != in.ino || inst->watches[w].sb != in.sb) {
            continue;
        }
        if ((mask & kInMaskCreate) != 0) {
            return -WENKERNEL_EEXIST;
        }
        if ((mask & kInMaskAdd) != 0) {
            inst->watches[w].mask |= (mask & kInAllEvents);
        } else {
            inst->watches[w].mask = (mask & kInAllEvents);
        }
        *out_wd = inst->watches[w].wd;
        return 0;
    }
    if (free_idx < 0) {
        return -WENKERNEL_ENOSPC;
    }
    InWatch* w = &inst->watches[free_idx];
    w->used = true;
    w->wd = inst->wd_next++;
    w->ino = in.ino;
    w->sb = in.sb;
    w->mask = (mask & kInAllEvents);
    *out_wd = w->wd;
    return 0;
}

int inotify_inst_rm_watch(int fd, int wd) {
    IrqGuard guard;
    if (!inst_valid(fd)) {
        return -WENKERNEL_EBADF;
    }
    if (wd <= 0) {
        return -WENKERNEL_EINVAL;
    }
    InInst* inst = &g_insts[fd];
    for (int w = 0; w < kInotifyMaxWatches; w++) {
        if (!inst->watches[w].used || inst->watches[w].wd != wd) {
            continue;
        }
        drop_watch(inst, w);
        queue_push(inst, wd, kInIgnored, 0, nullptr);
        return 0;
    }
    return -WENKERNEL_EINVAL;
}

bool inotify_inst_readable(int slot) {
    if (slot < 0 || slot >= kInotifyMaxInstances) {
        return false;
    }
    IrqGuard guard;
    if (!g_insts[slot].used) {
        return false;
    }
    return g_insts[slot].overflowed || g_insts[slot].head != g_insts[slot].tail;
}

int64_t inotify_inst_read(int slot, void* buf, uint64_t len) {
    if (buf == nullptr) {
        return -WENKERNEL_EFAULT;
    }
    if (slot < 0 || slot >= kInotifyMaxInstances) {
        return -WENKERNEL_EBADF;
    }
    IrqGuard guard;
    InInst* inst = &g_insts[slot];
    if (!inst->used) {
        return -WENKERNEL_EBADF;
    }
    if (inst->overflowed) {
        if (len < kInotifyEventHeader) {
            return -WENKERNEL_EINVAL;
        }
        unsigned char* out = static_cast<unsigned char*>(buf);
        int32_t wd = -1;
        uint32_t mask = kInQOverflow;
        uint32_t cookie = 0;
        uint32_t name_len = 0;
        for (int i = 0; i < 4; i++) {
            out[i] = static_cast<unsigned char>((wd >> (i * 8)) & 0xFF);
            out[4 + i] = static_cast<unsigned char>((mask >> (i * 8)) & 0xFF);
            out[8 + i] = static_cast<unsigned char>((cookie >> (i * 8)) & 0xFF);
            out[12 + i] = static_cast<unsigned char>((name_len >> (i * 8)) & 0xFF);
        }
        inst->overflowed = false;
        return kInotifyEventHeader;
    }
    if (inst->head == inst->tail) {
        return -WENKERNEL_EAGAIN;
    }
    const InEvent* ev = &inst->queue[inst->head];
    uint32_t span = name_span(ev->name);
    uint64_t total = static_cast<uint64_t>(kInotifyEventHeader) + span;
    if (len < total) {
        return -WENKERNEL_EINVAL;
    }
    unsigned char* out = static_cast<unsigned char*>(buf);
    int32_t wd = ev->wd;
    uint32_t mask = ev->mask;
    uint32_t cookie = ev->cookie;
    for (int i = 0; i < 4; i++) {
        out[i] = static_cast<unsigned char>((wd >> (i * 8)) & 0xFF);
        out[4 + i] = static_cast<unsigned char>((mask >> (i * 8)) & 0xFF);
        out[8 + i] = static_cast<unsigned char>((cookie >> (i * 8)) & 0xFF);
        out[12 + i] = static_cast<unsigned char>((span >> (i * 8)) & 0xFF);
    }
    unsigned char* name_out = out + kInotifyEventHeader;
    for (uint32_t i = 0; i < span; i++) {
        name_out[i] = (i < static_cast<uint32_t>(kInotifyNameMax))
                          ? static_cast<unsigned char>(ev->name[i])
                          : 0u;
    }
    inst->head = (inst->head + 1) % kInotifyQueueEvents;
    return static_cast<int64_t>(total);
}

void inotify_inst_release(int slot) {
    if (slot < 0 || slot >= kInotifyMaxInstances) {
        return;
    }
    IrqGuard guard;
    InInst* inst = &g_insts[slot];
    bool was_used = inst->used;
    for (int w = 0; w < kInotifyMaxWatches; w++) {
        drop_watch(inst, w);
    }
    inst->head = 0;
    inst->tail = 0;
    inst->overflowed = false;
    inst->used = false;
    if (was_used && g_active_instances > 0) {
        g_active_instances--;
    }
}

uint32_t inotify_cookie_next() {
    /* 只有改名会用到 cookie；单调递增且跳过 0 即可与 Linux 的行为对上。 */
    static uint32_t s_cookie = 0;
    IrqGuard guard;
    if (++s_cookie == 0) {
        s_cookie = 1;
    }
    return s_cookie;
}

void inotify_notify_ino(const void* sb, uint64_t ino, uint32_t mask,
                        const char* name, uint32_t cookie) {
    uint32_t want = (mask & kInAllEvents);
    if (sb == nullptr || ino == 0 || want == 0 || g_active_instances == 0) {
        return;
    }
    IrqGuard guard;
    for (int i = 0; i < kInotifyMaxInstances; i++) {
        InInst* inst = &g_insts[i];
        if (!inst->used) {
            continue;
        }
        for (int w = 0; w < kInotifyMaxWatches; w++) {
            InWatch* watch = &inst->watches[w];
            if (!watch->used || watch->ino != ino || watch->sb != sb) {
                continue;
            }
            uint32_t delivered = want & watch->mask;
            if (delivered == 0) {
                continue;
            }
            queue_push(inst, watch->wd, delivered, cookie, name);
            if ((watch->mask & kInOneShot) != 0) {
                int wd = watch->wd;
                drop_watch(inst, w);
                queue_push(inst, wd, kInIgnored, 0, nullptr);
            }
        }
    }
}

void inotify_notify_path(const char* path, uint32_t self_mask, uint32_t dir_mask,
                         const char* child, uint32_t cookie) {
    if (path == nullptr || (self_mask == 0 && dir_mask == 0) ||
        g_active_instances == 0) {
        return;
    }
    if (self_mask != 0) {
        Inode in{};
        if (vfs_resolve(path, &in) == 0) {
            uint32_t m = self_mask;
            if (in.type == WENKERNEL_NODE_DIR) {
                m |= kInIsDir;
            }
            inotify_notify_ino(in.sb, in.ino, m, nullptr, cookie);
        }
    }
    if (dir_mask != 0) {
        /* 调用方传的是「父目录路径 + 子项名」这一对：create/mkdir/unlink/rmdir/
         * rename 都在 kernel/fs/vfs.cpp 里先算好 pdir 再传进来（见 vfs.cpp:1420、
         * vfs.cpp:3312、vfs.cpp:3476）。所以 dir_mask 直接投给 path 本身的 watch。
         * 旧实现把 path 当成子项的完整路径再做一次 split_parent，事件因此投给了
         * 祖父目录——根目录（"/"）上的 watch 永远收不到直属子项的 IN_CREATE，
         * [inotify] 自测卡在 step 4 就是这个原因。 */
        Inode din{};
        if (vfs_resolve(path, &din) == 0 && din.type == WENKERNEL_NODE_DIR) {
            uint32_t m = dir_mask;
            /* 子项是目录时带上 IN_ISDIR：以目标节点类型为准（删除/改名后目标
             * 可能已不在，此时不追究，缺位按 Linux 的「不投 ISDIR」处理）。 */
            const char* nm = child != nullptr && child[0] != 0 ? child : nullptr;
            if (nm != nullptr) {
                char full[256];
                uint64_t n = 0;
                const uint64_t cap = sizeof(full);
                for (uint64_t i = 0; path[i] != 0 && n + 2 < cap; i++) {
                    full[n++] = path[i];
                }
                if (n > 0 && full[n - 1] != '/') {
                    full[n++] = '/';
                }
                for (uint64_t i = 0; nm[i] != 0 && n + 1 < cap; i++) {
                    full[n++] = nm[i];
                }
                full[n] = 0;
                Inode self{};
                if (vfs_resolve(full, &self) == 0 && self.type == WENKERNEL_NODE_DIR) {
                    m |= kInIsDir;
                }
            }
            inotify_notify_ino(din.sb, din.ino, m, nm, cookie);
        }
    }
}

/* ---- 自测（[inotify] self-test）----
 * 内核上下文里跑一遍：建实例 → 在根上挂 watch → 造文件触发 IN_CREATE →
 * 读事件 → unlink 触发父目录 IN_DELETE → 读事件 → rm_watch 换 IN_IGNORED。
 * 不依赖用户 mm（不涉及 fd 表，直接用实例槽号），因此能在启动链里跑。 */

namespace {

bool name_is(const char* a, const char* b) {
    if (a == nullptr || b == nullptr) {
        return false;
    }
    while (*a != 0 && *b != 0) {
        if (*a != *b) {
            return false;
        }
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

uint32_t event_mask(const unsigned char* ev) {
    return static_cast<uint32_t>(ev[4]) | (static_cast<uint32_t>(ev[5]) << 8) |
           (static_cast<uint32_t>(ev[6]) << 16) |
           (static_cast<uint32_t>(ev[7]) << 24);
}

/* 读一条事件，校验掩码位与（可选）事件名。 */
#if WENKERNEL_SELFTEST
bool expect_event(int slot, uint32_t want, const char* want_name) {
    unsigned char ev[128];
    for (int i = 0; i < 128; i++) {
        ev[i] = 0;
    }
    const int64_t n = inotify_inst_read(slot, ev, sizeof(ev));
    if (n < static_cast<int64_t>(kInotifyEventHeader)) {
        KERR("inotify", "selftest: no event queued (want mask=0x%x name=%s)",
             static_cast<unsigned>(want), want_name != nullptr ? want_name : "-");
        return false;
    }
    if ((event_mask(ev) & want) != want) {
        KERR("inotify", "selftest: mask mismatch want=0x%x got=0x%x",
             static_cast<unsigned>(want), static_cast<unsigned>(event_mask(ev)));
        return false;
    }
    if (want_name != nullptr &&
        !name_is(reinterpret_cast<const char*>(ev + kInotifyEventHeader),
                 want_name)) {
        KERR("inotify", "selftest: name mismatch want=%s got=%s", want_name,
             reinterpret_cast<const char*>(ev + kInotifyEventHeader));
        return false;
    }
    return true;
}
#endif /* WENKERNEL_SELFTEST */

}  // namespace

#if WENKERNEL_SELFTEST
bool inotify_selftest() {
    int slot = -1;
    int wd = 0;
    int step = 1;
    bool ok = false;
    const uint32_t mask = kInCreate | kInDelete | kInModify | kInDeleteSelf;
    const char* const kPath = "/.wenkernel-inotify-selftest";
    const char* const kName = ".wenkernel-inotify-selftest";
    /* 每一步编号，失败时打印停在哪一步：启动链里没有交互，只能靠日志。 */
    do {
        if (inotify_inst_create(0, &slot) != 0 || slot < 0) break;
        step = 2;
        if (inotify_inst_add_watch(slot, "/", mask, &wd) != 0 || wd < 1) break;
        step = 3;
        const int cr = vfs_create(kPath, WENKERNEL_NODE_FILE);
        if (cr != 0) {
            KERR("inotify", "selftest: vfs_create(%s) -> %d", kPath, cr);
            break;
        }
        step = 4;
        if (!expect_event(slot, kInCreate, kName)) break;
        step = 5;
        const int un = vfs_unlink(kPath);
        if (un != 0) {
            KERR("inotify", "selftest: vfs_unlink(%s) -> %d", kPath, un);
            break;
        }
        step = 6;
        if (!expect_event(slot, kInDelete, kName)) break;
        step = 7;
        if (inotify_inst_rm_watch(slot, wd) != 0) break;
        step = 8;
        if (!expect_event(slot, kInIgnored, nullptr)) break;
        ok = true;
    } while (false);
    if (!ok) {
        KERR("inotify", "selftest failed at step %d (slot=%d wd=%d)", step, slot, wd);
    }
    if (slot >= 0) {
        inotify_inst_release(slot);
    }
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

}  // namespace wenkernel::vfs

