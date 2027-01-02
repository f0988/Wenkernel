/* SPDX-License-Identifier: GPL-3.0-or-later */


#include "config/build.h"
#include "kernel/fs/filelock.h"

#include "kernel/sched/signal.h"
#include "kernel/sched/task.h"
#include "kernel/sched/wait_queue.h"

namespace wenkernel::vfs {

namespace {

constexpr int kMaxLocks = 128;

/* 两个族互不阻塞（Linux 语义）：fcntl 记录锁与 flock 是两套独立的锁。 */
constexpr uint8_t kFamilyFcntl = 0;
constexpr uint8_t kFamilyFlock = 1;

/* 属主类别：线程组（传统记录锁）与打开文件描述（OFD 锁、flock）。 */
constexpr uint8_t kOwnerTgid = 0;
constexpr uint8_t kOwnerOfd = 1;

struct FileLock {
    bool used;
    uint8_t family;
    uint8_t owner_kind;
    uint8_t type;      /* WENKERNEL_F_RDLCK / WENKERNEL_F_WRLCK */
    uint32_t pid;      /* 加锁者 pid，GETLK 报告用；OFD 锁按 Linux 惯例报 -1 */
    uint64_t owner;    /* tgid 或 打开文件描述 token */
    wenkernel_vfs_superblock* sb;
    uint64_t ino;
    uint64_t start;
    uint64_t end;      /* 半开区间上界 */
};

FileLock g_locks[kMaxLocks];
sched::WaitQueue g_sleepers;

/* 关中断并返回进入前的标志位。必须用 save/restore 而不是盲目的 cli/sti：
 * 本文件的入口会被 vfs_close、task_exit_code 这类「可能已在关中断上下文里」
 * 的路径调用，盲目 sti 会提前放开中断。 */
inline unsigned long long irq_save() {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags));
    __asm__ volatile("cli" ::: "memory");
    return flags;
}

inline void irq_restore(unsigned long long flags) {
    if (flags & (1ULL << 9)) __asm__ volatile("sti" ::: "memory");
}

inline bool overlaps(uint64_t a_start, uint64_t a_end, uint64_t b_start, uint64_t b_end) {
    return a_start < b_end && b_start < a_end;
}

inline bool same_identity(const FileLock& l, wenkernel_vfs_superblock* sb, uint64_t ino,
                          uint8_t family, uint8_t owner_kind, uint64_t owner) {
    return l.sb == sb && l.ino == ino && l.family == family &&
           l.owner_kind == owner_kind && l.owner == owner;
}

FileLock* alloc_locked() {
    for (int i = 0; i < kMaxLocks; ++i) {
        if (!g_locks[i].used) return &g_locks[i];
    }
    return nullptr;
}

/* 释放者改动锁表后统一唤醒：等待者醒来自己复查冲突。 */
inline void wake_all_locked() { sched::wait_queue_wake_all(&g_sleepers); }

/* 相邻（或重叠）的同身份同类型条目合并，保持锁表紧凑。调用方持锁表。 */
void coalesce_locked() {
    for (;;) {
        bool merged = false;
        for (int i = 0; i < kMaxLocks && !merged; ++i) {
            if (!g_locks[i].used) continue;
            for (int j = 0; j < kMaxLocks; ++j) {
                if (i == j || !g_locks[j].used) continue;
                FileLock& a = g_locks[i];
                FileLock& b = g_locks[j];
                if (!same_identity(a, b.sb, b.ino, b.family, b.owner_kind, b.owner)) continue;
                if (a.type != b.type) continue;
                /* 相接或重叠才合并；合并后 i 吸收 j。 */
                if (!overlaps(a.start, a.end, b.start, b.end) && a.end != b.start &&
                    b.end != a.start) {
                    continue;
                }
                if (b.start < a.start) a.start = b.start;
                if (b.end > a.end) a.end = b.end;
                b.used = false;
                merged = true;
                break;
            }
        }
        if (!merged) return;
    }
}

/* 撤销某属主在 [start, end) 上的锁（含拆分）。调用方持锁表。
 * 返回 0 或 -WENKERNEL_ENOLCK（中间挖洞时没有空槽放右半）。 */
int clear_owner_range_locked(wenkernel_vfs_superblock* sb, uint64_t ino, uint8_t family,
                             uint8_t owner_kind, uint64_t owner, uint64_t start,
                             uint64_t end) {
    int rc = 0;
    for (int i = 0; i < kMaxLocks; ++i) {
        FileLock& l = g_locks[i];
        if (!l.used) continue;
        if (!same_identity(l, sb, ino, family, owner_kind, owner)) continue;
        if (!overlaps(l.start, l.end, start, end)) continue;
        if (l.start >= start && l.end <= end) {
            l.used = false;             /* 完全覆盖 */
            continue;
        }
        if (l.start < start && l.end > end) {
            /* 中间挖洞：左半留在原条目，右半另立一条。 */
            FileLock* right = alloc_locked();
            if (right == nullptr) {
                rc = -WENKERNEL_ENOLCK;
                continue;
            }
            *right = l;
            right->start = end;
            l.end = start;
            if (right->start >= right->end) right->used = false;
            continue;
        }
        if (l.start < start) {
            l.end = start;              /* 截掉右半边 */
        } else {
            l.start = end;              /* 截掉左半边 */
        }
        if (l.start >= l.end) l.used = false;
    }
    return rc;
}

/* 插入一条锁（能并进已有条目就并入）。调用方持锁表。 */
int insert_lock_locked(const FileLock& nl) {
    for (int i = 0; i < kMaxLocks; ++i) {
        FileLock& l = g_locks[i];
        if (!l.used) continue;
        if (!same_identity(l, nl.sb, nl.ino, nl.family, nl.owner_kind, nl.owner)) continue;
        if (l.type != nl.type) continue;
        if (l.end == nl.start || overlaps(l.start, l.end, nl.start, nl.end)) {
            if (nl.start < l.start) l.start = nl.start;
            if (nl.end > l.end) l.end = nl.end;
            coalesce_locked();
            return 0;
        }
        if (nl.end == l.start) {
            l.start = nl.start;
            coalesce_locked();
            return 0;
        }
    }
    FileLock* slot = alloc_locked();
    if (slot == nullptr) return -WENKERNEL_ENOLCK;
    *slot = nl;
    slot->used = true;
    coalesce_locked();
    return 0;
}

/* 是否存在与请求冲突的锁（别的属主、同族、同 inode、区间重叠、至少一方写锁）。 */
const FileLock* find_conflict_locked(wenkernel_vfs_superblock* sb, uint64_t ino, uint8_t family,
                                     uint8_t owner_kind, uint64_t owner, uint8_t type,
                                     uint64_t start, uint64_t end) {
    for (int i = 0; i < kMaxLocks; ++i) {
        const FileLock& l = g_locks[i];
        if (!l.used) continue;
        if (l.sb != sb || l.ino != ino || l.family != family) continue;
        if (l.owner_kind == owner_kind && l.owner == owner) continue;
        if (!overlaps(l.start, l.end, start, end)) continue;
        if (type == WENKERNEL_F_RDLCK && l.type == WENKERNEL_F_RDLCK) continue;
        return &l;
    }
    return nullptr;
}

/* 单次尝试：不阻塞。返回 0 / -EAGAIN / -ENOLCK。调用方持锁表。 */
int try_set_locked(wenkernel_vfs_superblock* sb, uint64_t ino, uint8_t family,
                   uint8_t owner_kind, uint64_t owner, uint32_t pid, uint8_t type,
                   uint64_t start, uint64_t end) {
    if (type == WENKERNEL_F_UNLCK) {
        return clear_owner_range_locked(sb, ino, family, owner_kind, owner, start, end);
    }
    if (find_conflict_locked(sb, ino, family, owner_kind, owner, type, start, end) != nullptr) {
        return -WENKERNEL_EAGAIN;
    }
    /* 自己已有的锁先按新区间裁掉重叠部分，再插入——padding 与类型转换都靠这一步。 */
    const int rc = clear_owner_range_locked(sb, ino, family, owner_kind, owner, start, end);
    if (rc != 0) return rc;
    FileLock nl{};
    nl.used = true;
    nl.family = family;
    nl.owner_kind = owner_kind;
    nl.type = type;
    nl.pid = pid;
    nl.owner = owner;
    nl.sb = sb;
    nl.ino = ino;
    nl.start = start;
    nl.end = end;
    return insert_lock_locked(nl);
}

/* 等待-复查循环。返回 0 或负 errno；wait == false 时只尝试一次。 */
int set_with_wait(wenkernel_vfs_superblock* sb, uint64_t ino, uint8_t family,
                  uint8_t owner_kind, uint64_t owner, uint32_t pid, uint8_t type,
                  uint64_t start, uint64_t end, bool wait) {
    /* 中断状态在入口保存一次，所有返回路径都恢复到调用者的原状：睡眠返回时
     * RFLAGS 是 schedule() 之前保存的那个值（IF=0），不能拿它当「调用者状态」。 */
    const unsigned long long saved = irq_save();
    for (;;) {
        int rc = try_set_locked(sb, ino, family, owner_kind, owner, pid, type, start, end);
        if (rc != -WENKERNEL_EAGAIN || !wait) {
            if (rc == 0) wake_all_locked();
            irq_restore(saved);
            return rc;
        }
        sched::Task* t = sched::current();
        if (t == nullptr || t->is_idle) {
            /* 内核上下文：没有别的上下文能放锁，死等会把启动自测挂在这里。 */
            irq_restore(saved);
            return rc;
        }
        if (sched::signal_deliverable(t)) {
            irq_restore(saved);
            return -WENKERNEL_EINTR;
        }
        t->sig_woken = false;
        if (!sched::wait_queue_sleep_locked(&g_sleepers)) {
            irq_restore(saved);
            return -WENKERNEL_EINTR;
        }
        if (t->sig_woken) {
            t->sig_woken = false;
            irq_restore(saved);
            return -WENKERNEL_EINTR;
        }
    }
}

} // namespace

int filelock_setlk(wenkernel_vfs_superblock* sb, uint64_t ino, const LockOwner& owner,
                   uint8_t type, uint64_t start, uint64_t end, bool wait) {
    if (sb == nullptr) return -WENKERNEL_EBADF;
    if (type != WENKERNEL_F_RDLCK && type != WENKERNEL_F_WRLCK && type != WENKERNEL_F_UNLCK) {
        return -WENKERNEL_EINVAL;
    }
    if (start >= end) return -WENKERNEL_EINVAL;
    const uint8_t owner_kind = owner.ofd != 0 ? kOwnerOfd : kOwnerTgid;
    const uint64_t own = owner.ofd != 0 ? owner.ofd : owner.tgid;
    return set_with_wait(sb, ino, kFamilyFcntl, owner_kind, own, owner.pid, type, start, end,
                         wait);
}

int filelock_getlk(wenkernel_vfs_superblock* sb, uint64_t ino, const LockOwner& owner,
                   uint8_t type, uint64_t start, uint64_t end, uint8_t* out_type,
                   uint64_t* out_start, uint64_t* out_end, int32_t* out_pid) {
    if (sb == nullptr) return -WENKERNEL_EBADF;
    if (type != WENKERNEL_F_RDLCK && type != WENKERNEL_F_WRLCK) {
        /* Linux 允许 F_UNLCK 作为查询类型，语义同读锁（只找冲突）。 */
        if (type != WENKERNEL_F_UNLCK) return -WENKERNEL_EINVAL;
        type = WENKERNEL_F_RDLCK;
    }
    if (start >= end) return -WENKERNEL_EINVAL;
    const uint8_t owner_kind = owner.ofd != 0 ? kOwnerOfd : kOwnerTgid;
    const uint64_t own = owner.ofd != 0 ? owner.ofd : owner.tgid;

    const unsigned long long saved = irq_save();
    const FileLock* hit =
        find_conflict_locked(sb, ino, kFamilyFcntl, owner_kind, own, type, start, end);
    if (hit == nullptr) {
        if (out_type) *out_type = WENKERNEL_F_UNLCK;
        if (out_start) *out_start = 0;
        if (out_end) *out_end = 0;
        if (out_pid) *out_pid = 0;
        irq_restore(saved);
        return 0;
    }
    if (out_type) *out_type = hit->type;
    if (out_start) *out_start = hit->start;
    if (out_end) *out_end = hit->end;
    /* Linux：OFD 锁的 l_pid 恒为 -1（属主不是进程）。 */
    if (out_pid) *out_pid = hit->owner_kind == kOwnerOfd ? -1 : static_cast<int32_t>(hit->pid);
    irq_restore(saved);
    return 0;
}

int filelock_flock(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t ofd, uint32_t pid,
                   uint8_t type, bool wait) {
    if (sb == nullptr) return -WENKERNEL_EBADF;
    if (ofd == 0) return -WENKERNEL_EINVAL;
    if (type != WENKERNEL_F_RDLCK && type != WENKERNEL_F_WRLCK && type != WENKERNEL_F_UNLCK) {
        return -WENKERNEL_EINVAL;
    }
    return set_with_wait(sb, ino, kFamilyFlock, kOwnerOfd, ofd, pid, type, 0, kLockEndInfinity,
                         wait);
}

void filelock_file_closing(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t ofd,
                           uint64_t tgid) {
    const unsigned long long saved = irq_save();
    bool changed = false;
    for (int i = 0; i < kMaxLocks; ++i) {
        FileLock& l = g_locks[i];
        if (!l.used) continue;
        if (l.sb != sb || l.ino != ino) continue;
        /* 打开文件描述级：flock 与 OFD 记录锁（属主都是 token）。 */
        if (l.owner_kind == kOwnerOfd && l.owner == ofd) {
            l.used = false;
            changed = true;
            continue;
        }
        /* 进程级：close 任一 fd 释放该线程组在此文件上的全部传统记录锁。 */
        if (l.owner_kind == kOwnerTgid && tgid != 0 && l.owner == tgid) {
            l.used = false;
            changed = true;
        }
    }
    if (changed) wake_all_locked();
    irq_restore(saved);
}

void filelock_posix_close(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t tgid) {
    if (tgid == 0) return;
    const unsigned long long saved = irq_save();
    bool changed = false;
    for (int i = 0; i < kMaxLocks; ++i) {
        FileLock& l = g_locks[i];
        if (!l.used) continue;
        if (l.sb != sb || l.ino != ino) continue;
        if (l.owner_kind != kOwnerTgid || l.owner != tgid) continue;
        l.used = false;
        changed = true;
    }
    if (changed) wake_all_locked();
    irq_restore(saved);
}

void filelock_task_exit(uint64_t tgid) {
    if (tgid == 0) return;
    const unsigned long long saved = irq_save();
    bool changed = false;
    for (int i = 0; i < kMaxLocks; ++i) {
        FileLock& l = g_locks[i];
        if (!l.used) continue;
        if (l.owner_kind != kOwnerTgid || l.owner != tgid) continue;
        l.used = false;
        changed = true;
    }
    if (changed) wake_all_locked();
    irq_restore(saved);
}

uint64_t filelock_current_tgid() {
    sched::Task* t = sched::current();
    if (t == nullptr) return 0;
    sched::Task* leader = sched::task_group_leader(t);
    return leader != nullptr ? leader->pid : t->pid;
}

uint32_t filelock_current_pid() {
    sched::Task* t = sched::current();
    return t != nullptr ? static_cast<uint32_t>(t->pid) : 0;
}

int filelock_count() {
    int n = 0;
    for (int i = 0; i < kMaxLocks; ++i) {
        if (g_locks[i].used) ++n;
    }
    return n;
}

int filelock_snapshot(unsigned int index, unsigned int* out_family,
                      unsigned int* out_owner_kind, unsigned int* out_type,
                      int* out_pid, unsigned long long* out_ino,
                      unsigned long long* out_start, unsigned long long* out_end) {
    const unsigned long long saved = irq_save();
    int n = 0;
    int ret = 0;
    for (int i = 0; i < kMaxLocks; ++i) {
        const FileLock& l = g_locks[i];
        if (!l.used) continue;
        if (n == (int)index) {
            if (out_family) *out_family = l.family;
            if (out_owner_kind) *out_owner_kind = l.owner_kind;
            if (out_type) *out_type = l.type;
            if (out_pid) *out_pid = (int)l.pid;
            if (out_ino) *out_ino = l.ino;
            if (out_start) *out_start = l.start;
            if (out_end) *out_end = l.end;
            ret = 1;
            break;
        }
        ++n;
    }
    irq_restore(saved);
    return ret;
}

/* ---- 启动自测 ----
 * 全部走核心 API（直接给 sb/ino/属主），不依赖真实挂载与 fd 表：这样自测
 * 可以在任何阶段跑，也不会污染用户的 fd 空间。使用独立的假超级块，避免与
 * 真实文件系统的 (sb, ino) 撞车。失败返回步号，便于串口日志定位。 */
#if WENKERNEL_SELFTEST
int filelock_selftest() {
    static wenkernel_vfs_superblock g_test_sb{};
    wenkernel_vfs_superblock* const sb = &g_test_sb;
    constexpr uint64_t kIno = 0x1A2B3Cull;

    LockOwner a{};
    a.tgid = 0x51A1;
    a.pid = 0x101;
    LockOwner b{};
    b.tgid = 0x51A2;
    b.pid = 0x102;
    LockOwner ofd_a{};
    ofd_a.ofd = 0x7F01;
    ofd_a.tgid = 0x51A1;
    ofd_a.pid = 0x101;
    LockOwner ofd_b{};
    ofd_b.ofd = 0x7F02;
    ofd_b.tgid = 0x51A2;
    ofd_b.pid = 0x102;

    /* 1：同一属主重复加写锁不冲突。 */
    if (filelock_setlk(sb, kIno, a, WENKERNEL_F_WRLCK, 0, 10, false) != 0) return 1;
    if (filelock_setlk(sb, kIno, a, WENKERNEL_F_WRLCK, 0, 10, false) != 0) return 2;

    /* 3：别的属主加写锁被拒（-EAGAIN）。 */
    if (filelock_setlk(sb, kIno, b, WENKERNEL_F_WRLCK, 0, 10, false) != -WENKERNEL_EAGAIN) {
        return 3;
    }
    /* 4：区间不重叠则放行。 */
    if (filelock_setlk(sb, kIno, b, WENKERNEL_F_WRLCK, 10, 20, false) != 0) return 4;

    /* 5：GETLK 报告冲突方的区间与 pid。 */
    {
        uint8_t t = 0xFF;
        uint64_t s = 0, e = 0;
        int32_t pid = 0;
        if (filelock_getlk(sb, kIno, b, WENKERNEL_F_WRLCK, 5, 6, &t, &s, &e, &pid) != 0) {
            return 5;
        }
        if (t != WENKERNEL_F_WRLCK || s != 0 || e != 10 || pid != 0x101) return 6;
        /* 自己持有的区间查不到冲突。 */
        if (filelock_getlk(sb, kIno, b, WENKERNEL_F_WRLCK, 12, 14, &t, &s, &e, &pid) != 0) {
            return 7;
        }
        if (t != WENKERNEL_F_UNLCK) return 8;
    }

    /* 9：中间解锁把一条锁拆成两段（b 的 [10,20) 挖掉 [12,14)）。 */
    if (filelock_setlk(sb, kIno, b, WENKERNEL_F_UNLCK, 12, 14, false) != 0) return 9;
    {
        uint8_t t = 0xFF;
        uint64_t s = 0, e = 0;
        int32_t pid = 0;
        /* a 在 [12,14) 现在可以拿到锁；[10,12) 仍被 b 占着（用 a 的身份查，
         * GETLK 不报告查询者自己持有的锁）。 */
        if (filelock_setlk(sb, kIno, a, WENKERNEL_F_WRLCK, 13, 14, false) != 0) return 10;
        if (filelock_getlk(sb, kIno, a, WENKERNEL_F_WRLCK, 10, 11, &t, &s, &e, &pid) != 0) {
            return 11;
        }
        if (t != WENKERNEL_F_WRLCK || s != 10 || e != 12) return 12;
    }

    /* 13：flock 独占互斥；14：解锁后可被另一个打开文件描述拿走。 */
    if (filelock_flock(sb, kIno, ofd_a.ofd, ofd_a.pid, WENKERNEL_F_WRLCK, false) != 0) return 13;
    if (filelock_flock(sb, kIno, ofd_b.ofd, ofd_b.pid, WENKERNEL_F_WRLCK, false) !=
        -WENKERNEL_EAGAIN) {
        return 14;
    }
    if (filelock_flock(sb, kIno, ofd_a.ofd, ofd_a.pid, WENKERNEL_F_UNLCK, false) != 0) return 15;
    if (filelock_flock(sb, kIno, ofd_b.ofd, ofd_b.pid, WENKERNEL_F_WRLCK, false) != 0) return 16;

    /* 17：两个共享锁共存；18：此时独占被拒。 */
    if (filelock_flock(sb, kIno, ofd_b.ofd, ofd_b.pid, WENKERNEL_F_RDLCK, false) != 0) return 17;
    if (filelock_flock(sb, kIno, ofd_a.ofd, ofd_a.pid, WENKERNEL_F_RDLCK, false) != 0) return 18;
    if (filelock_flock(sb, kIno, ofd_b.ofd, ofd_b.pid, WENKERNEL_F_WRLCK, false) !=
        -WENKERNEL_EAGAIN) {
        return 19;
    }

    /* 20：族间隔离——flock 不会被 fcntl 记录锁挡住（a 持有 [0,10) 写锁）。 */
    if (filelock_flock(sb, kIno, ofd_a.ofd, ofd_a.pid, WENKERNEL_F_UNLCK, false) != 0) return 20;
    if (filelock_flock(sb, kIno, ofd_b.ofd, ofd_b.pid, WENKERNEL_F_UNLCK, false) != 0) return 21;
    if (filelock_flock(sb, kIno, ofd_b.ofd, ofd_b.pid, WENKERNEL_F_WRLCK, false) != 0) return 22;

    /* 23/24：关闭打开文件描述释放 OFD 侧的 flock 与（同进程的）传统记录锁。 */
    filelock_file_closing(sb, kIno, ofd_b.ofd, ofd_b.tgid);
    if (filelock_flock(sb, kIno, ofd_a.ofd, ofd_a.pid, WENKERNEL_F_WRLCK, false) != 0) return 23;
    if (filelock_flock(sb, kIno, ofd_a.ofd, ofd_a.pid, WENKERNEL_F_UNLCK, false) != 0) return 24;
    {
        uint8_t t = 0xFF;
        uint64_t s = 0, e = 0;
        int32_t pid = 0;
        /* b 的记录锁应已随 close 释放：a 现在能拿到 [10,20) 的写锁。 */
        if (filelock_getlk(sb, kIno, a, WENKERNEL_F_WRLCK, 10, 20, &t, &s, &e, &pid) != 0) {
            return 25;
        }
        if (t != WENKERNEL_F_UNLCK) return 26;
    }

    /* 27：进程退出兜底清掉该 tgid 的全部记录锁。 */
    filelock_task_exit(a.tgid);
    {
        uint8_t t = 0xFF;
        uint64_t s = 0, e = 0;
        int32_t pid = 0;
        if (filelock_getlk(sb, kIno, b, WENKERNEL_F_WRLCK, 0, 20, &t, &s, &e, &pid) != 0) {
            return 27;
        }
        if (t != WENKERNEL_F_UNLCK) return 28;
    }
    if (filelock_count() != 0) return 29;

    /* 30..：逐 fd 关闭（close(2)）只清记录锁，不影响该描述上的 flock/OFD 锁。 */
    if (filelock_setlk(sb, kIno, a, WENKERNEL_F_WRLCK, 0, 4, false) != 0) return 30;
    if (filelock_flock(sb, kIno, ofd_a.ofd, ofd_a.pid, WENKERNEL_F_WRLCK, false) != 0) return 31;
    filelock_posix_close(sb, kIno, a.tgid);
    {
        uint8_t t = 0xFF;
        uint64_t s = 0, e = 0;
        int32_t pid = 0;
        /* 记录锁已随 close 释放。 */
        if (filelock_getlk(sb, kIno, b, WENKERNEL_F_WRLCK, 0, 4, &t, &s, &e, &pid) != 0) {
            return 32;
        }
        if (t != WENKERNEL_F_UNLCK) return 33;
    }
    /* 但 flock 还在（属主是打开文件描述，不是进程）。 */
    if (filelock_flock(sb, kIno, ofd_b.ofd, ofd_b.pid, WENKERNEL_F_WRLCK, false) !=
        -WENKERNEL_EAGAIN) {
        return 34;
    }
    if (filelock_flock(sb, kIno, ofd_a.ofd, ofd_a.pid, WENKERNEL_F_UNLCK, false) != 0) return 35;
    if (filelock_flock(sb, kIno, ofd_b.ofd, ofd_b.pid, WENKERNEL_F_WRLCK, false) != 0) return 36;
    if (filelock_flock(sb, kIno, ofd_b.ofd, ofd_b.pid, WENKERNEL_F_UNLCK, false) != 0) return 37;
    if (filelock_count() != 0) return 38;
    return 0;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::vfs

/* ---- C 桥（供 Rust syscall 侧与 kernel/sched/task.cpp 调用） ---- */

extern "C" void wenkernel_filelock_task_exit(long long tgid) {
    wenkernel::vfs::filelock_task_exit((uint64_t)tgid);
}

extern "C" long long wenkernel_filelock_current_tgid(void) {
    return (long long)wenkernel::vfs::filelock_current_tgid();
}

#if WENKERNEL_SELFTEST
extern "C" int wenkernel_filelock_selftest(void) {
    return wenkernel::vfs::filelock_selftest();
}
#endif /* WENKERNEL_SELFTEST */

extern "C" int wenkernel_filelock_count(void) {
    return wenkernel::vfs::filelock_count();
}

extern "C" int wenkernel_filelock_snapshot(unsigned int index, unsigned int* out_family,
                                            unsigned int* out_owner_kind, unsigned int* out_type,
                                            int* out_pid, unsigned long long* out_ino,
                                            unsigned long long* out_start,
                                            unsigned long long* out_end) {
    return wenkernel::vfs::filelock_snapshot(index, out_family, out_owner_kind, out_type,
                                             out_pid, out_ino, out_start, out_end);
}
