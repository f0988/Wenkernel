/* SPDX-License-Identifier: GPL-3.0-or-later */
/* M15：System V IPC 实现（信号量 / 消息队列 / 共享内存）。
 *
 * 设计要点（为什么这么写）：
 *
 * 1) 共享内存不能用「mmap 一个 tmpfs 文件」实现：本内核的 mmap 对文件映射
 *    是逐页 vfs_read 拷贝，没有页缓存，两个进程映射同一个文件拿到的是两份
 *    私有副本，写不可见——那正是 shm 要提供的语义。所以段对象自己持有物理
 *    页数组，映射时把这些页以 PTE_SHARED 别名进用户地址空间（见
 *    arch/x86_64/mm/uspace.cpp::wenkernel_uspace_map_shared）。页的归属因此
 *    只有段对象：fork 复制页表时别名同一页，unmap/进程退出只拆 PTE，
 *    swap 拒绝换出（kernel/mm/swap.cpp::evictable）。
 *
 * 2) 阻塞语义统一为「C 层单次尝试 + -EAGAIN，Rust 层轮转重试」：内核在这里
 *    绝不睡眠（没有等待队列归属），与 socket 的 recv_wait_poll 是同一套。
 *    因此 IPC_NOWAIT 的调用方拿到 -EAGAIN 就是最终结果，阻塞调用方由
 *    syscall 层循环到能推进或收到信号为止。
 *
 * 3) 全局一把锁（cli + test-and-set）：所有操作都很短（拷一页、改数组），
 *    但 shmat 会调进 uspace 映射与 PMM 分配。锁序只有 IPC→PMM/页表，没有
 *    任何反向路径，因此不会死锁。
 */

#include "kernel/ipc/sysvipc.h"

#include "arch/x86_64/mm/pagetable.h"
#include "arch/x86_64/mm/uspace.h"
#include "kernel/fs/vfs.h"
#include "kernel/lib/klog.h"
#include "kernel/lib/kmalloc.h"
#include "kernel/mm/pmm.h"
#include "kernel/sched/sched.h"
#include "kernel/sched/task.h"
#include "kernel/security/caps.h"

/* Rust 侧时间桥（kernel/time 没有对 C++ 公开的头，按项目惯例就地声明）。 */
extern "C" unsigned long long wenkernel_timer_frequency(void);
extern "C" unsigned long long wenkernel_uptime_ticks(void);
extern "C" long long wenkernel_rtc_boot_epoch(void);
/* 当前任务 pid（Rust 导出，标准声明在生成物 include/native/wenkernel.h 里）。 */
extern "C" unsigned long long wenkernel_current_pid(void);

namespace wenkernel::ipc {

namespace {

/* ---- 上限（与 docs/m14_sysvipc.md 的偏差表一致） ---- */
constexpr int IPC_MAX_SETS = 32;          /* 信号量集数（SEMMNI） */
constexpr int SEM_NSEMS_MAX = 32;         /* 每集信号量数（SEMMSL） */
constexpr int SEM_UNDO_MAX = 256;         /* 全集 undo 记录数（SEMMNU） */
constexpr int SEMVMX = 32767;             /* 单个信号量上界 */
constexpr int SEMOPM = 32;                /* 单次 semop 的 op 数 */
constexpr int MSG_MAX_QUEUES = 32;        /* 队列数（MSGMNI） */
constexpr unsigned long long MSG_MAX_BYTES = 16 * 1024; /* 每队列字节（MSGMNB） */
constexpr unsigned long long MSG_MAX_SIZE = 8192;       /* 单消息（MSGMAX） */
constexpr int SHM_MAX_SEGS = 32;          /* 段数（SHMMNI） */
constexpr unsigned long long SHM_MAX_BYTES = 64ULL << 20; /* 单段（SHMMAX） */
constexpr int SHM_MAX_ATTACH = 64;        /* 挂接记录数 */
constexpr unsigned short IPC_MODE_MASK = 0777;

/* ---- IPC 命令号（Linux uapi） ---- */
constexpr int IPC_RMID = 0;
constexpr int IPC_SET = 1;
constexpr int IPC_STAT = 2;
constexpr int IPC_INFO = 3;
constexpr int IPC_PRIVATE = 0;
constexpr int IPC_CREAT = 01000;
constexpr int IPC_EXCL = 02000;
constexpr int IPC_NOWAIT = 04000;

constexpr int GETPID = 11;
constexpr int GETVAL = 12;
constexpr int GETALL = 13;
constexpr int GETNCNT = 14;
constexpr int GETZCNT = 15;
constexpr int SETVAL = 16;
constexpr int SETALL = 17;
constexpr short SEM_UNDO = 0x1000;

constexpr long MSG_NOERROR = 0x1000;
constexpr long MSG_EXCEPT = 0x2000;

constexpr long SHM_RDONLY = 010000;
constexpr long SHM_RND = 020000;
constexpr long SHM_REMAP = 040000;
constexpr int SHM_LOCK = 11;
constexpr int SHM_UNLOCK = 12;
constexpr int SHM_STAT = 13;

/* 用户态结构尺寸（Linux x86_64 64 位时间布局，见 docs/m14_sysvipc.md）。
 * ipc_perm 48B：key@0 uid@4 gid@8 cuid@12 cgid@16 mode@20 seq@24 unused@32,40
 * semid_ds 88B：perm@0 otime@48 ctime@56 nsems@64
 * msqid_ds 104B：perm@0 stime@48 rtime@56 ctime@64 cbytes@72 qnum@80
 *                 qbytes@88 lspid@96 lrpid@100
 * shmid_ds 112B：perm@0 segsz@48 atime@56 dtime@64 ctime@72 cpid@80
 *                 lpid@84 nattch@88
 */
constexpr unsigned PERM_SIZE = 48;
constexpr unsigned SEMID_DS_SIZE = 88;
constexpr unsigned MSQID_DS_SIZE = 104;
constexpr unsigned SHMID_DS_SIZE = 112;

struct SemUndo {
    bool used;
    unsigned pid;
    unsigned short num;
    short adjust;
};

struct SemSet {
    bool used;
    bool deleted;
    int key;
    unsigned short mode;
    unsigned uid;
    unsigned gid;
    unsigned cuid;
    unsigned cgid;
    unsigned short nsems;
    unsigned long long otime;
    unsigned long long ctime;
    short val[SEM_NSEMS_MAX];
    SemUndo undo[SEM_UNDO_MAX];
};

struct MsgNode {
    MsgNode* next;
    long type;      /* mtype，必须 > 0 */
    unsigned size;
    unsigned char data[1];
};

struct MsgQueue {
    bool used;
    bool deleted;
    int key;
    unsigned short mode;
    unsigned uid;
    unsigned gid;
    unsigned cuid;
    unsigned cgid;
    unsigned long long stime;
    unsigned long long rtime;
    unsigned long long ctime;
    unsigned long long qbytes;
    unsigned long long cbytes;
    unsigned long long qnum;
    long lspid;
    long lrpid;
    MsgNode* head;
    MsgNode* tail;
};

struct ShmSeg {
    bool used;
    bool deleted;    /* IPC_RMID 之后仍可挂接者使用，最后一个 detach 释放 */
    int key;
    unsigned short mode;
    unsigned uid;
    unsigned gid;
    unsigned cuid;
    unsigned cgid;
    unsigned long long size;   /* 请求的字节数（shm_segsz） */
    unsigned npages;
    unsigned long long* pages; /* 物理页帧数组（kmalloc） */
    unsigned long long atime;
    unsigned long long dtime;
    unsigned long long ctime;
    long cpid;
    long lpid;
    unsigned nattch;
};

struct ShmAttach {
    bool used;
    unsigned pid;
    unsigned seg;
    unsigned long long addr;
    unsigned long long len;  /* 映射长度（页对齐后的字节数） */
};

SemSet g_sems[IPC_MAX_SETS];
MsgQueue g_queues[MSG_MAX_QUEUES];
ShmSeg g_segs[SHM_MAX_SEGS];
ShmAttach g_attach[SHM_MAX_ATTACH];

volatile unsigned char g_ipc_lock = 0;

class IpcLock {
public:
    IpcLock() {
        __asm__ volatile("pushfq; popq %0" : "=r"(flags_) : : "memory");
        __asm__ volatile("cli" ::: "memory");
        while (__atomic_test_and_set(&g_ipc_lock, __ATOMIC_ACQUIRE)) {
            __asm__ volatile("pause");
        }
    }
    ~IpcLock() {
        __atomic_clear(&g_ipc_lock, __ATOMIC_RELEASE);
        if ((flags_ & (1ULL << 9)) != 0) {
            __asm__ volatile("sti" ::: "memory");
        }
    }
    IpcLock(const IpcLock&) = delete;
    IpcLock& operator=(const IpcLock&) = delete;

private:
    unsigned long long flags_;
};

/* ---- 小工具 ---- */

void put16(unsigned char* p, unsigned v) {
    p[0] = static_cast<unsigned char>(v & 0xFF);
    p[1] = static_cast<unsigned char>((v >> 8) & 0xFF);
}

void put32(unsigned char* p, unsigned v) {
    p[0] = static_cast<unsigned char>(v & 0xFF);
    p[1] = static_cast<unsigned char>((v >> 8) & 0xFF);
    p[2] = static_cast<unsigned char>((v >> 16) & 0xFF);
    p[3] = static_cast<unsigned char>((v >> 24) & 0xFF);
}

void put64(unsigned char* p, unsigned long long v) {
    put32(p, static_cast<unsigned>(v & 0xFFFFFFFFULL));
    put32(p + 4, static_cast<unsigned>(v >> 32));
}

unsigned get16(const unsigned char* p) {
    return static_cast<unsigned>(p[0]) | (static_cast<unsigned>(p[1]) << 8);
}

unsigned get32(const unsigned char* p) {
    return static_cast<unsigned>(p[0]) | (static_cast<unsigned>(p[1]) << 8) |
           (static_cast<unsigned>(p[2]) << 16) | (static_cast<unsigned>(p[3]) << 24);
}

unsigned long long ipc_now(void) {
    const unsigned long long freq = wenkernel_timer_frequency();
    const unsigned long long up = wenkernel_uptime_ticks();
    const long long epoch = wenkernel_rtc_boot_epoch();
    return static_cast<unsigned long long>(epoch) + (freq ? up / freq : 0);
}

void zero_bytes(void* dst, unsigned long long len) {
    unsigned char* d = reinterpret_cast<unsigned char*>(dst);
    for (unsigned long long i = 0; i < len; ++i) {
        d[i] = 0;
    }
}

void copy_bytes(void* dst, const void* src, unsigned long long len) {
    unsigned char* d = reinterpret_cast<unsigned char*>(dst);
    const unsigned char* s = reinterpret_cast<const unsigned char*>(src);
    for (unsigned long long i = 0; i < len; ++i) {
        d[i] = s[i];
    }
}

/* IPC 权限检查：Linux 语义——root 绕过；属主/属组/其它三组各 3 位。
 * want: 4 = 读，2 = 写（IPC_SET/IPC_RMID 需要写）。 */
bool perm_ok(unsigned short mode, unsigned uid, unsigned gid, unsigned fsuid, unsigned fsgid,
             unsigned want) {
    if (fsuid == 0) {
        return true;
    }
    unsigned bits;
    if (fsuid == uid) {
        bits = (mode >> 6) & 7;
    } else if (fsgid == gid) {
        bits = (mode >> 3) & 7;
    } else {
        bits = mode & 7;
    }
    return (bits & want) == want;
}

/* 编解码 ipc_perm（48 字节，与 Linux x86_64 的 ipc64_perm + 4 字节 seq 一致）。 */
void fill_perm(unsigned char* b, int key, unsigned uid, unsigned gid, unsigned cuid, unsigned cgid,
               unsigned short mode, unsigned seq) {
    put32(b + 0, static_cast<unsigned>(key));
    put32(b + 4, uid);
    put32(b + 8, gid);
    put32(b + 12, cuid);
    put32(b + 16, cgid);
    put32(b + 20, mode);
    put32(b + 24, seq);
    put64(b + 32, 0);
    put64(b + 40, 0);
}

/* ---- 信号量 ---- */

int sem_find_key(int key) {
    for (int i = 0; i < IPC_MAX_SETS; ++i) {
        if (g_sems[i].used && !g_sems[i].deleted && g_sems[i].key == key) {
            return i;
        }
    }
    return -1;
}

int sem_alloc_slot() {
    for (int i = 0; i < IPC_MAX_SETS; ++i) {
        if (!g_sems[i].used) {
            return i;
        }
    }
    return -1;
}

SemSet* sem_by_id(long long id, bool allow_deleted) {
    if (id < 0 || id >= IPC_MAX_SETS) {
        return nullptr;
    }
    SemSet* s = &g_sems[id];
    if (!s->used || (s->deleted && !allow_deleted)) {
        return nullptr;
    }
    return s;
}

void sem_drop_undo(unsigned pid, int semnum) {
    /* 把 pid（或某一 semnum）的 undo 记录全部丢弃，不施加调整。 */
    for (int i = 0; i < IPC_MAX_SETS; ++i) {
        SemSet* s = &g_sems[i];
        if (!s->used) {
            continue;
        }
        for (int u = 0; u < SEM_UNDO_MAX; ++u) {
            if (!s->undo[u].used) {
                continue;
            }
            if (pid != 0xFFFFFFFFu && s->undo[u].pid != pid) {
                continue;
            }
            if (semnum >= 0 && s->undo[u].num != static_cast<unsigned short>(semnum)) {
                continue;
            }
            s->undo[u].used = false;
        }
    }
}

void sem_free_set(SemSet* s) {
    s->used = false;
    s->deleted = false;
    s->key = 0;
    s->nsems = 0;
    for (int i = 0; i < SEM_NSEMS_MAX; ++i) {
        s->val[i] = 0;
    }
    for (int i = 0; i < SEM_UNDO_MAX; ++i) {
        s->undo[i].used = false;
    }
}

/* 一条 undo 记录：重复的 (pid,semnum) 就地累加（Linux 同样合并）。 */
bool sem_record_undo(SemSet* s, unsigned pid, unsigned short num, short adjust) {
    for (int i = 0; i < SEM_UNDO_MAX; ++i) {
        if (s->undo[i].used && s->undo[i].pid == pid && s->undo[i].num == num) {
            int v = static_cast<int>(s->undo[i].adjust) + adjust;
            if (v > SEMVMX) v = SEMVMX;
            if (v < -SEMVMX) v = -SEMVMX;
            s->undo[i].adjust = static_cast<short>(v);
            return true;
        }
    }
    for (int i = 0; i < SEM_UNDO_MAX; ++i) {
        if (!s->undo[i].used) {
            s->undo[i].used = true;
            s->undo[i].pid = pid;
            s->undo[i].num = num;
            s->undo[i].adjust = adjust;
            return true;
        }
    }
    return false;
}

/* ---- 消息队列 ---- */

int msg_find_key(int key) {
    for (int i = 0; i < MSG_MAX_QUEUES; ++i) {
        if (g_queues[i].used && !g_queues[i].deleted && g_queues[i].key == key) {
            return i;
        }
    }
    return -1;
}

int msg_alloc_slot() {
    for (int i = 0; i < MSG_MAX_QUEUES; ++i) {
        if (!g_queues[i].used) {
            return i;
        }
    }
    return -1;
}

MsgQueue* msg_by_id(long long id) {
    if (id < 0 || id >= MSG_MAX_QUEUES) {
        return nullptr;
    }
    MsgQueue* q = &g_queues[id];
    if (!q->used || q->deleted) {
        return nullptr;
    }
    return q;
}

void msg_free_queue(MsgQueue* q) {
    MsgNode* n = q->head;
    while (n) {
        MsgNode* next = n->next;
        wenkernel_kfree(n);
        n = next;
    }
    q->head = nullptr;
    q->tail = nullptr;
    q->used = false;
    q->deleted = false;
    q->key = 0;
    q->cbytes = 0;
    q->qnum = 0;
    q->qbytes = MSG_MAX_BYTES;
    q->lspid = 0;
    q->lrpid = 0;
}

/* ---- 共享内存 ---- */

int shm_find_key(int key) {
    for (int i = 0; i < SHM_MAX_SEGS; ++i) {
        if (g_segs[i].used && !g_segs[i].deleted && g_segs[i].key == key) {
            return i;
        }
    }
    return -1;
}

int shm_alloc_slot() {
    for (int i = 0; i < SHM_MAX_SEGS; ++i) {
        if (!g_segs[i].used) {
            return i;
        }
    }
    return -1;
}

ShmSeg* shm_by_id(long long id, bool allow_deleted) {
    if (id < 0 || id >= SHM_MAX_SEGS) {
        return nullptr;
    }
    ShmSeg* s = &g_segs[id];
    if (!s->used || (s->deleted && !allow_deleted)) {
        return nullptr;
    }
    return s;
}

void shm_release_pages(ShmSeg* s) {
    if (s->pages) {
        for (unsigned i = 0; i < s->npages; ++i) {
            if (s->pages[i]) {
                wenkernel::mm::pmm_release_pages_tag(s->pages[i], 0, "ipc:shm");
            }
        }
        wenkernel_kfree(s->pages);
        s->pages = nullptr;
    }
    s->npages = 0;
}

void shm_free_seg(ShmSeg* s) {
    shm_release_pages(s);
    s->used = false;
    s->deleted = false;
    s->key = 0;
    s->size = 0;
    s->nattch = 0;
    s->cpid = 0;
    s->lpid = 0;
}

/* 段引用归零（最后一个挂接者离开且已 RMID）则整段释放。 */
void shm_maybe_free(ShmSeg* s) {
    if (s->used && s->deleted && s->nattch == 0) {
        shm_free_seg(s);
    }
}

unsigned shm_nattch_count(unsigned seg) {
    unsigned n = 0;
    for (int i = 0; i < SHM_MAX_ATTACH; ++i) {
        if (g_attach[i].used && g_attach[i].seg == seg) {
            ++n;
        }
    }
    return n;
}

ShmAttach* shm_find_attach(unsigned pid, unsigned long long addr) {
    for (int i = 0; i < SHM_MAX_ATTACH; ++i) {
        if (g_attach[i].used && g_attach[i].pid == pid && g_attach[i].addr == addr) {
            return &g_attach[i];
        }
    }
    return nullptr;
}

/* 把段页数对齐到整页；返回 false 表示尺寸非法。 */
bool shm_page_count(unsigned long long size, unsigned* npages) {
    if (size == 0 || size > SHM_MAX_BYTES) {
        return false;
    }
    unsigned long long pages = (size + 4095ULL) / 4096ULL;
    if (pages > 16384) { /* 64 MiB / 4 KiB */
        return false;
    }
    *npages = static_cast<unsigned>(pages);
    return true;
}

} // namespace

/* ===================== C 桥（Rust syscall 层调用） ===================== */

extern "C" long long wenkernel_ipc_semget(long long key, long long nsems, long long flags) {
    const bool create = (flags & IPC_CREAT) != 0;
    const bool excl = (flags & IPC_EXCL) != 0;
    if (nsems < 0 || nsems > SEM_NSEMS_MAX) {
        return -WENKERNEL_EINVAL;
    }
    IpcLock lock;
    const unsigned fsuid = wenkernel::security::current_fsuid();
    const unsigned fsgid = wenkernel::security::current_fsgid();
    const int k = static_cast<int>(key);
    if (k != IPC_PRIVATE) {
        const int found = sem_find_key(k);
        if (found >= 0) {
            SemSet* s = &g_sems[found];
            if (create && excl) {
                return -WENKERNEL_EEXIST;
            }
            if (static_cast<unsigned long long>(nsems) > s->nsems) {
                return -WENKERNEL_EINVAL;
            }
            if (!perm_ok(s->mode, s->uid, s->gid, fsuid, fsgid, 4)) {
                return -WENKERNEL_EACCES;
            }
            return found;
        }
        if (!create) {
            return -WENKERNEL_ENOENT;
        }
    }
    if (nsems < 1) {
        return -WENKERNEL_EINVAL;
    }
    const int slot = sem_alloc_slot();
    if (slot < 0) {
        return -WENKERNEL_ENOSPC;
    }
    SemSet* s = &g_sems[slot];
    s->used = true;
    s->deleted = false;
    s->key = k;
    s->mode = static_cast<unsigned short>(flags & IPC_MODE_MASK);
    s->uid = fsuid;
    s->gid = fsgid;
    s->cuid = fsuid;
    s->cgid = fsgid;
    s->nsems = static_cast<unsigned short>(nsems);
    s->otime = 0;
    s->ctime = ipc_now();
    for (int i = 0; i < SEM_NSEMS_MAX; ++i) {
        s->val[i] = 0;
    }
    for (int i = 0; i < SEM_UNDO_MAX; ++i) {
        s->undo[i].used = false;
    }
    return slot;
}

/* 查询集合的信号量个数：Rust 侧 GETALL/SETALL 需要知道要拷贝多少字节
 * （syscall 层只拿到用户指针，数不出来）。无效 id 返回 -EINVAL。 */
extern "C" long long wenkernel_ipc_sem_nsems(long long id) {
    IpcLock lock;
    SemSet* s = sem_by_id(id, false);
    if (!s) {
        return -WENKERNEL_EINVAL;
    }
    return s->nsems;
}

/* ops: nops 个 6 字节 sembuf（{u16 num; s16 op; s16 flg}），已由 Rust 从用户
 * 态拷入内核缓冲。无法推进时返回 -EAGAIN（阻塞与否由调用方决定）。 */
extern "C" long long wenkernel_ipc_semop(long long id, const void* ops, unsigned long long nops) {
    if (!ops || nops == 0 || nops > static_cast<unsigned long long>(SEMOPM)) {
        return -WENKERNEL_EINVAL;
    }
    IpcLock lock;
    SemSet* s = sem_by_id(id, false);
    if (!s) {
        return -WENKERNEL_EINVAL;
    }
    const unsigned fsuid = wenkernel::security::current_fsuid();
    const unsigned fsgid = wenkernel::security::current_fsgid();
    const unsigned pid = static_cast<unsigned>(wenkernel_current_pid());
    const unsigned char* b = reinterpret_cast<const unsigned char*>(ops);

    /* 第一遍：在副本上模拟，保证整组操作原子（Linux 语义：要么全做、
     * 要么一个都不做并阻塞）。 */
    short tmp[SEM_NSEMS_MAX];
    for (int i = 0; i < SEM_NSEMS_MAX; ++i) {
        tmp[i] = s->val[i];
    }
    bool undo = false;
    for (unsigned long long i = 0; i < nops; ++i) {
        const unsigned char* e = b + i * 6;
        const unsigned num = get16(e);
        const short op = static_cast<short>(get16(e + 2));
        const short flg = static_cast<short>(get16(e + 4));
        if (num >= s->nsems) {
            return -WENKERNEL_EFBIG;
        }
        if ((flg & SEM_UNDO) != 0) {
            undo = true;
        }
        if (op > 0) {
            const int v = static_cast<int>(tmp[num]) + op;
            if (v > SEMVMX) {
                return -WENKERNEL_ERANGE;
            }
            tmp[num] = static_cast<short>(v);
        } else if (op < 0) {
            const int need = -static_cast<int>(op);
            if (tmp[num] < need) {
                return -WENKERNEL_EAGAIN;
            }
            tmp[num] = static_cast<short>(tmp[num] - need);
        } else if (tmp[num] != 0) {
            return -WENKERNEL_EAGAIN;
        }
    }
    /* 第二遍：写下结果（模拟通过 ⇒ 不会阻塞）。 */
    for (unsigned long long i = 0; i < nops; ++i) {
        const unsigned char* e = b + i * 6;
        const unsigned num = get16(e);
        const short op = static_cast<short>(get16(e + 2));
        const short flg = static_cast<short>(get16(e + 4));
        if ((flg & SEM_UNDO) != 0 && op != 0) {
            if (!sem_record_undo(s, pid, static_cast<unsigned short>(num),
                                 static_cast<short>(-op))) {
                return -WENKERNEL_ENOSPC;
            }
        }
    }
    for (int i = 0; i < SEM_NSEMS_MAX; ++i) {
        s->val[i] = tmp[i];
    }
    (void)undo;
    s->otime = ipc_now();
    (void)fsuid;
    (void)fsgid;
    return 0;
}

/* cmd 见 Linux semctl：IPC_STAT/IPC_SET/IPC_RMID/GETVAL/SETVAL/GETALL/SETALL/
 * GETPID/GETNCNT/GETZCNT。arg 是 union semun 的按值形态（SETVAL 的值），
 * buf 是联合体里的指针形态（STAT/SETALL/GETALL）。 */
extern "C" long long wenkernel_ipc_semctl(long long id, long long semnum, long long cmd, long long arg,
                                      void* buf, unsigned long long buflen) {
    IpcLock lock;
    SemSet* s = sem_by_id(id, false);
    if (!s) {
        return -WENKERNEL_EINVAL;
    }
    const unsigned fsuid = wenkernel::security::current_fsuid();
    const unsigned fsgid = wenkernel::security::current_fsgid();
    const unsigned pid = static_cast<unsigned>(wenkernel_current_pid());

    if (cmd == IPC_STAT) {
        if (!buf || buflen < SEMID_DS_SIZE) {
            return -WENKERNEL_EINVAL;
        }
        if (!perm_ok(s->mode, s->uid, s->gid, fsuid, fsgid, 4)) {
            return -WENKERNEL_EACCES;
        }
        unsigned char* b = reinterpret_cast<unsigned char*>(buf);
        zero_bytes(b, SEMID_DS_SIZE);
        fill_perm(b, s->key, s->uid, s->gid, s->cuid, s->cgid, s->mode,
                  static_cast<unsigned>(id));
        put64(b + 48, s->otime);
        put64(b + 56, s->ctime);
        put64(b + 64, s->nsems);
        return 0;
    }
    if (cmd == IPC_SET) {
        if (!buf || buflen < PERM_SIZE) {
            return -WENKERNEL_EINVAL;
        }
        if (!perm_ok(s->mode, s->uid, s->gid, fsuid, fsgid, 2)) {
            return -WENKERNEL_EACCES;
        }
        const unsigned char* b = reinterpret_cast<const unsigned char*>(buf);
        s->mode = static_cast<unsigned short>(get32(b + 20) & IPC_MODE_MASK);
        s->uid = get32(b + 4);
        s->gid = get32(b + 8);
        s->ctime = ipc_now();
        return 0;
    }
    if (cmd == IPC_RMID) {
        if (!perm_ok(s->mode, s->uid, s->gid, fsuid, fsgid, 2)) {
            return -WENKERNEL_EACCES;
        }
        /* 无挂接者：整集回收。有 undos：按 Linux 语义直接丢弃（RMID 不结算）。 */
        sem_free_set(s);
        return 0;
    }
    if (cmd == IPC_INFO) {
        return -WENKERNEL_EINVAL;
    }
    if (semnum < 0 || semnum >= s->nsems) {
        return -WENKERNEL_EINVAL;
    }
    if (!perm_ok(s->mode, s->uid, s->gid, fsuid, fsgid, 4)) {
        return -WENKERNEL_EACCES;
    }
    switch (static_cast<int>(cmd)) {
    case GETPID:
        return static_cast<long long>(pid);
    case GETVAL:
        return s->val[semnum];
    case GETNCNT:
    case GETZCNT:
        /* 没有等待队列（阻塞由 syscall 层轮转重试），无法统计等待者。 */
        return 0;
    case SETVAL: {
        if (!perm_ok(s->mode, s->uid, s->gid, fsuid, fsgid, 2)) {
            return -WENKERNEL_EACCES;
        }
        if (arg < 0 || arg > SEMVMX) {
            return -WENKERNEL_ERANGE;
        }
        s->val[semnum] = static_cast<short>(arg);
        /* Linux：SETVAL 清除该信号量的全部 undo 记录。 */
        sem_drop_undo(pid == 0 ? 0xFFFFFFFFu : pid, static_cast<int>(semnum));
        s->ctime = ipc_now();
        return 0;
    }
    case GETALL: {
        if (!buf || buflen < static_cast<unsigned long long>(s->nsems) * 2) {
            return -WENKERNEL_EINVAL;
        }
        unsigned char* b = reinterpret_cast<unsigned char*>(buf);
        for (unsigned i = 0; i < s->nsems; ++i) {
            put16(b + i * 2, static_cast<unsigned>(static_cast<unsigned short>(s->val[i])));
        }
        return 0;
    }
    case SETALL: {
        if (!perm_ok(s->mode, s->uid, s->gid, fsuid, fsgid, 2)) {
            return -WENKERNEL_EACCES;
        }
        if (!buf || buflen < static_cast<unsigned long long>(s->nsems) * 2) {
            return -WENKERNEL_EINVAL;
        }
        const unsigned char* b = reinterpret_cast<const unsigned char*>(buf);
        for (unsigned i = 0; i < s->nsems; ++i) {
            const unsigned v = get16(b + i * 2);
            if (v > SEMVMX) {
                return -WENKERNEL_ERANGE;
            }
            s->val[i] = static_cast<short>(v);
        }
        sem_drop_undo(0xFFFFFFFFu, -1);
        s->ctime = ipc_now();
        return 0;
    }
    default:
        return -WENKERNEL_EINVAL;
    }
}

extern "C" long long wenkernel_ipc_msgget(long long key, long long flags) {
    const bool create = (flags & IPC_CREAT) != 0;
    const bool excl = (flags & IPC_EXCL) != 0;
    IpcLock lock;
    const unsigned fsuid = wenkernel::security::current_fsuid();
    const unsigned fsgid = wenkernel::security::current_fsgid();
    const int k = static_cast<int>(key);
    if (k != IPC_PRIVATE) {
        const int found = msg_find_key(k);
        if (found >= 0) {
            MsgQueue* q = &g_queues[found];
            if (create && excl) {
                return -WENKERNEL_EEXIST;
            }
            if (!perm_ok(q->mode, q->uid, q->gid, fsuid, fsgid, 4)) {
                return -WENKERNEL_EACCES;
            }
            return found;
        }
        if (!create) {
            return -WENKERNEL_ENOENT;
        }
    }
    const int slot = msg_alloc_slot();
    if (slot < 0) {
        return -WENKERNEL_ENOSPC;
    }
    MsgQueue* q = &g_queues[slot];
    q->used = true;
    q->deleted = false;
    q->key = k;
    q->mode = static_cast<unsigned short>(flags & IPC_MODE_MASK);
    q->uid = fsuid;
    q->gid = fsgid;
    q->cuid = fsuid;
    q->cgid = fsgid;
    q->stime = 0;
    q->rtime = 0;
    q->ctime = ipc_now();
    q->qbytes = MSG_MAX_BYTES;
    q->cbytes = 0;
    q->qnum = 0;
    q->lspid = 0;
    q->lrpid = 0;
    q->head = nullptr;
    q->tail = nullptr;
    return slot;
}

/* 返回 0 成功；队列满/超过单消息上限时 -EAGAIN（Rust 侧决定是否等待）。 */
extern "C" long long wenkernel_ipc_msgsnd(long long id, long long type, const void* data,
                                      unsigned long long len, long long flags) {
    (void)flags;
    if (type <= 0) {
        return -WENKERNEL_EINVAL;
    }
    if (len > MSG_MAX_SIZE) {
        return -WENKERNEL_EINVAL;
    }
    IpcLock lock;
    MsgQueue* q = msg_by_id(id);
    if (!q) {
        return -WENKERNEL_EINVAL;
    }
    const unsigned fsuid = wenkernel::security::current_fsuid();
    const unsigned fsgid = wenkernel::security::current_fsgid();
    if (!perm_ok(q->mode, q->uid, q->gid, fsuid, fsgid, 2)) {
        return -WENKERNEL_EACCES;
    }
    if (q->cbytes + len > q->qbytes) {
        return -WENKERNEL_EAGAIN;
    }
    MsgNode* n = reinterpret_cast<MsgNode*>(wenkernel_kmalloc(sizeof(MsgNode) + len));
    if (!n) {
        return -WENKERNEL_ENOMEM;
    }
    n->next = nullptr;
    n->type = static_cast<long>(type);
    n->size = static_cast<unsigned>(len);
    if (len != 0 && data) {
        copy_bytes(n->data, data, len);
    }
    if (q->tail) {
        q->tail->next = n;
    } else {
        q->head = n;
    }
    q->tail = n;
    q->qnum += 1;
    q->cbytes += len;
    q->lspid = static_cast<long>(wenkernel_current_pid());
    q->stime = ipc_now();
    return 0;
}

/* 按 Linux 的 msgtyp 选择规则取一条消息：
 *   msgtyp > 0  → 第一条 type == msgtyp
 *   msgtyp == 0 → 队首
 *   msgtyp < 0  → 第一条 type <= |msgtyp|（其中 type 最小者）
 * 缓冲区不足时：MSG_NOERROR 截断，否则 -EMSGSIZE 且不动队列。
 * 队列为空返回 -ENOMSG（Linux 值 42）。 */
extern "C" long long wenkernel_ipc_msgrcv(long long id, long long msgtyp, void* data,
                                      unsigned long long maxlen, long long flags, long long* type_out) {
    IpcLock lock;
    MsgQueue* q = msg_by_id(id);
    if (!q) {
        return -WENKERNEL_EINVAL;
    }
    const unsigned fsuid = wenkernel::security::current_fsuid();
    const unsigned fsgid = wenkernel::security::current_fsgid();
    if (!perm_ok(q->mode, q->uid, q->gid, fsuid, fsgid, 4)) {
        return -WENKERNEL_EACCES;
    }
    MsgNode* pick = nullptr;
    MsgNode* pick_prev = nullptr;
    if (msgtyp > 0 && (flags & MSG_EXCEPT) != 0) {
        /* MSG_EXCEPT：取第一条 type != msgtyp 的消息。 */
        MsgNode* prev = nullptr;
        for (MsgNode* n = q->head; n; prev = n, n = n->next) {
            if (n->type != msgtyp) {
                pick = n;
                pick_prev = prev;
                break;
            }
        }
    } else if (msgtyp > 0) {
        MsgNode* prev = nullptr;
        for (MsgNode* n = q->head; n; prev = n, n = n->next) {
            if (n->type == msgtyp) {
                pick = n;
                pick_prev = prev;
                break;
            }
        }
    } else if (msgtyp == 0) {
        pick = q->head;
    } else {
        const long limit = -msgtyp;
        MsgNode* prev = nullptr;
        for (MsgNode* n = q->head; n; prev = n, n = n->next) {
            if (n->type <= limit && (!pick || n->type < pick->type)) {
                pick = n;
                pick_prev = prev;
            }
            if (pick && pick->type == 1) {
                break; /* 已经是最小可能的 type */
            }
        }
    }
    if (!pick) {
        return -WENKERNEL_ENOMSG;
    }
    if (pick->size > maxlen && (flags & MSG_NOERROR) == 0) {
        return -WENKERNEL_EMSGSIZE;
    }
    const unsigned long long ncopy = pick->size > maxlen ? maxlen : pick->size;
    if (ncopy != 0 && data) {
        copy_bytes(data, pick->data, ncopy);
    }
    if (type_out) {
        *type_out = pick->type;
    }
    /* 摘链 */
    if (pick_prev) {
        pick_prev->next = pick->next;
    } else {
        q->head = pick->next;
    }
    if (q->tail == pick) {
        q->tail = pick_prev;
    }
    q->qnum -= 1;
    q->cbytes -= pick->size;
    q->lrpid = static_cast<long>(wenkernel_current_pid());
    q->rtime = ipc_now();
    wenkernel_kfree(pick);
    return static_cast<long long>(ncopy);
}

extern "C" long long wenkernel_ipc_msgctl(long long id, long long cmd, void* buf,
                                      unsigned long long buflen) {
    IpcLock lock;
    if (cmd == IPC_INFO) {
        return -WENKERNEL_EINVAL;
    }
    MsgQueue* q = msg_by_id(id);
    if (!q) {
        return -WENKERNEL_EINVAL;
    }
    const unsigned fsuid = wenkernel::security::current_fsuid();
    const unsigned fsgid = wenkernel::security::current_fsgid();
    if (cmd == IPC_STAT) {
        if (!buf || buflen < MSQID_DS_SIZE) {
            return -WENKERNEL_EINVAL;
        }
        if (!perm_ok(q->mode, q->uid, q->gid, fsuid, fsgid, 4)) {
            return -WENKERNEL_EACCES;
        }
        unsigned char* b = reinterpret_cast<unsigned char*>(buf);
        zero_bytes(b, MSQID_DS_SIZE);
        fill_perm(b, q->key, q->uid, q->gid, q->cuid, q->cgid, q->mode,
                  static_cast<unsigned>(id));
        put64(b + 48, q->stime);
        put64(b + 56, q->rtime);
        put64(b + 64, q->ctime);
        put64(b + 72, q->cbytes);
        put64(b + 80, q->qnum);
        put64(b + 88, q->qbytes);
        put32(b + 96, static_cast<unsigned>(q->lspid));
        put32(b + 100, static_cast<unsigned>(q->lrpid));
        return 0;
    }
    if (cmd == IPC_SET) {
        if (!buf || buflen < PERM_SIZE) {
            return -WENKERNEL_EINVAL;
        }
        if (!perm_ok(q->mode, q->uid, q->gid, fsuid, fsgid, 2)) {
            return -WENKERNEL_EACCES;
        }
        const unsigned char* b = reinterpret_cast<const unsigned char*>(buf);
        q->mode = static_cast<unsigned short>(get32(b + 20) & IPC_MODE_MASK);
        q->uid = get32(b + 4);
        q->gid = get32(b + 8);
        q->ctime = ipc_now();
        return 0;
    }
    if (cmd == IPC_RMID) {
        if (!perm_ok(q->mode, q->uid, q->gid, fsuid, fsgid, 2)) {
            return -WENKERNEL_EACCES;
        }
        msg_free_queue(q);
        return 0;
    }
    return -WENKERNEL_EINVAL;
}

extern "C" long long wenkernel_ipc_shmget(long long key, unsigned long long size, long long flags) {
    const bool create = (flags & IPC_CREAT) != 0;
    const bool excl = (flags & IPC_EXCL) != 0;
    unsigned npages = 0;
    if (size != 0 && !shm_page_count(size, &npages)) {
        return -WENKERNEL_EINVAL;
    }
    IpcLock lock;
    const unsigned fsuid = wenkernel::security::current_fsuid();
    const unsigned fsgid = wenkernel::security::current_fsgid();
    const int k = static_cast<int>(key);
    if (k != IPC_PRIVATE) {
        const int found = shm_find_key(k);
        if (found >= 0) {
            ShmSeg* s = &g_segs[found];
            if (create && excl) {
                return -WENKERNEL_EEXIST;
            }
            if (size != 0 && size > s->size) {
                return -WENKERNEL_EINVAL;
            }
            if (!perm_ok(s->mode, s->uid, s->gid, fsuid, fsgid, 4)) {
                return -WENKERNEL_EACCES;
            }
            return found;
        }
        if (!create) {
            return -WENKERNEL_ENOENT;
        }
    }
    if (size == 0) {
        return -WENKERNEL_EINVAL;
    }
    const int slot = shm_alloc_slot();
    if (slot < 0) {
        return -WENKERNEL_ENOSPC;
    }
    ShmSeg* s = &g_segs[slot];
    unsigned long long* pages = reinterpret_cast<unsigned long long*>(
        wenkernel_kcalloc(npages, sizeof(unsigned long long)));
    if (!pages) {
        return -WENKERNEL_ENOMEM;
    }
    for (unsigned i = 0; i < npages; ++i) {
        const unsigned long long pa = wenkernel::mm::pmm_alloc_pages_tag(0, "ipc:shm");
        if (pa == 0) {
            for (unsigned j = 0; j < i; ++j) {
                wenkernel::mm::pmm_release_pages_tag(pages[j], 0, "ipc:shm-undo");
            }
            wenkernel_kfree(pages);
            return -WENKERNEL_ENOMEM;
        }
        pages[i] = pa;
        /* 新段必须读出全零（Linux 语义）；PMM 不保证清零。 */
        zero_bytes(reinterpret_cast<void*>(wenkernel::arch::direct_map(pa)), 4096);
    }
    s->used = true;
    s->deleted = false;
    s->key = k;
    s->mode = static_cast<unsigned short>(flags & IPC_MODE_MASK);
    s->uid = fsuid;
    s->gid = fsgid;
    s->cuid = fsuid;
    s->cgid = fsgid;
    s->size = size;
    s->npages = npages;
    s->pages = pages;
    s->atime = 0;
    s->dtime = 0;
    s->ctime = ipc_now();
    s->cpid = static_cast<long>(wenkernel_current_pid());
    s->lpid = 0;
    s->nattch = 0;
    return slot;
}

/* 把段页别名进当前进程；addr=0 走 mmap 游标。失败返回负 errno。 */
extern "C" long long wenkernel_ipc_shmat(long long id, unsigned long long addr, long long flags,
                                     unsigned long long* out_addr) {
    if (!out_addr) {
        return -WENKERNEL_EINVAL;
    }
    if (addr != 0) {
        if ((flags & SHM_RND) != 0) {
            addr &= ~4095ULL;
        } else if ((addr & 4095ULL) != 0) {
            return -WENKERNEL_EINVAL;
        }
    }
    IpcLock lock;
    ShmSeg* s = shm_by_id(id, true);
    if (!s) {
        return -WENKERNEL_EINVAL;
    }
    if (!s->deleted) {
        const unsigned fsuid = wenkernel::security::current_fsuid();
        const unsigned fsgid = wenkernel::security::current_fsgid();
        const unsigned want = (flags & SHM_RDONLY) ? 4u : 6u;
        if (!perm_ok(s->mode, s->uid, s->gid, fsuid, fsgid, want)) {
            return -WENKERNEL_EACCES;
        }
    }
    int slot = -1;
    for (int i = 0; i < SHM_MAX_ATTACH; ++i) {
        if (!g_attach[i].used) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        return -WENKERNEL_ENOSPC;
    }
    const unsigned long long len = static_cast<unsigned long long>(s->npages) * 4096ULL;
    const unsigned prot = (flags & SHM_RDONLY) ? 1u : 3u; /* PROT_READ[|WRITE] */
    if (addr != 0 && (flags & SHM_REMAP) != 0) {
        (void)wenkernel_uspace_munmap(addr, len);
    }
    /* s->pages 是内部缓冲，按桥的惯例拼成 unsigned long long*；桥收的是
     * `const uint64_t*`，两者在 x86_64-none 上是不同类型，边界处显式转换。 */
    const long long rc = wenkernel_uspace_map_shared(
        addr, len, prot, reinterpret_cast<const uint64_t*>(s->pages), s->npages);
    if (rc < 0) {
        return rc;
    }
    g_attach[slot].used = true;
    g_attach[slot].pid = static_cast<unsigned>(wenkernel_current_pid());
    g_attach[slot].seg = static_cast<unsigned>(id);
    g_attach[slot].addr = static_cast<unsigned long long>(rc);
    g_attach[slot].len = len;
    s->nattch += 1;
    s->atime = ipc_now();
    s->lpid = static_cast<long>(wenkernel_current_pid());
    *out_addr = static_cast<unsigned long long>(rc);
    return 0;
}

extern "C" long long wenkernel_ipc_shmdt(unsigned long long addr) {
    IpcLock lock;
    const unsigned pid = static_cast<unsigned>(wenkernel_current_pid());
    ShmAttach* a = shm_find_attach(pid, addr);
    if (!a) {
        return -WENKERNEL_EINVAL;
    }
    ShmSeg* s = &g_segs[a->seg];
    const unsigned long long len = a->len;
    a->used = false;
    if (s->used) {
        if (s->nattch > 0) {
            s->nattch -= 1;
        }
        s->dtime = ipc_now();
        s->lpid = static_cast<long>(pid);
    }
    /* 映射拆除（PTE_SHARED 让 munmap 不归还物理页）。 */
    (void)wenkernel_uspace_munmap(addr, len);
    if (s->used) {
        shm_maybe_free(s);
    }
    return 0;
}

extern "C" long long wenkernel_ipc_shmctl(long long id, long long cmd, void* buf,
                                      unsigned long long buflen) {
    if (cmd == IPC_INFO) {
        return -WENKERNEL_EINVAL;
    }
    IpcLock lock;
    if (cmd == IPC_RMID) {
        ShmSeg* s = shm_by_id(id, false);
        if (!s) {
            return -WENKERNEL_EINVAL;
        }
        const unsigned fsuid = wenkernel::security::current_fsuid();
        const unsigned fsgid = wenkernel::security::current_fsgid();
        if (!perm_ok(s->mode, s->uid, s->gid, fsuid, fsgid, 2)) {
            return -WENKERNEL_EACCES;
        }
        s->nattch = shm_nattch_count(static_cast<unsigned>(id));
        s->deleted = true;
        if (s->nattch == 0) {
            shm_free_seg(s);
        }
        return 0;
    }
    ShmSeg* s = shm_by_id(id, false);
    if (!s) {
        return -WENKERNEL_EINVAL;
    }
    const unsigned fsuid = wenkernel::security::current_fsuid();
    const unsigned fsgid = wenkernel::security::current_fsgid();
    if (cmd == IPC_STAT || cmd == SHM_STAT) {
        if (!buf || buflen < SHMID_DS_SIZE) {
            return -WENKERNEL_EINVAL;
        }
        if (!perm_ok(s->mode, s->uid, s->gid, fsuid, fsgid, 4)) {
            return -WENKERNEL_EACCES;
        }
        unsigned char* b = reinterpret_cast<unsigned char*>(buf);
        zero_bytes(b, SHMID_DS_SIZE);
        fill_perm(b, s->key, s->uid, s->gid, s->cuid, s->cgid, s->mode,
                  static_cast<unsigned>(id));
        put64(b + 48, s->size);
        put64(b + 56, s->atime);
        put64(b + 64, s->dtime);
        put64(b + 72, s->ctime);
        put32(b + 80, static_cast<unsigned>(s->cpid));
        put32(b + 84, static_cast<unsigned>(s->lpid));
        s->nattch = shm_nattch_count(static_cast<unsigned>(id));
        put64(b + 88, s->nattch);
        return 0;
    }
    if (cmd == IPC_SET) {
        if (!buf || buflen < PERM_SIZE) {
            return -WENKERNEL_EINVAL;
        }
        if (!perm_ok(s->mode, s->uid, s->gid, fsuid, fsgid, 2)) {
            return -WENKERNEL_EACCES;
        }
        const unsigned char* b = reinterpret_cast<const unsigned char*>(buf);
        s->mode = static_cast<unsigned short>(get32(b + 20) & IPC_MODE_MASK);
        s->uid = get32(b + 4);
        s->gid = get32(b + 8);
        s->ctime = ipc_now();
        return 0;
    }
    if (cmd == SHM_LOCK || cmd == SHM_UNLOCK) {
        /* 段页本就不参与 swap（PTE_SHARED 被 evictable 拒绝），
         * SHM_LOCK 因此只是权限检查后的空操作。 */
        if (!perm_ok(s->mode, s->uid, s->gid, fsuid, fsgid, 2)) {
            return -WENKERNEL_EACCES;
        }
        return 0;
    }
    return -WENKERNEL_EINVAL;
}

/* fork：子进程继承父的挂接记录（地址相同，页表已被 clone 成同一物理页的别名）。
 * 线程（CLONE_VM）不调用本函数——同一地址空间只有一份记录。 */
extern "C" void wenkernel_ipc_task_fork(unsigned long long parent_pid, unsigned long long child_pid) {
    IpcLock lock;
    for (int i = 0; i < SHM_MAX_ATTACH; ++i) {
        if (!g_attach[i].used || g_attach[i].pid != static_cast<unsigned>(parent_pid)) {
            continue;
        }
        int slot = -1;
        for (int j = 0; j < SHM_MAX_ATTACH; ++j) {
            if (!g_attach[j].used) {
                slot = j;
                break;
            }
        }
        if (slot < 0) {
            return; /* 记录表满：子进程仍持有映射，但不再单独计挂接数 */
        }
        g_attach[slot] = g_attach[i];
        g_attach[slot].pid = static_cast<unsigned>(child_pid);
        ShmSeg* s = &g_segs[g_attach[slot].seg];
        if (s->used) {
            s->nattch += 1;
        }
    }
}

/* 退出：摘掉本进程的全部挂接；段已 RMID 且没人再挂 → 释放物理页。
 * 同时结算本进程的 SEM_UNDO 调整（Linux：退出时 apply undo）。 */
extern "C" void wenkernel_ipc_task_exit(unsigned long long pid) {
    IpcLock lock;
    const unsigned p = static_cast<unsigned>(pid);
    for (int i = 0; i < SHM_MAX_ATTACH; ++i) {
        if (!g_attach[i].used || g_attach[i].pid != p) {
            continue;
        }
        ShmSeg* s = &g_segs[g_attach[i].seg];
        g_attach[i].used = false;
        if (s->used) {
            if (s->nattch > 0) {
                s->nattch -= 1;
            }
            s->dtime = ipc_now();
            s->lpid = static_cast<long>(p);
            shm_maybe_free(s);
        }
    }
    for (int i = 0; i < IPC_MAX_SETS; ++i) {
        SemSet* s = &g_sems[i];
        if (!s->used) {
            continue;
        }
        for (int u = 0; u < SEM_UNDO_MAX; ++u) {
            if (!s->undo[u].used || s->undo[u].pid != p) {
                continue;
            }
            const int v = static_cast<int>(s->val[s->undo[u].num]) + s->undo[u].adjust;
            s->val[s->undo[u].num] = static_cast<short>(v < 0 ? 0 : (v > SEMVMX ? SEMVMX : v));
            s->undo[u].used = false;
        }
    }
}

bool sysvipc_selftest() {
    bool ok = true;

    /* ---- 信号量：create / SETVAL / semop / undo / STAT / RMID ---- */
    const long long sid = wenkernel_ipc_semget(IPC_PRIVATE, 4, IPC_CREAT | 0666);
    ok = ok && sid >= 0;
    if (sid >= 0) {
        unsigned char ds[SEMID_DS_SIZE];
        ok = ok && wenkernel_ipc_semctl(sid, 0, SETVAL, 2, nullptr, 0) == 0;
        ok = ok && wenkernel_ipc_semctl(sid, 0, GETVAL, 0, nullptr, 0) == 2;
        unsigned char ops[12];
        zero_bytes(ops, sizeof(ops));
        put16(ops + 0, 0);
        put16(ops + 2, static_cast<unsigned>(static_cast<unsigned short>(-1)));
        put16(ops + 6, 1);
        put16(ops + 8, 1);
        ok = ok && wenkernel_ipc_semop(sid, ops, 2) == 0;
        ok = ok && wenkernel_ipc_semctl(sid, 0, GETVAL, 0, nullptr, 0) == 1;
        ok = ok && wenkernel_ipc_semctl(sid, 1, GETVAL, 0, nullptr, 0) == 1;
        /* 扣到负数必须 -EAGAIN 且一个都不做。 */
        unsigned char big[6];
        zero_bytes(big, sizeof(big));
        put16(big + 0, 0);
        put16(big + 2, static_cast<unsigned>(static_cast<unsigned short>(-5)));
        ok = ok && wenkernel_ipc_semop(sid, big, 1) == -WENKERNEL_EAGAIN;
        ok = ok && wenkernel_ipc_semctl(sid, 0, GETVAL, 0, nullptr, 0) == 1;
        /* SEM_UNDO：+3 后由 task_exit 结算回 0。 */
        unsigned char undo_op[6];
        zero_bytes(undo_op, sizeof(undo_op));
        put16(undo_op + 0, 2);
        put16(undo_op + 2, 3);
        put16(undo_op + 4, static_cast<unsigned>(SEM_UNDO));
        ok = ok && wenkernel_ipc_semop(sid, undo_op, 1) == 0;
        ok = ok && wenkernel_ipc_semctl(sid, 2, GETVAL, 0, nullptr, 0) == 3;
        ok = ok && wenkernel_ipc_semctl(sid, 0, IPC_STAT, 0, ds, sizeof(ds)) == 0;
        ok = ok && get16(ds + 64) == 4; /* sem_nsems == 4（低 16 位足够） */
        const unsigned self_pid = static_cast<unsigned>(wenkernel_current_pid());
        wenkernel_ipc_task_exit(self_pid);
        ok = ok && wenkernel_ipc_semctl(sid, 2, GETVAL, 0, nullptr, 0) == 0;
        ok = ok && wenkernel_ipc_semctl(sid, 0, IPC_RMID, 0, nullptr, 0) == 0;
        ok = ok && wenkernel_ipc_semctl(sid, 0, GETVAL, 0, nullptr, 0) == -WENKERNEL_EINVAL;
    }

    /* ---- 消息队列：优先级取用（type<0 取最小）、NOWAIT 空队、STAT ---- */
    const long long qid = wenkernel_ipc_msgget(IPC_PRIVATE, IPC_CREAT | 0666);
    ok = ok && qid >= 0;
    if (qid >= 0) {
        ok = ok && wenkernel_ipc_msgsnd(qid, 5, "abc", 3, 0) == 0;
        ok = ok && wenkernel_ipc_msgsnd(qid, 1, "xyz", 3, 0) == 0;
        char buf[16];
        long long type = 0;
        zero_bytes(buf, sizeof(buf));
        ok = ok && wenkernel_ipc_msgrcv(qid, -5, buf, sizeof(buf), 0, &type) == 3;
        ok = ok && type == 1 && buf[0] == 'x';
        zero_bytes(buf, sizeof(buf));
        ok = ok && wenkernel_ipc_msgrcv(qid, 0, buf, sizeof(buf), 0, &type) == 3;
        ok = ok && type == 5 && buf[0] == 'a';
        ok = ok && wenkernel_ipc_msgrcv(qid, 0, buf, sizeof(buf), IPC_NOWAIT, &type) == -WENKERNEL_ENOMSG;
        unsigned char qds[MSQID_DS_SIZE];
        ok = ok && wenkernel_ipc_msgctl(qid, IPC_STAT, qds, sizeof(qds)) == 0;
        ok = ok && get32(qds + 80) == 0; /* msg_qnum */
        ok = ok && wenkernel_ipc_msgctl(qid, IPC_RMID, nullptr, 0) == 0;
    }

    /* ---- 共享内存：create / STAT / RMID 生命周期 ---- */
    const long long shmid = wenkernel_ipc_shmget(IPC_PRIVATE, 8192, IPC_CREAT | 0666);
    ok = ok && shmid >= 0;
    if (shmid >= 0) {
        unsigned char sds[SHMID_DS_SIZE];
        ok = ok && wenkernel_ipc_shmctl(shmid, IPC_STAT, sds, sizeof(sds)) == 0;
        ok = ok && get32(sds + 48) == 8192; /* shm_segsz 低 32 位 */
        ok = ok && get32(sds + 88) == 0;    /* shm_nattch */
        unsigned long long out = 0;
        ok = ok && wenkernel_ipc_shmat(shmid, 0, 0, &out) != 0; /* 内核上下文无用户态 mm */
        ok = ok && wenkernel_ipc_shmctl(shmid, IPC_RMID, nullptr, 0) == 0;
        ok = ok && wenkernel_ipc_shmat(shmid, 0, 0, &out) == -WENKERNEL_EINVAL;
    }
    return ok;
}

} // namespace wenkernel::ipc

extern "C" bool wenkernel_ipc_selftest(void) {
    return wenkernel::ipc::sysvipc_selftest();
}


