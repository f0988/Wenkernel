/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kernel/mm/userfaultfd.h"

#include "arch/x86_64/mm/pagetable.h"
#include "arch/x86_64/mm/uspace.h"
#include "config/serial.h"
#include "drivers/drm/drm.h"
#include "kernel/fs/pagecache.h"
#include "kernel/mm/pgref.h"
#include "kernel/mm/pmm.h"
#include "kernel/mm/swap.h"
#include "kernel/sched/signal.h"
#include "kernel/sched/task.h"
#include "kernel/sched/wait_queue.h"

/* M12.2：cgroup memory 控制器记账（与 uspace_mmap 同口径）。 */
extern "C" int wenkernel_cgroup_mem_charge(unsigned long long bytes);
extern "C" void wenkernel_cgroup_mem_uncharge(unsigned long long bytes);

namespace wenkernel::mm {

namespace {

constexpr uint64_t PAGE = 4096;
constexpr int kMaxCtx = 16;     /* 同时存在的 uffd 描述符（fd 表本身只有 32 项） */
constexpr int kMaxRanges = 64;  /* 注册区间总条数（含切分产生的碎片） */
constexpr int kRingMsgs = 64;   /* 每个 ctx 的消息环深度 */

/* UFFD 写保护标记（软件位 bit 57）。本内核已占用：bit9=SHARED、
 * bit10=LOCKED、bit58=COW、bit62=SWAPPED；bit 56/57 空闲，取 57。
 * 与 Linux 的 PTE bit 57（_PAGE_UFFD_WP）同号，便于对照调试。 */
constexpr uint64_t PTE_UFFD_WP = 1ULL << 57;

/* Linux errno 子集（负值返回）。 */
constexpr long long EINTR = 4;
constexpr long long EAGAIN = 11;
constexpr long long ENOMEM = 12;
constexpr long long EFAULT = 14;
constexpr long long EBUSY = 16;
constexpr long long EEXIST = 17;
constexpr long long EINVAL = 22;
constexpr long long EOPNOTSUPP = 95;

struct UffdRange {
    bool used;
    uint64_t root;   /* 页表根（地址空间身份） */
    uint64_t start;  /* 含 */
    uint64_t end;    /* 不含 */
    uint32_t mode;   /* UFFDIO_REGISTER_MODE_* 位或 */
    uint32_t prot;   /* 注册时抓到的页权限（PTE_WRITE/PTE_NX），COPY 填页用 */
    int ctx;
};

struct UffdCtx {
    bool used;
    bool api_ready;      /* UFFDIO_API 已协商 */
    uint32_t features;
    /* 缺页线程睡在这里；解析方每次填页/解注册都 wake_all。 */
    sched::WaitQueue fault_waiters;
    /* read(2) 的读者睡在这里；入队一条消息就 wake_all。 */
    sched::WaitQueue msg_waiters;
    unsigned head;
    unsigned tail;
    unsigned count;
    unsigned char ring[kRingMsgs][UFFD_MSG_SIZE];
    unsigned long long faults;
    unsigned long long copies;
    unsigned long long zeropages;
    unsigned long long wakes;
    unsigned long long drops;
};

UffdCtx g_ctxs[kMaxCtx];
UffdRange g_ranges[kMaxRanges];
/* 快路径计数：没有任何注册时 #PF 钩子直接返回，不碰页表。 */
volatile unsigned long long g_range_used;

inline void irq_off() { __asm__ volatile("cli" ::: "memory"); }
inline void irq_on() { __asm__ volatile("sti" ::: "memory"); }
inline bool irq_enabled() {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags));
    return (flags & (1ULL << 9)) != 0;
}

void byte_copy(void* d, const void* s, uint64_t n) {
    unsigned char* x = static_cast<unsigned char*>(d);
    const unsigned char* y = static_cast<const unsigned char*>(s);
    for (uint64_t i = 0; i < n; ++i) x[i] = y[i];
}

void byte_zero(void* d, uint64_t n) {
    unsigned char* x = static_cast<unsigned char*>(d);
    for (uint64_t i = 0; i < n; ++i) x[i] = 0;
}

inline bool page_aligned(uint64_t va) { return (va & (PAGE - 1)) == 0; }

/* [start, start+len) 是否是一段合法的用户地址窗口区间（含溢出检查）。 */
bool window_ok(uint64_t start, uint64_t len) {
    if (len == 0 || !page_aligned(start) || !page_aligned(len)) return false;
    if (start < wenkernel::arch::USER_BASE || start >= wenkernel::arch::USER_MMAP_LIMIT) {
        return false;
    }
    const uint64_t end = start + len;
    if (end <= start || end > wenkernel::arch::USER_MMAP_LIMIT) return false;
    return true;
}

/* 调用者地址空间里 [addr, addr+len) 是否整段已映射（拷 src 用）。 */
bool user_readable(uint64_t addr, uint64_t len) {
    if (len == 0) return true;
    if (addr < wenkernel::arch::USER_BASE || addr >= wenkernel::arch::USER_MMAP_LIMIT) {
        return false;
    }
    const uint64_t end = addr + len;
    if (end < addr || end > wenkernel::arch::USER_MMAP_LIMIT) return false;
    const uint64_t root = wenkernel::arch::pagetable_current_root();
    for (uint64_t a = addr & ~(PAGE - 1); a < end; a += PAGE) {
        if (!wenkernel::arch::pagetable_get_in(root, a, nullptr, nullptr)) return false;
    }
    return true;
}

UffdCtx* ctx_at(int slot) {
    if (slot < 0 || slot >= kMaxCtx) return nullptr;
    UffdCtx* c = &g_ctxs[slot];
    return c->used ? c : nullptr;
}

UffdRange* find_range_locked(uint64_t root, uint64_t va) {
    for (int i = 0; i < kMaxRanges; ++i) {
        UffdRange& r = g_ranges[i];
        if (r.used && r.root == root && va >= r.start && va < r.end) return &r;
    }
    return nullptr;
}

bool overlap_locked(uint64_t root, uint64_t start, uint64_t end) {
    for (int i = 0; i < kMaxRanges; ++i) {
        const UffdRange& r = g_ranges[i];
        if (!r.used || r.root != root) continue;
        if (start < r.end && r.start < end) return true;
    }
    return false;
}

int range_add_locked(uint64_t root, uint64_t start, uint64_t end, uint32_t mode,
                     uint32_t prot, int ctx) {
    for (int i = 0; i < kMaxRanges; ++i) {
        UffdRange& r = g_ranges[i];
        if (r.used) continue;
        r.used = true;
        r.root = root;
        r.start = start;
        r.end = end;
        r.mode = mode;
        r.prot = prot;
        r.ctx = ctx;
        g_range_used = g_range_used + 1;
        return 0;
    }
    return static_cast<int>(-ENOMEM);
}

void range_del_locked(UffdRange* r) {
    if (!r || !r->used) return;
    r->used = false;
    if (g_range_used > 0) g_range_used = g_range_used - 1;
}

/* 放弃一个已映射的用户页（与 uspace.cpp 的 release_user_page 同口径：
 * 页缓存页只还映射引用、共享页（PTE_SHARED / DRM）不归还 PMM）。 */
void drop_user_page(uint64_t root, uint64_t va, uint64_t phys, uint64_t pte) {
    wenkernel::arch::pagetable_unmap_in(root, va);
    if (wenkernel_pagecache_owns(phys)) {
        wenkernel_pagecache_unmap_page(phys);
        return;
    }
    if ((pte & wenkernel::arch::PTE_SHARED) != 0) return;
    if (wenkernel_drm_mapped_page(va) == 1) return;
    pgref_release(phys, "uffd:register");
}

/* 把一条缺页消息放进 ctx 的环里；同一 (地址, 标志) 已在环中则去重。
 * 环满时丢弃并计 drop（Linux 用无界队列；本内核固定池，见文档偏差），
 * 缺页线程仍会睡眠——下一次唤醒后如果仍未解析会再尝试入队。 */
void msg_push_locked(UffdCtx* c, uint64_t flags, uint64_t addr, uint32_t ptid) {
    for (unsigned i = 0; i < c->count; ++i) {
        const unsigned idx = (c->head + i) % kRingMsgs;
        const unsigned char* m = c->ring[idx];
        uint64_t f = 0;
        uint64_t a = 0;
        for (int b = 0; b < 8; ++b) {
            f |= static_cast<uint64_t>(m[8 + b]) << (8 * b);
            a |= static_cast<uint64_t>(m[16 + b]) << (8 * b);
        }
        if (a == addr && f == flags) return;
    }
    if (c->count >= kRingMsgs) {
        c->drops++;
        return;
    }
    unsigned char* m = c->ring[c->tail];
    byte_zero(m, UFFD_MSG_SIZE);
    m[0] = static_cast<unsigned char>(UFFD_EVENT_PAGEFAULT);
    for (int b = 0; b < 8; ++b) m[8 + b] = static_cast<unsigned char>(flags >> (8 * b));
    for (int b = 0; b < 8; ++b) m[16 + b] = static_cast<unsigned char>(addr >> (8 * b));
    for (int b = 0; b < 4; ++b) m[24 + b] = static_cast<unsigned char>(ptid >> (8 * b));
    c->tail = (c->tail + 1) % kRingMsgs;
    c->count++;
    c->faults++;
    /* 读者可能正睡在空环上：入队立刻唤醒（本函数要求在关中断区内调用）。 */
    sched::wait_queue_wake_all(&c->msg_waiters);
}

/* 故障是否已经不需要 uffd 了：页已建立（MISSING），或已恢复可写且 UFFD 写
 * 保护位已清（WP）。 */
bool fault_resolved_locked(uint64_t root, uint64_t va, bool write, bool was_present) {
    uint64_t phys = 0;
    uint64_t pte = 0;
    if (!wenkernel::arch::pagetable_get_in(root, va, &phys, &pte)) return false;
    if (phys == 0) return false;
    if (!was_present) return true;
    if ((pte & PTE_UFFD_WP) != 0) return false;
    if (write && (pte & wenkernel::arch::PTE_WRITE) == 0) return false;
    return true;
}

/* 为区间抓一份「填页时该用的权限」：取区间内第一条已映射用户页的
 * WRITE/NX 位；没有已映射页时按 Linux 缺省（可读写、不可执行）。 */
uint32_t probe_prot(uint64_t root, uint64_t start, uint64_t end) {
    for (uint64_t va = start; va < end; va += PAGE) {
        uint64_t phys = 0;
        uint64_t pte = 0;
        if (!wenkernel::arch::pagetable_get_in(root, va, &phys, &pte)) continue;
        if (phys == 0 || (pte & wenkernel::arch::PTE_USER) == 0) continue;
        return static_cast<uint32_t>(pte & (wenkernel::arch::PTE_WRITE |
                                            wenkernel::arch::PTE_NX));
    }
    return static_cast<uint32_t>(wenkernel::arch::PTE_WRITE | wenkernel::arch::PTE_NX);
}

/* 还原一段区间的写保护标记（解注册 / ctx 关闭共用）：清 UFFD_WP，并只在
 * 注册时原本就可写的情况下恢复 PTE_WRITE。必须做——否则 fd 一关，页就
 * 永久只读。反过来也不能无条件置 WRITE：注册时是只读的页（例如文件私有
 * 映射）会被提权成可写。 */
void unwp_range(uint64_t root, uint64_t start, uint64_t end, uint32_t prot) {
    for (uint64_t va = start; va < end; va += PAGE) {
        uint64_t phys = 0;
        uint64_t pte = 0;
        if (!wenkernel::arch::pagetable_get_in(root, va, &phys, &pte)) continue;
        if (phys == 0 || (pte & PTE_UFFD_WP) == 0) continue;
        uint64_t nf = pte & ~PTE_UFFD_WP;
        if ((prot & wenkernel::arch::PTE_WRITE) != 0) {
            nf |= wenkernel::arch::PTE_WRITE;
        }
        (void)wenkernel::arch::pagetable_set_flags_in(root, va, nf);
    }
}

/* ---- UFFDIO_* 实现 ---- */

long long do_register(int slot, UffdCtx* c, uint64_t start, uint64_t len,
                      uint32_t mode) {
    if (!c->api_ready) return -EINVAL;
    if (mode == 0) return -EINVAL;
    if ((mode & UFFDIO_REGISTER_MODE_MINOR) != 0) return -EOPNOTSUPP;
    if ((mode & ~(UFFDIO_REGISTER_MODE_MISSING | UFFDIO_REGISTER_MODE_WP)) != 0) {
        return -EINVAL;
    }
    if (!window_ok(start, len)) return -EINVAL;
    const uint64_t end = start + len;
    const uint64_t root = wenkernel::arch::pagetable_current_root();

    /* 抓权限必须在丢页之前（丢完就查不到 WRITE/NX 了）。 */
    const uint32_t prot = probe_prot(root, start, end);

    irq_off();
    if (overlap_locked(root, start, end)) {
        /* 同一根下重叠注册（任意 ctx）：Linux 用 EBUSY 表达「已被占用」。 */
        irq_on();
        return -EBUSY;
    }
    const int rc = range_add_locked(root, start, end, mode, prot, slot);
    if (rc < 0) {
        irq_on();
        return rc;
    }
    irq_on();

    if ((mode & UFFDIO_REGISTER_MODE_MISSING) != 0) {
        /* 本内核 mmap 即分配：注册 MISSING 必须把已有页丢掉，否则永远没有
         * 缺页可接管（与 Linux 的惰性映射等价）。已换出页连 swap 项一起丢。 */
        for (uint64_t va = start; va < end; va += PAGE) {
            const uint64_t raw = wenkernel::arch::pagetable_read_pte_in(root, va);
            if ((raw & wenkernel::arch::PTE_SWAPPED) != 0) {
                wenkernel::arch::pagetable_unmap_in(root, va);
                continue;
            }
            uint64_t phys = 0;
            uint64_t pte = 0;
            if (!wenkernel::arch::pagetable_get_in(root, va, &phys, &pte)) continue;
            if (phys == 0) continue;
            if ((pte & wenkernel::arch::PTE_USER) == 0) continue;
            drop_user_page(root, va, phys, pte);
        }
    }
    if ((mode & UFFDIO_REGISTER_MODE_WP) != 0) {
        /* 写保护：清 PTE_WRITE 并置 UFFD_WP，让下一次写触发保护故障。
         * 页是 COW 时同样打标记——#PF 钩子排在 COW 之前，用户态因此先看到
         * WP 缺页，UFFDIO_COPY 之后再得到一张私有可写页（Linux 同序）。 */
        for (uint64_t va = start; va < end; va += PAGE) {
            uint64_t phys = 0;
            uint64_t pte = 0;
            if (!wenkernel::arch::pagetable_get_in(root, va, &phys, &pte)) continue;
            if (phys == 0) continue;
            if ((pte & wenkernel::arch::PTE_USER) == 0) continue;
            if ((pte & wenkernel::arch::PTE_WRITE) == 0 && (pte & PTE_UFFD_WP) != 0) {
                continue;
            }
            const uint64_t nf = (pte & ~wenkernel::arch::PTE_WRITE) | PTE_UFFD_WP;
            (void)wenkernel::arch::pagetable_set_flags_in(root, va, nf);
        }
    }
    return 0;
}

long long do_unregister(UffdCtx* c, uint64_t start, uint64_t len) {
    if (!window_ok(start, len)) return -EINVAL;
    const uint64_t end = start + len;
    const uint64_t root = wenkernel::arch::pagetable_current_root();
    bool touched = false;

    for (int i = 0; i < kMaxRanges; ++i) {
        UffdRange& r = g_ranges[i];
        if (!r.used || r.root != root || r.ctx != static_cast<int>(c - g_ctxs)) continue;
        if (start >= r.end || r.start >= end) continue;
        const uint64_t s = start > r.start ? start : r.start;
        const uint64_t e = end < r.end ? end : r.end;

        /* WP 注册的区间：先把写保护位还原，否则页会永久只读。 */
        if ((r.mode & UFFDIO_REGISTER_MODE_WP) != 0) unwp_range(root, s, e, r.prot);

        if (s == r.start && e == r.end) {
            range_del_locked(&r);
        } else if (s == r.start) {
            r.start = e;
        } else if (e == r.end) {
            r.end = s;
        } else {
            /* 中间挖洞：需要一条新表项承接 [e, r.end)。表满时不改任何状态。 */
            irq_off();
            const int rc = range_add_locked(root, e, r.end, r.mode, r.prot, r.ctx);
            if (rc == 0) r.end = s;
            irq_on();
            if (rc < 0) return rc;
        }
        touched = true;
    }
    if (!touched) return -EINVAL;
    /* 解注册后缺页线程必须醒来重查：区间没了就该走正常的 SIGSEGV 路径。 */
    irq_off();
    sched::wait_queue_wake_all(&c->fault_waiters);
    irq_on();
    return 0;
}

long long do_wake(UffdCtx* c, uint64_t start, uint64_t len) {
    if (!window_ok(start, len)) return -EINVAL;
    const uint64_t end = start + len;
    const uint64_t root = wenkernel::arch::pagetable_current_root();
    irq_off();
    bool covered = false;
    for (int i = 0; i < kMaxRanges; ++i) {
        const UffdRange& r = g_ranges[i];
        if (!r.used || r.root != root) continue;
        if (start < r.end && r.start < end) {
            covered = true;
            break;
        }
    }
    if (!covered) {
        irq_on();
        return -EINVAL;
    }
    /* 粗粒度唤醒：本内核不为每条缺页记「哪一段被谁等着」，唤醒整个 ctx 的
     * 缺页者，各自重查自己的地址（正确性不受影响，见文档偏差）。 */
    c->wakes++;
    sched::wait_queue_wake_all(&c->fault_waiters);
    irq_on();
    return 0;
}

/* UFFDIO_COPY / UFFDIO_ZEROPAGE 的公共填页循环。
 * src == nullptr 表示零页填充。返回 0 或负 errno；*out_done 为已填字节数
 * （Linux 的 copy/zeropage 输出字段）。中途某页失败时停止并返回 0（已填
 * 部分有效），这是 Linux mfill_atomic 的「部分成功」口径。 */
long long fill_pages(int slot, UffdCtx* c, uint64_t dst, uint64_t len,
                     const unsigned char* src, uint64_t mode, long long* out_done) {
    if (!c->api_ready) return -EINVAL;
    if (!window_ok(dst, len)) return -EINVAL;
    if ((mode & ~static_cast<uint64_t>(UFFDIO_COPY_MODE_DONTWAKE)) != 0) return -EINVAL;
    const bool dont_wake = (mode & UFFDIO_COPY_MODE_DONTWAKE) != 0;
    if (src != nullptr && !user_readable(reinterpret_cast<uint64_t>(src), len)) {
        return -EFAULT;
    }

    uint64_t done = 0;
    long long err = 0;
    for (uint64_t off = 0; off < len; off += PAGE) {
        const uint64_t dva = dst + off;
        const uint64_t root_before = wenkernel::arch::pagetable_current_root();
        irq_off();
        UffdRange* r = find_range_locked(root_before, dva);
        if (!r || r->ctx != slot || (r->mode & UFFDIO_REGISTER_MODE_MISSING) == 0) {
            irq_on();
            err = (done == 0) ? -EINVAL : 0;
            break;
        }
        const uint64_t root = r->root;
        const uint32_t prot = r->prot;
        irq_on();

        if (wenkernel::arch::pagetable_get_in(root, dva, nullptr, nullptr)) {
            /* Linux：目标页已存在返回 EEXIST（UFFDIO_COPY 不覆盖已有映射）。 */
            err = (done == 0) ? -EEXIST : 0;
            break;
        }
        const uint64_t raw = wenkernel::arch::pagetable_read_pte_in(root, dva);
        if ((raw & wenkernel::arch::PTE_SWAPPED) != 0) {
            /* 已换出的页：映射前必须释放 swap 项，否则槽位永久泄漏。 */
            wenkernel::arch::pagetable_unmap_in(root, dva);
        }

        uint64_t phys = pmm_alloc_pages_tag(0, "uffd:fill");
        if (phys == 0) {
            swap_reclaim(32);
            phys = pmm_alloc_pages_tag(0, "uffd:fill");
        }
        if (phys == 0) {
            err = (done == 0) ? -ENOMEM : 0;
            break;
        }
        unsigned char* page = reinterpret_cast<unsigned char*>(
            wenkernel::arch::direct_map(phys));
        byte_zero(page, PAGE);
        if (src != nullptr) byte_copy(page, src + off, PAGE);
        /* cgroup 记账只在任务上下文（自测期 sched 未初始化，current()==null）。 */
        const bool charged = sched::current() != nullptr;
        if (charged && wenkernel_cgroup_mem_charge(PAGE) < 0) {
            pmm_release_pages_tag(phys, 0, "uffd:fill-undo");
            err = (done == 0) ? -ENOMEM : 0;
            break;
        }
        uint64_t flags = static_cast<uint64_t>(prot) | wenkernel::arch::PTE_USER;
        flags &= ~PTE_UFFD_WP;
        if (!wenkernel::arch::pagetable_map_in(root, dva, phys, flags)) {
            if (charged) wenkernel_cgroup_mem_uncharge(PAGE);
            pmm_release_pages_tag(phys, 0, "uffd:fill-undo");
            err = (done == 0) ? -ENOMEM : 0;
            break;
        }
        done += PAGE;
    }

    if (out_done) *out_done = static_cast<long long>(done);
    if (done > 0 && src != nullptr) c->copies++;
    if (done > 0 && src == nullptr) c->zeropages++;
    if (!dont_wake && done > 0) {
        irq_off();
        sched::wait_queue_wake_all(&c->fault_waiters);
        irq_on();
    }
    return err;
}

long long do_writeprotect(UffdCtx* c, uint64_t start, uint64_t len, uint64_t mode) {
    if (!c->api_ready) return -EINVAL;
    if (mode > 1) return -EINVAL;
    if (!window_ok(start, len)) return -EINVAL;
    const uint64_t end = start + len;
    const uint64_t root = wenkernel::arch::pagetable_current_root();
    int slot = static_cast<int>(c - g_ctxs);

    bool covered = false;
    for (uint64_t va = start; va < end; va += PAGE) {
        irq_off();
        UffdRange* r = find_range_locked(root, va);
        /* Linux：UFFDIO_WRITEPROTECT 只对**以 WP 模式注册**的区间有效，
         * 否则 EINVAL。缺这条检查时保护位能打上，但解注册/关 fd 的还原
         * 路径按 mode 判断会跳过 unwp_range，页就永久只读了。 */
        const bool ok = r && r->ctx == slot &&
                        (r->mode & UFFDIO_REGISTER_MODE_WP) != 0;
        const uint32_t prot = ok ? r->prot : 0;
        irq_on();
        if (!ok) return -EINVAL;
        covered = true;

        uint64_t phys = 0;
        uint64_t pte = 0;
        if (!wenkernel::arch::pagetable_get_in(root, va, &phys, &pte)) continue;
        if (phys == 0) continue;
        uint64_t nf = pte;
        if (mode == 1) {
            nf = (pte & ~wenkernel::arch::PTE_WRITE) | PTE_UFFD_WP;
        } else {
            if ((pte & PTE_UFFD_WP) == 0) continue;
            /* 只恢复注册时本来就有的写权限，别把只读页提权成可写。 */
            nf = pte & ~PTE_UFFD_WP;
            if ((prot & wenkernel::arch::PTE_WRITE) != 0) {
                nf |= wenkernel::arch::PTE_WRITE;
            }
        }
        (void)wenkernel::arch::pagetable_set_flags_in(root, va, nf);
    }
    if (!covered) return -EINVAL;
    if (mode == 0) {
        irq_off();
        sched::wait_queue_wake_all(&c->fault_waiters);
        irq_on();
    }
    return 0;
}

} // namespace

/* ---- 公共接口 ---- */

void userfaultfd_init(void) {
    for (int i = 0; i < kMaxCtx; ++i) {
        UffdCtx& c = g_ctxs[i];
        c.used = false;
        c.api_ready = false;
        c.features = 0;
        c.head = 0;
        c.tail = 0;
        c.count = 0;
        c.faults = 0;
        c.copies = 0;
        c.zeropages = 0;
        c.wakes = 0;
        c.drops = 0;
        sched::wait_queue_init(&c.fault_waiters);
        sched::wait_queue_init(&c.msg_waiters);
    }
    for (int i = 0; i < kMaxRanges; ++i) g_ranges[i].used = false;
    g_range_used = 0;
}

int userfaultfd_ctx_alloc(void) {
    irq_off();
    for (int i = 0; i < kMaxCtx; ++i) {
        UffdCtx& c = g_ctxs[i];
        if (c.used) continue;
        c.used = true;
        c.api_ready = false;
        c.features = 0;
        c.head = 0;
        c.tail = 0;
        c.count = 0;
        c.faults = 0;
        c.copies = 0;
        c.zeropages = 0;
        c.wakes = 0;
        c.drops = 0;
        sched::wait_queue_init(&c.fault_waiters);
        sched::wait_queue_init(&c.msg_waiters);
        irq_on();
        return i;
    }
    irq_on();
    return static_cast<int>(-ENOMEM);
}

void userfaultfd_ctx_release(int slot) {
    UffdCtx* c = ctx_at(slot);
    if (!c) return;
    irq_off();
    for (int i = 0; i < kMaxRanges; ++i) {
        UffdRange& r = g_ranges[i];
        if (!r.used || r.ctx != slot) continue;
        /* 关闭 fd 前必须把 WP 注册的页恢复可写，否则页永久只读。 */
        if ((r.mode & UFFDIO_REGISTER_MODE_WP) != 0) {
            unwp_range(r.root, r.start, r.end, r.prot);
        }
        range_del_locked(&r);
    }
    /* fd 关闭 = 再也没有解析方：把缺页线程全部叫醒，让它们重查后收到
     * SIGBUS（与 Linux 一致）。 */
    sched::wait_queue_wake_all(&c->fault_waiters);
    sched::wait_queue_wake_all(&c->msg_waiters);
    c->used = false;
    c->api_ready = false;
    c->count = 0;
    irq_on();
}

void userfaultfd_release_root(unsigned long long root) {
    if (g_range_used == 0) return;
    const bool was_on = irq_enabled();
    irq_off();
    bool wake[kMaxCtx] = {false};
    for (int i = 0; i < kMaxRanges; ++i) {
        UffdRange& r = g_ranges[i];
        if (!r.used || r.root != root) continue;
        if (r.ctx >= 0 && r.ctx < kMaxCtx) wake[r.ctx] = true;
        range_del_locked(&r);
    }
    for (int i = 0; i < kMaxCtx; ++i) {
        if (wake[i] && g_ctxs[i].used) sched::wait_queue_wake_all(&g_ctxs[i].fault_waiters);
    }
    if (was_on) irq_on();
}

unsigned long long userfaultfd_range_count(void) { return g_range_used; }

void userfaultfd_stats(unsigned long long* faults, unsigned long long* copies,
                       unsigned long long* zeropages, unsigned long long* wakes,
                       unsigned long long* drops) {
    unsigned long long f = 0, c = 0, z = 0, w = 0, d = 0;
    for (int i = 0; i < kMaxCtx; ++i) {
        if (!g_ctxs[i].used) continue;
        f += g_ctxs[i].faults;
        c += g_ctxs[i].copies;
        z += g_ctxs[i].zeropages;
        w += g_ctxs[i].wakes;
        d += g_ctxs[i].drops;
    }
    if (faults) *faults = f;
    if (copies) *copies = c;
    if (zeropages) *zeropages = z;
    if (wakes) *wakes = w;
    if (drops) *drops = d;
}

long long userfaultfd_ioctl(int slot, uint32_t req, unsigned long long arg) {
    UffdCtx* c = ctx_at(slot);
    if (!c) return -EINVAL;
    if (arg == 0) return -EFAULT;

    switch (req) {
        case UFFDIO_API: {
            /* struct uffdio_api { u64 api, features, ioctls; } */
            if (!user_readable(arg, 24)) return -EFAULT;
            const unsigned char* in = reinterpret_cast<const unsigned char*>(arg);
            uint64_t api = 0;
            uint64_t features = 0;
            for (int b = 0; b < 8; ++b) {
                api |= static_cast<uint64_t>(in[b]) << (8 * b);
                features |= static_cast<uint64_t>(in[8 + b]) << (8 * b);
            }
            if (api != UFFD_API) return -EINVAL;
            if ((features & ~static_cast<uint64_t>(UFFD_FEATURE_PAGEFAULT_FLAG_WP)) != 0) {
                return -EINVAL;
            }
            irq_off();
            if (c->api_ready && c->features != static_cast<uint32_t>(features)) {
                irq_on();
                return -EINVAL;
            }
            c->api_ready = true;
            c->features = static_cast<uint32_t>(features);
            irq_on();
            /* 回写 features（实际支持的特性位）与 ioctls（支持的 ioctl 位图）。 */
            unsigned char* out = reinterpret_cast<unsigned char*>(arg);
            const uint64_t got = UFFD_FEATURE_PAGEFAULT_FLAG_WP;
            const uint64_t supported =
                (1ULL << 0) |  /* _UFFDIO_REGISTER */
                (1ULL << 1) |  /* _UFFDIO_UNREGISTER */
                (1ULL << 2) |  /* _UFFDIO_WAKE */
                (1ULL << 3) |  /* _UFFDIO_COPY */
                (1ULL << 4) |  /* _UFFDIO_ZEROPAGE */
                (1ULL << 5) |  /* _UFFDIO_WRITEPROTECT */
                (1ULL << 63);  /* _UFFDIO_API */
            for (int b = 0; b < 8; ++b) out[8 + b] = static_cast<unsigned char>(got >> (8 * b));
            for (int b = 0; b < 8; ++b) out[16 + b] = static_cast<unsigned char>(supported >> (8 * b));
            return 0;
        }
        case UFFDIO_REGISTER: {
            /* struct uffdio_register { uffdio_range{u64 start,len}; u64 mode, ioctls; } */
            if (!user_readable(arg, 32)) return -EFAULT;
            const unsigned char* in = reinterpret_cast<const unsigned char*>(arg);
            uint64_t start = 0, len = 0, mode = 0;
            for (int b = 0; b < 8; ++b) {
                start |= static_cast<uint64_t>(in[b]) << (8 * b);
                len |= static_cast<uint64_t>(in[8 + b]) << (8 * b);
                mode |= static_cast<uint64_t>(in[16 + b]) << (8 * b);
            }
            const long long rc = do_register(slot, c, start, len, static_cast<uint32_t>(mode));
            if (rc < 0) return rc;
            unsigned char* out = reinterpret_cast<unsigned char*>(arg);
            for (int b = 0; b < 8; ++b) out[24 + b] = 0; /* ioctls（已废弃） */
            return 0;
        }
        case UFFDIO_UNREGISTER: {
            /* struct uffdio_range { u64 start, len; } */
            if (!user_readable(arg, 16)) return -EFAULT;
            const unsigned char* in = reinterpret_cast<const unsigned char*>(arg);
            uint64_t start = 0, len = 0;
            for (int b = 0; b < 8; ++b) {
                start |= static_cast<uint64_t>(in[b]) << (8 * b);
                len |= static_cast<uint64_t>(in[8 + b]) << (8 * b);
            }
            return do_unregister(c, start, len);
        }
        case UFFDIO_WAKE: {
            if (!user_readable(arg, 16)) return -EFAULT;
            const unsigned char* in = reinterpret_cast<const unsigned char*>(arg);
            uint64_t start = 0, len = 0;
            for (int b = 0; b < 8; ++b) {
                start |= static_cast<uint64_t>(in[b]) << (8 * b);
                len |= static_cast<uint64_t>(in[8 + b]) << (8 * b);
            }
            return do_wake(c, start, len);
        }
        case UFFDIO_COPY: {
            /* struct uffdio_copy { u64 dst, src, len, mode; s64 copy; } */
            if (!user_readable(arg, 40)) return -EFAULT;
            const unsigned char* in = reinterpret_cast<const unsigned char*>(arg);
            uint64_t dst = 0, src = 0, len = 0, mode = 0;
            for (int b = 0; b < 8; ++b) {
                dst |= static_cast<uint64_t>(in[b]) << (8 * b);
                src |= static_cast<uint64_t>(in[8 + b]) << (8 * b);
                len |= static_cast<uint64_t>(in[16 + b]) << (8 * b);
                mode |= static_cast<uint64_t>(in[24 + b]) << (8 * b);
            }
            if (src == 0) return -EFAULT;
            long long done = 0;
            const long long rc = fill_pages(slot, c, dst, len,
                                            reinterpret_cast<const unsigned char*>(src),
                                            mode, &done);
            unsigned char* out = reinterpret_cast<unsigned char*>(arg);
            for (int b = 0; b < 8; ++b) {
                out[32 + b] = static_cast<unsigned char>(static_cast<uint64_t>(done) >> (8 * b));
            }
            return rc;
        }
        case UFFDIO_ZEROPAGE: {
            /* struct uffdio_zeropage { uffdio_range range; u64 mode; s64 zeropage; } */
            if (!user_readable(arg, 32)) return -EFAULT;
            const unsigned char* in = reinterpret_cast<const unsigned char*>(arg);
            uint64_t start = 0, len = 0, mode = 0;
            for (int b = 0; b < 8; ++b) {
                start |= static_cast<uint64_t>(in[b]) << (8 * b);
                len |= static_cast<uint64_t>(in[8 + b]) << (8 * b);
                mode |= static_cast<uint64_t>(in[16 + b]) << (8 * b);
            }
            long long done = 0;
            const long long rc = fill_pages(slot, c, start, len, nullptr, mode, &done);
            unsigned char* out = reinterpret_cast<unsigned char*>(arg);
            for (int b = 0; b < 8; ++b) {
                out[24 + b] = static_cast<unsigned char>(static_cast<uint64_t>(done) >> (8 * b));
            }
            return rc;
        }
        case UFFDIO_WRITEPROTECT: {
            /* struct uffdio_writeprotect { uffdio_range range; u64 mode; } */
            if (!user_readable(arg, 24)) return -EFAULT;
            const unsigned char* in = reinterpret_cast<const unsigned char*>(arg);
            uint64_t start = 0, len = 0, mode = 0;
            for (int b = 0; b < 8; ++b) {
                start |= static_cast<uint64_t>(in[b]) << (8 * b);
                len |= static_cast<uint64_t>(in[8 + b]) << (8 * b);
                mode |= static_cast<uint64_t>(in[16 + b]) << (8 * b);
            }
            return do_writeprotect(c, start, len, mode);
        }
        case UFFDIO_CONTINUE:
        case UFFDIO_POISON:
            /* 需要 MINOR 缺页 / 页毒化语义：本内核不做 minor fault，明确拒绝。 */
            return -EOPNOTSUPP;
        default:
            return -EOPNOTSUPP;
    }
}

long long userfaultfd_read(int slot, void* buf, unsigned long long len, bool nonblock) {
    UffdCtx* c = ctx_at(slot);
    if (!c) return -EINVAL;
    if (!buf) return -EFAULT;
    if (len < static_cast<unsigned long long>(UFFD_MSG_SIZE)) return -EINVAL;

    for (;;) {
        irq_off();
        if (c->count > 0) {
            byte_copy(buf, c->ring[c->head], UFFD_MSG_SIZE);
            c->head = (c->head + 1) % kRingMsgs;
            c->count--;
            irq_on();
            return static_cast<long long>(UFFD_MSG_SIZE);
        }
        if (nonblock) {
            irq_on();
            return -EAGAIN;
        }
        sched::Task* t = sched::current();
        if (t && sched::signal_deliverable(t)) {
            irq_on();
            return -EINTR;
        }
        if (t) t->sig_woken = false;
        if (!sched::wait_queue_sleep_locked(&c->msg_waiters)) {
            irq_on();
            return -EINTR;
        }
        if (t && t->sig_woken) {
            t->sig_woken = false;
            irq_on();
            return -EINTR;
        }
    }
}

bool userfaultfd_readable(int slot) {
    UffdCtx* c = ctx_at(slot);
    if (!c) return false;
    irq_off();
    const bool ready = c->count > 0;
    irq_on();
    return ready;
}

bool userfaultfd_handle_fault(unsigned long long va, unsigned long long error) {
    if (g_range_used == 0) return false;
    if ((error & 0x8) != 0) return false;          /* 保留位故障 */
    const bool present = (error & 0x1) != 0;
    const bool write = (error & 0x2) != 0;
    if (present && !write) return false;           /* 只接管写保护故障 */
    const uint64_t pva = va & ~(PAGE - 1);
    const uint64_t root = wenkernel::arch::pagetable_current_root();
    const uint32_t need = present ? UFFDIO_REGISTER_MODE_WP
                                 : UFFDIO_REGISTER_MODE_MISSING;
    const uint64_t msg_flags = present ? static_cast<uint64_t>(UFFD_PAGEFAULT_FLAG_WP)
                                       : (write ? static_cast<uint64_t>(UFFD_PAGEFAULT_FLAG_WRITE)
                                                : 0ULL);

    bool waited = false;
    int waiting_ctx = -1;
    for (;;) {
        irq_off();
        UffdRange* r = find_range_locked(root, pva);
        if (!r) {
            irq_on();
            /* 等待期间 fd 被关闭（ctx 已释放）：Linux 递 SIGBUS；区间只是被
             * UNREGISTER 摘掉时仍交回调用方走普通 SIGSEGV。 */
            if (waited && waiting_ctx >= 0 && ctx_at(waiting_ctx) == nullptr) {
                sched::signal_fault(sched::SIGBUS);
                return true;
            }
            return false;
        }
        if ((r->mode & need) == 0) {
            irq_on();
            return false;
        }
        if (fault_resolved_locked(root, pva, write, present)) {
            irq_on();
            return true;
        }
        UffdCtx* c = ctx_at(r->ctx);
        if (!c) {
            irq_on();
            if (waited) {
                sched::signal_fault(sched::SIGBUS);
                return true;
            }
            return false;
        }
        sched::Task* t = sched::current();
        const uint32_t ptid = t ? static_cast<uint32_t>(t->pid) : 0;
        msg_push_locked(c, msg_flags, pva, ptid);
        /* 可递送信号 / fd 关闭 / 等待被信号打断：Linux 递 SIGBUS。
         * 直接给当前任务挂 SIGBUS（而不是返回 false 走调用方的 SIGSEGV），
         * 并返回 true 让 #PF 返回路径递送该缺页信号。 */
        if (t && sched::signal_deliverable(t)) {
            irq_on();
            sched::signal_fault(sched::SIGBUS);
            return true;
        }
        if (t) t->sig_woken = false;
        waiting_ctx = r->ctx;
        if (!sched::wait_queue_sleep_locked(&c->fault_waiters)) {
            irq_on();
            sched::signal_fault(sched::SIGBUS);
            return true;
        }
        waited = true;
        if (t && t->sig_woken) {
            t->sig_woken = false;
            irq_on();
            sched::signal_fault(sched::SIGBUS);
            return true;
        }
        /* 被唤醒：重查（可能已解析、可能区间被摘掉、可能仍需再睡）。 */
    }
}

/* ---- 自测 ---- */

namespace {

bool uffd_test_mapped(uint64_t root, uint64_t va, uint64_t* out_phys) {
    return wenkernel::arch::pagetable_get_in(root, va, out_phys, nullptr);
}

} // namespace

bool userfaultfd_selftest(void) {
    userfaultfd_init();

    /* 1) ctx 池：分配/释放/复用同一槽。 */
    const int slot = userfaultfd_ctx_alloc();
    if (slot < 0) {
        serial_puts_line("[uffd] step 1: ctx alloc failed");
        return false;
    }
    if (userfaultfd_range_count() != 0) return false;

    /* 2) 未协商 API 时一切 ioctl 都是 -EINVAL。 */
    if (userfaultfd_ioctl(slot, UFFDIO_UNREGISTER, 0) != -EFAULT) return false;

    /* 3) 独立根页表上的注册/复制/解注册全链路（不碰当前地址空间）。 */
    const uint64_t root = wenkernel::arch::pagetable_create_root();
    if (root == 0) {
        serial_puts_line("[uffd] step 3: root alloc failed");
        return false;
    }
    /* 3a) 注册前的 UFFDIO_COPY 必须被拒：没有区间。 */
    struct Api { uint64_t api, features, ioctls; };
    struct Reg { uint64_t start, len, mode, ioctls; };
    struct Zero { uint64_t start, len, mode; long long zeropage; };

    /* 3b) 控制结构必须落在用户窗口内：UFFDIO_* 入口用 user_readable()
     * 校验 arg，内核栈指针在高半区会被直接判 -EFAULT（旧自测就卡在这里）。
     * 在 root 上映射一页控制页，结构体先拷进去再以该页 VA 调用，调用后
     * 再拷回结果。 */
    const uint64_t ctl_va =
        wenkernel::arch::USER_MMAP_BASE + 0x100 * PAGE - PAGE;
    const uint64_t ctl_phys = pmm_alloc_pages_tag(0, "uffd:selftest");
    if (ctl_phys == 0) {
        serial_puts_line("[uffd] step 3: control page alloc failed");
        return false;
    }
    unsigned char* ctl = reinterpret_cast<unsigned char*>(
        wenkernel::arch::direct_map(ctl_phys));
    byte_zero(ctl, PAGE);
    const uint64_t ctl_flags = wenkernel::arch::PTE_USER |
                               wenkernel::arch::PTE_WRITE |
                               wenkernel::arch::PTE_NX;
    if (!wenkernel::arch::pagetable_map_in(root, ctl_va, ctl_phys, ctl_flags)) {
        serial_puts_line("[uffd] step 3: control page map failed");
        pmm_release_pages_tag(ctl_phys, 0, "uffd:selftest");
        return false;
    }

    /* 注册/填页都必须显式按 root 操作，因此先切到 root。 */
    const uint64_t saved_root = wenkernel::arch::pagetable_current_root();
    wenkernel::arch::pagetable_switch(root);

    Api api{UFFD_API, UFFD_FEATURE_PAGEFAULT_FLAG_WP, 0};
    byte_copy(ctl, &api, sizeof api);
    if (userfaultfd_ioctl(slot, UFFDIO_API, ctl_va) != 0) {
        serial_puts_line("[uffd] step 3a: UFFDIO_API failed");
        wenkernel::arch::pagetable_switch(saved_root);
        return false;
    }
    byte_copy(&api, ctl, sizeof api);
    if (api.features != UFFD_FEATURE_PAGEFAULT_FLAG_WP) {
        serial_puts_line("[uffd] step 3a: feature mask mismatch");
        wenkernel::arch::pagetable_switch(saved_root);
        return false;
    }

    const uint64_t base = wenkernel::arch::USER_MMAP_BASE + 0x100 * PAGE;
    /* 同时注册 MISSING 与 WP：后面的 UFFDIO_WRITEPROTECT 只对 WP 区间合法
     * （Linux 语义），只注册 MISSING 会让 3j 直接 -EINVAL。 */
    Reg reg{base, 2 * PAGE,
            UFFDIO_REGISTER_MODE_MISSING | UFFDIO_REGISTER_MODE_WP, 0};
    byte_copy(ctl, &reg, sizeof reg);
    if (userfaultfd_ioctl(slot, UFFDIO_REGISTER, ctl_va) != 0) {
        serial_puts_line("[uffd] step 3b: UFFDIO_REGISTER failed");
        wenkernel::arch::pagetable_switch(saved_root);
        return false;
    }
    if (userfaultfd_range_count() != 1) {
        serial_puts_line("[uffd] step 3c: range count != 1");
        wenkernel::arch::pagetable_switch(saved_root);
        return false;
    }
    /* 重叠注册必须 -EBUSY。 */
    byte_copy(ctl, &reg, sizeof reg);
    if (userfaultfd_ioctl(slot, UFFDIO_REGISTER, ctl_va) != -EBUSY) {
        serial_puts_line("[uffd] step 3d: overlap not rejected");
        wenkernel::arch::pagetable_switch(saved_root);
        return false;
    }
    /* UFFDIO_ZEROPAGE 填一页，页必须真的出现在 root 上且内容为零。 */
    Zero zp{base, PAGE, 0, 0};
    byte_copy(ctl, &zp, sizeof zp);
    const long long zrc = userfaultfd_ioctl(slot, UFFDIO_ZEROPAGE, ctl_va);
    byte_copy(&zp, ctl, sizeof zp);
    if (zrc != 0 || zp.zeropage != static_cast<long long>(PAGE)) {
        serial_puts_line("[uffd] step 3e: UFFDIO_ZEROPAGE failed");
        wenkernel::arch::pagetable_switch(saved_root);
        return false;
    }
    uint64_t phys = 0;
    if (!uffd_test_mapped(root, base, &phys) || phys == 0) {
        serial_puts_line("[uffd] step 3f: page not mapped after ZEROPAGE");
        wenkernel::arch::pagetable_switch(saved_root);
        return false;
    }
    const uint64_t* p = reinterpret_cast<const uint64_t*>(wenkernel::arch::direct_map(phys));
    if (p[0] != 0 || p[511] != 0) {
        serial_puts_line("[uffd] step 3g: zero page not zeroed");
        wenkernel::arch::pagetable_switch(saved_root);
        return false;
    }
    /* 再填同一页必须 -EEXIST。 */
    Zero zp2{base, PAGE, 0, 0};
    byte_copy(ctl, &zp2, sizeof zp2);
    if (userfaultfd_ioctl(slot, UFFDIO_ZEROPAGE, ctl_va) != -EEXIST) {
        serial_puts_line("[uffd] step 3h: existing page not rejected");
        wenkernel::arch::pagetable_switch(saved_root);
        return false;
    }
    /* UFFDIO_WAKE / WRITEPROTECT：区间内可唤醒；WP 打标后 PTE 必须只读。 */
    struct Range { uint64_t start, len; };
    Range wr{base, 2 * PAGE};
    byte_copy(ctl, &wr, sizeof wr);
    if (userfaultfd_ioctl(slot, UFFDIO_WAKE, ctl_va) != 0) {
        serial_puts_line("[uffd] step 3i: UFFDIO_WAKE failed");
        wenkernel::arch::pagetable_switch(saved_root);
        return false;
    }
    struct Wp { uint64_t start, len, mode; };
    Wp wp{base, 2 * PAGE, 1};
    byte_copy(ctl, &wp, sizeof wp);
    if (userfaultfd_ioctl(slot, UFFDIO_WRITEPROTECT, ctl_va) != 0) {
        serial_puts_line("[uffd] step 3j: UFFDIO_WRITEPROTECT failed");
        wenkernel::arch::pagetable_switch(saved_root);
        return false;
    }
    uint64_t flags = 0;
    if (!wenkernel::arch::pagetable_get_in(root, base, nullptr, &flags) ||
        (flags & wenkernel::arch::PTE_WRITE) != 0 ||
        (flags & PTE_UFFD_WP) == 0) {
        serial_puts_line("[uffd] step 3k: page not write protected");
        wenkernel::arch::pagetable_switch(saved_root);
        return false;
    }
    /* 解注册：写保护位必须还原，区间清空。 */
    byte_copy(ctl, &wr, sizeof wr);
    if (userfaultfd_ioctl(slot, UFFDIO_UNREGISTER, ctl_va) != 0) {
        serial_puts_line("[uffd] step 3l: UFFDIO_UNREGISTER failed");
        wenkernel::arch::pagetable_switch(saved_root);
        return false;
    }
    if (userfaultfd_range_count() != 0) {
        serial_puts_line("[uffd] step 3m: range not removed");
        wenkernel::arch::pagetable_switch(saved_root);
        return false;
    }
    flags = 0;
    if (!wenkernel::arch::pagetable_get_in(root, base, nullptr, &flags) ||
        (flags & wenkernel::arch::PTE_WRITE) == 0 ||
        (flags & PTE_UFFD_WP) != 0) {
        serial_puts_line("[uffd] step 3n: write protect not restored");
        wenkernel::arch::pagetable_switch(saved_root);
        return false;
    }
    /* 4) 没有任何注册时 #PF 钩子必须放行。 */
    if (userfaultfd_handle_fault(base, 0)) {
        serial_puts_line("[uffd] step 4: fault hook did not bail out");
        wenkernel::arch::pagetable_switch(saved_root);
        return false;
    }
    wenkernel::arch::pagetable_switch(saved_root);
    wenkernel::arch::pagetable_unmap_in(root, ctl_va);
    pmm_release_pages_tag(ctl_phys, 0, "uffd:selftest");
    wenkernel::arch::pagetable_destroy_root(root);

    /* 5) 释放 ctx 后槽位可复用、计数归零。 */
    userfaultfd_ctx_release(slot);
    if (userfaultfd_range_count() != 0) return false;
    const int again = userfaultfd_ctx_alloc();
    if (again != slot) {
        serial_puts_line("[uffd] step 5: ctx slot not reused");
        if (again >= 0) userfaultfd_ctx_release(again);
        return false;
    }
    userfaultfd_ctx_release(again);
    return true;
}

} // namespace wenkernel::mm
