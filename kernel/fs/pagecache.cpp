/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/fs/pagecache.h"

#include "kernel/lib/memory.h"
#include "kernel/mm/pmm.h"
#include "kernel/mm/pgref.h"
#include "kernel/mm/rmap.h"
#include "kernel/mm/swap.h"
#include "arch/x86_64/mm/pagetable.h"
#include "kernel/sched/task.h"
#include "kernel/sched/sched.h"
#include "kernel/time/timer.h"
#include "config/serial.h"



namespace wenkernel::pcache {

using wenkernel::arch::PTE_DIRTY;
using wenkernel::arch::direct_map;

namespace {

constexpr uint64_t kPageBytes = 4096;
/* 页缓存槽位上限。原 4096 页（16 MiB）在 Debian systemd 动态链接时不够：
 * glibc ld.so 把每个共享库整文件映射一遍（PROT_READ）再按段 MAP_FIXED 覆盖，
 * 被映射的页 pgref>1 无法被 evict_one 淘汰；libc、libsystemd-shared/core、
 * libcrypto 等 14 个库累计约 3300 页，libcrypto.so.3 再要 1596 页时槽位耗尽，
 * mmap 返回 -ENOMEM，ld.so 报 "failed to map segment from shared object"。
 * 放大到 32768（最多 128 MiB 物理页，按需分配；s_owner 是 uint16_t，槽位
 * 下标 +1 必须 <= 65535，故上限不能超过 65534）。 */
constexpr unsigned kMaxCachePages = 32768;
constexpr unsigned kBuckets = 1024;
constexpr unsigned kMaxSb = 8;
constexpr unsigned kMaxSizeHints = 256;
constexpr unsigned kReadaheadPages = 4;
constexpr unsigned kMaxTrackedPages = 1u << 20; /* 与 pmm 的 MAX_PAGES 一致 */
constexpr unsigned long long kFlushPeriodMs = 200;
constexpr unsigned long long kFlushAgeMs = 2000;

/* 页状态机。旧实现用「used + valid==0 表示未装入」这套隐式约定，结果是
 * 读盘线程把页先插进哈希、后填内容，并发的第二个读者看到 valid==0 就当作
 * 越过 EOF，把页 page_drop 掉——读盘线程随后往已归还的物理页写数据
 * （direct_map(0) 直接踩低端内存）。显式状态让「正在装入」和「装入完成且
 * 为空」可区分：前者必须等待，后者才是 EOF。 */
enum : uint8_t {
    PC_FREE = 0,   /* 槽位空闲 */
    PC_LOADING = 1,/* 已占位、正读盘；内容不可用，读者必须等 */
    PC_READY = 2,  /* 内容可用（valid 才是可信的有效字节数） */
    PC_DEAD = 3,   /* 已从哈希摘除但仍有使用者，等最后一个 page_put 释放 */
};

struct CachePage {
    wenkernel_vfs_superblock* sb;
    uint64_t ino;
    uint64_t index;
    uint64_t phys;
    uint64_t dirty_at;
    uint64_t load_at; /* 进入 PC_LOADING 的时刻（tick），用于超时兜底 */
    uint32_t valid; /* 页内有效字节数 0..4096 */
    uint32_t next;  /* 哈希链（下标 + 1），0 = 结束 */
    uint8_t state;  /* PC_* */
    uint16_t users; /* 正在持有该 CachePage* 的线程数（锁内增减） */
    bool used;      /* == (state != PC_FREE)；保留以兼容既有扫描循环 */
    bool dirty;
    bool ref; /* clock 二次机会位 */
};

struct SizeHint {
    wenkernel_vfs_superblock* sb;
    uint64_t ino;
    uint64_t size;
    bool valid;
    bool used;
};

CachePage s_pages[kMaxCachePages];
uint32_t s_bucket[kBuckets];
SizeHint s_hints[kMaxSizeHints];
wenkernel_vfs_superblock* s_attached[kMaxSb];
/* phys 页号 → 缓存页下标 + 1（0 = 不是缓存页）。swap 的候选判定与 munmap
 * 的脏位收割每页都要问，线性扫 4096 条太贵，这里 O(1)。2 MiB .bss。 */
uint16_t s_owner[kMaxTrackedPages];
unsigned s_used = 0;
unsigned s_hand = 0;
unsigned long long s_hits = 0;
unsigned long long s_misses = 0;
unsigned long long s_written = 0;
/* 脏页计数与限流：脏页超过 kDirtyLimitPages 时写路径同步回写，把
 * 脏页量压回阈值以下——这就是「dirty 回写限流」的内核侧实现。 */
unsigned long long s_dirty_pages = 0;

/* 页缓存元数据锁（哈希链、槽位、计数、页状态/使用者）。
 *
 * 只保护元数据，**绝不覆盖块 IO**：读盘/回写都在锁外进行，锁内只做
 * 指针与计数更新。语义与 pmm/blk 的写法一致：关中断后 trylock，失败
 * 就开中断 + pause 重试（避免长时间关中断）。
 * 与 pmm 的锁序：pc_lock → pmm_lock（page_drop 会经 pgref 归还物理页），
 * 反向不存在。 */
int s_pc_lock = 0;

inline unsigned long long pc_irq_save() {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags) : : "memory");
    __asm__ volatile("cli" ::: "memory");
    return flags;
}

inline void pc_irq_restore(unsigned long long flags) {
    if ((flags & (1ULL << 9)) != 0) {
        __asm__ volatile("sti" ::: "memory");
    }
}

inline unsigned long long pc_lock_acquire() {
    unsigned long long spins = 0;
    for (;;) {
        const unsigned long long flags = pc_irq_save();
        if (!__atomic_test_and_set(&s_pc_lock, __ATOMIC_ACQUIRE)) {
            return flags;
        }
        pc_irq_restore(flags);
        __asm__ volatile("pause" ::: "memory");
        /* M36 诊断：锁被长期占住说明持锁者被换出/死锁（单核下此处是关中断
         * 上下文自旋，不打日志就整机静默）。 */
        if (++spins == 200000000ULL) {
            serial_write_str("[pc] lock spin stuck\r\n");
        }
    }
}

inline void pc_lock_release(unsigned long long flags) {
    __atomic_store_n(&s_pc_lock, 0, __ATOMIC_RELEASE);
    pc_irq_restore(flags);
}

/* LOADING 页的最长自旋次数：超过就让出 CPU，避免在单核上把等待者
 * 转成纯忙等（装载者需要 CPU 才能把页装完）。 */
constexpr unsigned kPcSpinLimit = 512;
/* 前向声明：page_drop / harvest 在定义之前就要用。 */
void clear_dirty(CachePage* p);
void mark_dirty(CachePage* p);
void page_drop_locked(CachePage* p, const char* tag);
void page_retire_locked(CachePage* p, const char* tag);
void page_put_locked(CachePage* p);
void page_put(CachePage* p);
unsigned long long s_evicted = 0;
bool s_inited = false;

inline uint16_t* owner_slot(uint64_t phys) {
    const uint64_t i = phys >> 12;
    if (i >= kMaxTrackedPages) {
        return nullptr;
    }
    return &s_owner[i];
}

inline bool bytes_equal(const void* a, const void* b, uint64_t n) {
    const auto* pa = static_cast<const unsigned char*>(a);
    const auto* pb = static_cast<const unsigned char*>(b);
    for (uint64_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) {
            return false;
        }
    }
    return true;
}

inline unsigned bucket_of(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t index) {
    uint64_t h = reinterpret_cast<uint64_t>(sb) >> 4;
    h ^= ino * 0x9E3779B97F4A7C15ULL;
    h ^= index * 0xC2B2AE3D27D4EB4FULL;
    h ^= h >> 29;
    return static_cast<unsigned>(h & (kBuckets - 1));
}

inline unsigned char* page_data(const CachePage& p) {
    return reinterpret_cast<unsigned char*>(direct_map(p.phys));
}

SizeHint* hint_find(wenkernel_vfs_superblock* sb, uint64_t ino) {
    for (unsigned i = 0; i < kMaxSizeHints; i++) {
        SizeHint& h = s_hints[i];
        if (h.used && h.sb == sb && h.ino == ino) {
            return &h;
        }
    }
    return nullptr;
}

void hint_set(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t size) {
    SizeHint* h = hint_find(sb, ino);
    if (h == nullptr) {
        for (unsigned i = 0; i < kMaxSizeHints; i++) {
            if (!s_hints[i].used) {
                h = &s_hints[i];
                h->used = true;
                h->sb = sb;
                h->ino = ino;
                break;
            }
        }
    }
    if (h != nullptr) {
        h->size = size;
        h->valid = true;
    }
}

void hint_grow(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t size) {
    SizeHint* h = hint_find(sb, ino);
    if (h == nullptr || !h->valid || h->size < size) {
        hint_set(sb, ino, size);
    }
}

void hint_drop(wenkernel_vfs_superblock* sb, uint64_t ino) {
    SizeHint* h = hint_find(sb, ino);
    if (h != nullptr) {
        h->used = false;
        h->valid = false;
    }
}

CachePage* page_find(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t index) {
    for (uint32_t cur = s_bucket[bucket_of(sb, ino, index)]; cur != 0;
         cur = s_pages[cur - 1].next) {
        CachePage& p = s_pages[cur - 1];
        if (p.used && p.sb == sb && p.ino == ino && p.index == index) {
            return &p;
        }
    }
    return nullptr;
}

unsigned page_index(const CachePage* p) {
    return static_cast<unsigned>(p - s_pages);
}

void hash_insert(CachePage* p) {
    const unsigned b = bucket_of(p->sb, p->ino, p->index);
    p->next = s_bucket[b];
    s_bucket[b] = page_index(p) + 1;
}

void hash_remove(CachePage* p) {
    const unsigned b = bucket_of(p->sb, p->ino, p->index);
    uint32_t prev = 0;
    for (uint32_t cur = s_bucket[b]; cur != 0; cur = s_pages[cur - 1].next) {
        CachePage& e = s_pages[cur - 1];
        if (&e == p) {
            if (prev == 0) {
                s_bucket[b] = e.next;
            } else {
                s_pages[prev - 1].next = e.next;
            }
            e.next = 0;
            return;
        }
        prev = cur;
    }
}

/* 释放一个缓存槽（调用方必须持锁）。 */
void page_drop_locked(CachePage* p, const char* tag) {
    hash_remove(p);
    if (p->phys != 0) {
        uint16_t* o = owner_slot(p->phys);
        if (o != nullptr && *o == page_index(p) + 1) {
            *o = 0;
        }
        /* 归还页缓存自己那 1 份引用。pgref_release 的语义是「放弃一页」的统一
         * 出口：减完**一个所有者都不剩**才 pmm_release_pages_tag，否则只递减。
         * 所以页仍被映射（S == 2 = 缓存 + 1 个映射者）时这里只递减、页依然
         * 活着（truncate/invalidate 踢掉一个仍在被映射的页正是这个场景）。 */
        wenkernel::mm::pgref_release(p->phys, tag);
        p->phys = 0;
    }
    p->state = PC_FREE;
    p->users = 0;
    p->used = false;
    p->sb = nullptr;
    p->ino = 0;
    p->index = 0;
    p->valid = 0;
    p->load_at = 0;
    clear_dirty(p);
    p->ref = false;
    if (s_used > 0) {
        s_used--;
    }
}

void page_drop(CachePage* p, const char* tag) {
    const unsigned long long flags = pc_lock_acquire();
    if (p->state == PC_FREE) {
        pc_lock_release(flags);
        return;
    }
    page_drop_locked(p, tag);
    pc_lock_release(flags);
}

/* 请求丢弃一页（调用方必须持锁）。仍有使用者时不能立刻归还物理页——
 * 那个线程正拿着 CachePage* 读写页内容。做法是从哈希摘除并标记 PC_DEAD：
 * 新查找立刻 miss（截断/失效的语义成立），最后一个 page_put 再做真正的
 * 释放。正在 LOADING 的页跳过：装载者会把它变成 READY，之后由淘汰/截断
 * 处理；提前回收会让装载线程写已释放的物理页。 */
void page_retire_locked(CachePage* p, const char* tag) {
    if (p->state == PC_FREE || p->state == PC_DEAD) {
        return;
    }
    if (p->state == PC_LOADING) {
        return;
    }
    hash_remove(p);
    if (p->users == 0) {
        page_drop_locked(p, tag);
        return;
    }
    p->state = PC_DEAD;
    p->used = true;
}

void page_retire(CachePage* p, const char* tag) {
    const unsigned long long flags = pc_lock_acquire();
    page_retire_locked(p, tag);
    pc_lock_release(flags);
}

/* 退一个「使用者」引用（调用方必须持锁）。 */
void page_put_locked(CachePage* p) {
    if (p->users == 0) {
        return;
    }
    p->users--;
    if (p->users == 0 && p->state == PC_DEAD) {
        page_drop_locked(p, "pc:dead");
    }
}

void page_put(CachePage* p) {
    if (p == nullptr) {
        return;
    }
    const unsigned long long flags = pc_lock_acquire();
    page_put_locked(p);
    pc_lock_release(flags);
}

/* 取一页并 pin 住（users++），用完必须 page_put。 */
bool page_pin(CachePage* p) {
    if (p == nullptr) {
        return false;
    }
    const unsigned long long flags = pc_lock_acquire();
    if (p->state != PC_READY) {
        pc_lock_release(flags);
        return false;
    }
    p->users++;
    pc_lock_release(flags);
    return true;
}

bool attached_impl(wenkernel_vfs_superblock* sb) {
    if (sb == nullptr) {
        return false;
    }
    for (unsigned i = 0; i < kMaxSb; i++) {
        if (s_attached[i] == sb) {
            return true;
        }
    }
    return false;
}

void detach_impl(wenkernel_vfs_superblock* sb) {
    for (unsigned i = 0; i < kMaxSb; i++) {
        if (s_attached[i] == sb) {
            s_attached[i] = nullptr;
        }
    }
}

/* 收割映射在页上的 PTE 脏位：MAP_SHARED 的写入只体现在页表里，
 * 回写前必须把脏位抄进缓存页的 dirty 标记。顺手清位，避免每轮重复回写。 */
struct HarvestCtx {
    bool dirty;
};

bool harvest_cb(void* ctx, uint64_t root, uint64_t va) {
    HarvestCtx* c = static_cast<HarvestCtx*>(ctx);
    const uint64_t pte = wenkernel::arch::pagetable_read_pte_in(root, va);
    if ((pte & PTE_DIRTY) != 0) {
        c->dirty = true;
        wenkernel::arch::pagetable_write_pte_in(root, va, pte & ~PTE_DIRTY);
    }
    return true;
}

void harvest(CachePage* p) {
    if (p->phys == 0) {
        return;
    }
    if (wenkernel::mm::pgref_count(p->phys) <= 1) {
        return; /* 没有映射者：脏位只可能来自缓存自身的写路径 */
    }
    HarvestCtx c = {false};
    wenkernel::mm::rmap_foreach(p->phys, harvest_cb, &c);
    if (c.dirty) {
        mark_dirty(p);
    }
}

/* 把一个页标为干净并更新脏页计数。计数用原子操作维护：写路径在锁外
 * 调用它们（持锁的扫描路径也调用），普通 ++/-- 会丢计数。 */
void clear_dirty(CachePage* p) {
    if (p->dirty) {
        p->dirty = false;
        unsigned long long v = __atomic_load_n(&s_dirty_pages, __ATOMIC_RELAXED);
        while (v > 0 &&
               !__atomic_compare_exchange_n(&s_dirty_pages, &v, v - 1, false,
                                            __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
        }
    }
    p->dirty_at = 0;
}

void mark_dirty(CachePage* p) {
    if (!p->dirty) {
        __atomic_add_fetch(&s_dirty_pages, 1, __ATOMIC_RELAXED);
    }
    p->dirty = true;
    if (p->dirty_at == 0) {
        p->dirty_at = wenkernel::time::timer_ticks();
    }
}

/* 回写已 pin 的页（调用方持有 users 引用）。 */
int flush_page_pinned(CachePage* p) {
    harvest(p);
    if (!p->dirty) {
        return 0;
    }
    if (p->sb == nullptr || p->sb->ops == nullptr || p->sb->ops->write == nullptr) {
        clear_dirty(p);
        return 0;
    }
    if (p->valid == 0) {
        clear_dirty(p);
        return 0;
    }
    const int64_t n = p->sb->ops->write(p->sb, p->ino, page_data(*p),
                                        p->index * kPageBytes, p->valid);
    if (n < 0) {
        return static_cast<int>(n);
    }
    if (static_cast<uint64_t>(n) != p->valid) {
        return -WENKERNEL_EIO;
    }
    clear_dirty(p);
    __atomic_add_fetch(&s_written, 1, __ATOMIC_RELAXED);
    return 0;
}

/* 回写一页。页可能正被别的线程淘汰/截断，所以先 pin（state 必须是 READY）
 * 再做 IO；IO 期间页不会被释放。 */
int flush_page(CachePage* p) {
    if (!page_pin(p)) {
        return 0;
    }
    const int rc = flush_page_pinned(p);
    page_put(p);
    return rc;
}

/* kflushd 用：只有「脏且超过 age」才回写。年龄判定与收割都在 pin 之后做，
 * 避免读到被复用的槽位。 */
int flush_page_aged(CachePage* p, unsigned long long now, unsigned long long age) {
    if (!page_pin(p)) {
        return 0;
    }
    harvest(p);
    const bool want = p->dirty && (p->dirty_at == 0 || now >= p->dirty_at + age);
    const int rc = want ? flush_page_pinned(p) : 0;
    page_put(p);
    return rc;
}

/* 限流阈值：脏页超过它就在写路径里同步回写（1024 页 = 4 MiB）。 */
constexpr unsigned long long kDirtyLimitPages = 1024;

/* 单文件偏移上限（2^44 = 16 TiB）：足够大，又能挡掉 (u64)-1 这类哨兵。 */
constexpr uint64_t kMaxFileOffset = 1ULL << 44;

/* 脏页限流：把最老的脏页按 LRU 顺序回写，直到脏页数回到阈值以下。
 * 回写失败（只读挂载、IO 错误）立刻停止，避免在写路径里无限重试。 */
void throttle_dirty() {
    while (__atomic_load_n(&s_dirty_pages, __ATOMIC_RELAXED) > kDirtyLimitPages) {
        CachePage* victim = nullptr;
        unsigned long long oldest = 0;
        for (unsigned i = 0; i < kMaxCachePages; ++i) {
            CachePage& p = s_pages[i];
            if (!p.used || !p.dirty) {
                continue;
            }
            if (victim == nullptr || p.dirty_at < oldest) {
                victim = &p;
                oldest = p.dirty_at;
            }
        }
        if (victim == nullptr) {
            /* 计数与表不一致时纠正，避免死循环。 */
            __atomic_store_n(&s_dirty_pages, 0ULL, __ATOMIC_RELAXED);
            break;
        }
        const int rc = flush_page(victim);
        if (rc != 0 || victim->dirty) {
            break;
        }
    }
}

/* 淘汰一页：先回写（失败就不淘汰），再释放物理页。
 * 只回收 PC_READY && users == 0 的页；有映射（pgref > 1）的页绝不淘汰。
 * 判定与摘除必须在同一把锁内完成，否则「判定时 users==0、摘除前被别人
 * pin 住」会让对方拿到已释放的页。 */
bool evict_one() {
    for (unsigned scanned = 0; scanned < kMaxCachePages * 2; scanned++) {
        const unsigned long long flags = pc_lock_acquire();
        CachePage& p = s_pages[s_hand % kMaxCachePages];
        s_hand = (s_hand + 1) % kMaxCachePages;
        if (p.state != PC_READY || p.users != 0) {
            pc_lock_release(flags);
            continue;
        }
        if (p.phys != 0 && wenkernel::mm::pgref_count(p.phys) > 1) {
            pc_lock_release(flags);
            continue;
        }
        if (p.ref) {
            p.ref = false;
            pc_lock_release(flags);
            continue;
        }
        /* 先 pin 住再回写：回写要放锁做 IO，期间页可能被别的线程用到。 */
        p.users++;
        const bool dirty = p.dirty;
        pc_lock_release(flags);

        int rc = 0;
        if (dirty) {
            rc = flush_page_pinned(&p);
        }
        const unsigned long long f2 = pc_lock_acquire();
        if (rc != 0 || p.state != PC_READY || p.dirty) {
            page_put_locked(&p);
            pc_lock_release(f2);
            continue;
        }
        page_drop_locked(&p, "pc:evict");
        pc_lock_release(f2);
        __atomic_add_fetch(&s_evicted, 1, __ATOMIC_RELAXED);
        return true;
    }
    return false;
}

unsigned find_free_slot() {
    for (unsigned i = 0; i < kMaxCachePages; i++) {
        if (!s_pages[i].used) {
            return i;
        }
    }
    return kMaxCachePages;
}

/* 取一页（必要时装入），返回的页已 pin 住（users++），调用方用完必须
 * page_put。need_content=false 表示调用方会整页覆盖（省一次磁盘读）。
 * 失败返回 nullptr 并把负 errno 写入 *err。was_miss 报告本次是否真的未命中。
 *
 * 并发协议：
 *  - 命中 PC_READY：pin 后直接返回；
 *  - 命中 PC_LOADING：**等待**，绝不能当成 EOF（这正是旧实现丢数据的地方）；
 *  - 未命中：占位 → 插哈希（state=PC_LOADING）→ 放锁 → 分配物理页 + 读盘
 *    → 再取锁把 state 改成 PC_READY。读盘全程不持锁。 */
CachePage* page_get(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t index, bool need_content,
                    int* err, bool* was_miss) {
    unsigned spins = 0;
    bool wait_reported = false;
    for (;;) {
        const unsigned long long flags = pc_lock_acquire();
        CachePage* p = page_find(sb, ino, index);
        if (p != nullptr && p->state == PC_READY) {
            p->users++;
            p->ref = true;
            __atomic_add_fetch(&s_hits, 1, __ATOMIC_RELAXED);
            pc_lock_release(flags);
            if (was_miss != nullptr) {
                *was_miss = false;
            }
            return p;
        }
        if (p != nullptr && p->state == PC_LOADING) {
            /* 装载者可能被强杀（read 途中 SIGKILL），页会永远停在 LOADING。
             * 超过超时阈值就强行回收，让等待者重新走一次装载，而不是永久挂住。 */
            const uint64_t now = wenkernel::time::timer_ticks();
            const uint64_t timeout = wenkernel::time::timer_frequency() * 5;
            if (p->load_at != 0 && now > p->load_at + timeout) {
                page_drop_locked(p, "pc:load-timeout");
                pc_lock_release(flags);
                continue;
            }
            const uint64_t wait_load_at = p->load_at;
            pc_lock_release(flags);
            if (was_miss != nullptr) {
                *was_miss = false;
            }
            if (++spins < kPcSpinLimit) {
                __asm__ volatile("pause" ::: "memory");
                continue;
            }
            /* M36 诊断：等别的任务装载同一页——若装载者已死/被换出会一直
             * 停在这里，打一行（每次 page_get 最多一行）便于定位。 */
            if (!wait_reported) {
                wait_reported = true;
                serial_write_str("[pc] wait-loading ino=");
                serial_write_dec(ino);
                serial_write_str(" idx=");
                serial_write_dec(index);
                serial_write_str(" now=");
                serial_write_dec(wenkernel::time::timer_ticks());
                serial_write_str(" load_at=");
                serial_write_dec(wait_load_at);
                serial_write_str("\r\n");
            }
            /* 装载者需要 CPU 才能把页装完：自旋一段时间后让出。 */
            spins = 0;
            wenkernel::sched::task_sleep_ticks(1);
            continue;
        }

        unsigned slot_index = find_free_slot();
        if (slot_index == kMaxCachePages) {
            pc_lock_release(flags);
            if (!evict_one()) {
                *err = -WENKERNEL_ENOMEM;
                return nullptr;
            }
            continue;
        }

        CachePage& slot = s_pages[slot_index];
        slot.sb = sb;
        slot.ino = ino;
        slot.index = index;
        slot.phys = 0;
        slot.valid = 0;
        slot.dirty = false;
        slot.dirty_at = 0;
        slot.load_at = wenkernel::time::timer_ticks();
        slot.ref = true;
        slot.next = 0;
        slot.state = PC_LOADING;
        slot.users = 1;
        slot.used = true;
        s_used++;
        hash_insert(&slot);
        pc_lock_release(flags);

        __atomic_add_fetch(&s_misses, 1, __ATOMIC_RELAXED);
        if (was_miss != nullptr) {
            *was_miss = true;
        }

        uint64_t phys = wenkernel::mm::pmm_alloc_pages_tag(0, "pc:page");
        if (phys == 0) {
            /* 内存压力：先丢缓存再重试一次。 */
            evict_one();
            phys = wenkernel::mm::pmm_alloc_pages_tag(0, "pc:page");
        }
        if (phys == 0) {
            page_drop(&slot, "pc:load-fail");
            *err = -WENKERNEL_ENOMEM;
            return nullptr;
        }
        {
            const unsigned long long f2 = pc_lock_acquire();
            slot.phys = phys;
            uint16_t* o = owner_slot(phys);
            if (o != nullptr) {
                *o = static_cast<uint16_t>(slot_index + 1);
            }
            pc_lock_release(f2);
        }
        memset(page_data(slot), 0, kPageBytes);

        /* M36 诊断：慢装载（单页读盘超过 250ms）打一行，量化磁盘 I/O 延迟。 */
        const uint64_t load_t0 = wenkernel::time::timer_ticks();
        uint32_t valid = 0;
        if (need_content && sb->ops != nullptr && sb->ops->read != nullptr) {
            const int64_t n = sb->ops->read(sb, ino, page_data(slot), index * kPageBytes,
                                           kPageBytes);
            if (n < 0) {
                page_drop(&slot, "pc:load-fail");
                *err = static_cast<int>(n);
                return nullptr;
            }
            valid = n > static_cast<int64_t>(kPageBytes) ? static_cast<uint32_t>(kPageBytes)
                                                        : static_cast<uint32_t>(n);
            if (valid < kPageBytes) {
                hint_set(sb, ino, index * kPageBytes + valid);
            }
        } else {
            /* need_content：后端没有 read 实现 → 视为空页；
             * !need_content：调用方整页覆盖，直接按整页有效。 */
            valid = need_content ? 0 : static_cast<uint32_t>(kPageBytes);
        }
        {
            const uint64_t dt = wenkernel::time::timer_ticks() - load_t0;
            const uint64_t hz = wenkernel::time::timer_frequency();
            if (hz != 0 && dt > hz / 4) {
                serial_write_str("[pc] slow-load ino=");
                serial_write_dec(ino);
                serial_write_str(" idx=");
                serial_write_dec(index);
                serial_write_str(" dt=");
                serial_write_dec(dt);
                serial_write_str(" hz=");
                serial_write_dec(hz);
                serial_write_str("\r\n");
            }
        }

        const unsigned long long f3 = pc_lock_acquire();
        if (slot.state != PC_LOADING) {
            /* 装载期间槽位被回收（当前所有路径都会跳过 LOADING 页，理论上
             * 不可达）：把刚分配的页还回去并重试，而不是把已释放的页交给
             * 调用方。 */
            pc_lock_release(f3);
            wenkernel::mm::pmm_release_pages_tag(phys, 0, "pc:load-lost");
            continue;
        }
        slot.valid = valid;
        slot.state = PC_READY;
        slot.load_at = 0;
        pc_lock_release(f3);
        return &slot;
    }
}

void maybe_readahead(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t index) {
    if (sb->ops == nullptr || sb->ops->read == nullptr) {
        return;
    }
    const SizeHint* h = hint_find(sb, ino);
    for (unsigned i = 1; i <= kReadaheadPages; i++) {
        const uint64_t next = index + i;
        if (page_find(sb, ino, next) != nullptr) {
            continue;
        }
        if (h != nullptr && h->valid && next * kPageBytes >= h->size) {
            break; /* 已越过已知 EOF */
        }
        int err = 0;
        CachePage* p = page_get(sb, ino, next, true, &err, nullptr);
        if (p == nullptr) {
            break;
        }
        if (p->valid == 0) {
            page_retire(p, "pc:ra-eof"); /* 越过 EOF 的空页不占缓存 */
            page_put(p);
            break;
        }
        page_put(p);
    }
}

int flush_inode_pages(wenkernel_vfs_superblock* sb, uint64_t ino) {
    /* 先收割所有映射脏位（MAP_SHARED 的写入只在 PTE 上）。harvest 要读页的
     * phys/rmap，必须 pin 住页，否则可能读到被回收复用的槽位。 */
    for (unsigned i = 0; i < kMaxCachePages; i++) {
        CachePage& p = s_pages[i];
        if (!p.used || p.sb != sb || p.ino != ino) {
            continue;
        }
        if (!page_pin(&p)) {
            continue;
        }
        harvest(&p);
        page_put(&p);
    }
    /* 再按页号升序回写：ext2 的 set_size 只增长，升序保证最后一页定下 i_size。 */
    uint64_t last = 0;
    bool have_last = false;
    for (;;) {
        CachePage* best = nullptr;
        for (unsigned i = 0; i < kMaxCachePages; i++) {
            CachePage& p = s_pages[i];
            if (!p.used || p.sb != sb || p.ino != ino || !p.dirty) {
                continue;
            }
            if (have_last && p.index <= last) {
                continue;
            }
            if (best == nullptr || p.index < best->index) {
                best = &p;
            }
        }
        if (best == nullptr) {
            break;
        }
        const int rc = flush_page(best);
        if (rc != 0) {
            return rc;
        }
        last = best->index;
        have_last = true;
    }
    return 0;
}

void stats_snapshot(unsigned long long* pages, unsigned long long* dirty,
                    unsigned long long* hits, unsigned long long* misses,
                    unsigned long long* written, unsigned long long* evicted) {
    unsigned long long d = 0;
    unsigned used = 0;
    const unsigned long long flags = pc_lock_acquire();
    for (unsigned i = 0; i < kMaxCachePages; i++) {
        if (s_pages[i].state == PC_FREE) {
            continue;
        }
        used++;
        if (s_pages[i].dirty) {
            d++;
        }
    }
    pc_lock_release(flags);
    if (pages != nullptr) {
        *pages = used;
    }
    if (dirty != nullptr) {
        *dirty = d;
    }
    if (hits != nullptr) {
        *hits = __atomic_load_n(&s_hits, __ATOMIC_RELAXED);
    }
    if (misses != nullptr) {
        *misses = __atomic_load_n(&s_misses, __ATOMIC_RELAXED);
    }
    if (written != nullptr) {
        *written = __atomic_load_n(&s_written, __ATOMIC_RELAXED);
    }
    if (evicted != nullptr) {
        *evicted = __atomic_load_n(&s_evicted, __ATOMIC_RELAXED);
    }
}

} // namespace

void init(void) {
    for (unsigned i = 0; i < kMaxCachePages; i++) {
        s_pages[i].state = PC_FREE;
        s_pages[i].users = 0;
        s_pages[i].used = false;
        s_pages[i].sb = nullptr;
        s_pages[i].ino = 0;
        s_pages[i].index = 0;
        s_pages[i].phys = 0;
        s_pages[i].valid = 0;
        s_pages[i].dirty = false;
        s_pages[i].dirty_at = 0;
        s_pages[i].load_at = 0;
        s_pages[i].ref = false;
        s_pages[i].next = 0;
    }
    for (unsigned i = 0; i < kBuckets; i++) {
        s_bucket[i] = 0;
    }
    for (unsigned i = 0; i < kMaxSizeHints; i++) {
        s_hints[i].used = false;
        s_hints[i].valid = false;
    }
    for (unsigned i = 0; i < kMaxSb; i++) {
        s_attached[i] = nullptr;
    }
    for (unsigned i = 0; i < kMaxTrackedPages; i++) {
        s_owner[i] = 0;
    }
    s_used = 0;
    s_hand = 0;
    s_hits = 0;
    s_misses = 0;
    s_written = 0;
    s_evicted = 0;
    s_dirty_pages = 0;
    s_inited = true;
}

int attach(void* sb) {
    auto* s = static_cast<wenkernel_vfs_superblock*>(sb);
    if (s == nullptr || s->ops == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    if (!s_inited) {
        init();
    }
    for (unsigned i = 0; i < kMaxSb; i++) {
        if (s_attached[i] == s) {
            return 0;
        }
    }
    for (unsigned i = 0; i < kMaxSb; i++) {
        if (s_attached[i] == nullptr) {
            s_attached[i] = s;
            return 0;
        }
    }
    return -WENKERNEL_ENOMEM;
}

bool attached(wenkernel_vfs_superblock* sb) {
    return attached_impl(sb);
}

int64_t read(wenkernel_vfs_superblock* sb, uint64_t ino, void* buf, uint64_t off, uint64_t len) {
    if (!attached_impl(sb)) {
        return sb->ops->read(sb, ino, buf, off, len);
    }
    if (len == 0) {
        return 0;
    }
    const SizeHint* h = hint_find(sb, ino);
    if (h != nullptr && h->valid && off >= h->size) {
        return 0;
    }

    auto* out = static_cast<unsigned char*>(buf);
    uint64_t done = 0;
    while (done < len) {
        const uint64_t cur = off + done;
        const uint64_t index = cur / kPageBytes;
        const uint64_t inblock = cur % kPageBytes;
        int err = 0;
        bool miss = false;
        CachePage* p = page_get(sb, ino, index, true, &err, &miss);
        if (p == nullptr) {
            return done > 0 ? static_cast<int64_t>(done) : err;
        }
        if (p->valid == 0) {
            /* 越过 EOF：不缓存空页。PC_LOADING 的页不会走到这里——
             * page_get 已经等到它变 READY 才返回。 */
            page_retire(p, "pc:eof");
            page_put(p);
            hint_set(sb, ino, index * kPageBytes);
            break;
        }
        uint64_t avail = p->valid > inblock ? p->valid - inblock : 0;
        if (avail > len - done) {
            avail = len - done;
        }
        if (avail == 0) {
            page_put(p);
            break;
        }
        memcpy(out + done, page_data(*p) + inblock, avail);
        const bool short_page = p->valid < kPageBytes;
        page_put(p);
        done += avail;
        if (miss) {
            maybe_readahead(sb, ino, index);
        }
        if (short_page) {
            break; /* 短页 = 文件尾 */
        }
    }
    return static_cast<int64_t>(done);
}

int64_t write(wenkernel_vfs_superblock* sb, uint64_t ino, const void* buf, uint64_t off,
              uint64_t len) {
    if (!attached_impl(sb)) {
        return sb->ops->write(sb, ino, buf, off, len);
    }
    if (len == 0) {
        return 0;
    }
    /* 防御：页号索引是 64 位乘法，接受 (u64)-1 之类的哨兵会分配出天文数字
     * 下标的缓存页。真正的 APPEND 偏移由 VFS 层先解析（见 vfs_write）。 */
    if (off > kMaxFileOffset || len > kMaxFileOffset || off + len < off) {
        return -WENKERNEL_EINVAL;
    }
    auto* in = static_cast<const unsigned char*>(buf);
    uint64_t done = 0;
    while (done < len) {
        const uint64_t cur = off + done;
        const uint64_t index = cur / kPageBytes;
        const uint64_t inblock = cur % kPageBytes;
        const uint64_t fit = kPageBytes - inblock;
        const uint64_t chunk = len - done < fit ? len - done : fit;
        const bool whole_page = (inblock == 0 && chunk == kPageBytes);

        int err = 0;
        CachePage* p = page_get(sb, ino, index, !whole_page, &err, nullptr);
        if (p == nullptr) {
            return done > 0 ? static_cast<int64_t>(done) : err;
        }
        p->ref = true;
        memcpy(page_data(*p) + inblock, in + done, chunk);
        const uint64_t end_in_page = inblock + chunk;
        if (end_in_page > p->valid) {
            p->valid = static_cast<uint32_t>(end_in_page);
        }
        mark_dirty(p);
        page_put(p);
        done += chunk;
    }
    hint_grow(sb, ino, off + len);
    throttle_dirty();
    return static_cast<int64_t>(done);
}

int flush_inode(wenkernel_vfs_superblock* sb, uint64_t ino) {
    if (!attached_impl(sb)) {
        return 0; /* 未接页缓存的文件系统写直达，fsync 天然成立 */
    }
    return flush_inode_pages(sb, ino);
}

int flush_sb(wenkernel_vfs_superblock* sb) {
    for (unsigned i = 0; i < kMaxCachePages; i++) {
        CachePage& p = s_pages[i];
        if (!p.used || p.sb != sb) {
            continue;
        }
        const int rc = flush_page(&p);
        if (rc != 0) {
            return rc;
        }
    }
    return 0;
}

int flush_all(void) {
    for (unsigned i = 0; i < kMaxCachePages; i++) {
        CachePage& p = s_pages[i];
        if (!p.used) {
            continue;
        }
        const int rc = flush_page(&p);
        if (rc != 0) {
            return rc;
        }
    }
    return 0;
}

void truncate(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t new_size) {
    const uint64_t keep_pages = (new_size + kPageBytes - 1) / kPageBytes;
    const uint64_t tail_valid = new_size % kPageBytes;
    for (unsigned i = 0; i < kMaxCachePages; i++) {
        CachePage& p = s_pages[i];
        if (!p.used || p.sb != sb || p.ino != ino) {
            continue;
        }
        if (p.index >= keep_pages) {
            /* 仍被并发读者持有的页会被标记 PC_DEAD 并摘出哈希，最后一个
             * page_put 再释放；LOADING 的页跳过（装载者随后会收尾）。 */
            page_retire(&p, "pc:truncate-drop");
            continue;
        }
        if (p.index == keep_pages - 1 && tail_valid != 0 && p.valid > tail_valid) {
            /* 收缩尾页：EOF 之后清零，避免后续扩展时泄露旧数据。 */
            if (!page_pin(&p)) {
                continue;
            }
            memset(page_data(p) + tail_valid, 0, kPageBytes - tail_valid);
            p.valid = static_cast<uint32_t>(tail_valid);
            mark_dirty(&p);
            page_put(&p);
        }
    }
    hint_set(sb, ino, new_size);
}

int invalidate_inode(wenkernel_vfs_superblock* sb, uint64_t ino) {
    const int rc = flush_inode_pages(sb, ino);
    for (unsigned i = 0; i < kMaxCachePages; i++) {
        CachePage& p = s_pages[i];
        if (p.used && p.sb == sb && p.ino == ino) {
            page_retire(&p, "pc:invalid");
        }
    }
    hint_drop(sb, ino);
    return rc;
}

int msync(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t off, uint64_t len, int flags) {
    if (!attached_impl(sb)) {
        return 0;
    }
    const uint64_t first = off / kPageBytes;
    uint64_t last = off + len;
    last = (last + kPageBytes - 1) / kPageBytes;
    if (last <= first) {
        last = first + 1;
    }
    const bool sync = (flags & 0x4) != 0; /* MS_SYNC */
    for (unsigned i = 0; i < kMaxCachePages; i++) {
        CachePage& p = s_pages[i];
        if (!p.used || p.sb != sb || p.ino != ino) {
            continue;
        }
        if (p.index < first || p.index >= last) {
            continue;
        }
        /* flush_page 内部先 pin 再 harvest，只回写脏页。 */
        const int rc = flush_page(&p);
        if (rc != 0) {
            return rc;
        }
        (void)sync;
    }
    return 0;
}

int readahead(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t off, uint64_t len) {
    if (!attached_impl(sb)) {
        return 0;
    }
    const uint64_t first = off / kPageBytes;
    const uint64_t last = (off + len + kPageBytes - 1) / kPageBytes;
    for (uint64_t i = first; i < last; i++) {
        if (page_find(sb, ino, i) != nullptr) {
            continue;
        }
        int err = 0;
        CachePage* p = page_get(sb, ino, i, true, &err, nullptr);
        if (p == nullptr) {
            return err;
        }
        const bool empty = (p->valid == 0);
        if (empty) {
            page_retire(p, "pc:ra-eof2");
        }
        page_put(p);
        if (empty) {
            break;
        }
    }
    return 0;
}

int discard(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t off, uint64_t len) {
    if (!attached_impl(sb)) {
        return 0;
    }
    const uint64_t first = off / kPageBytes;
    const uint64_t last = (off + len + kPageBytes - 1) / kPageBytes;
    for (unsigned i = 0; i < kMaxCachePages; i++) {
        CachePage& p = s_pages[i];
        if (!p.used || p.sb != sb || p.ino != ino) {
            continue;
        }
        if (p.index < first || p.index >= last) {
            continue;
        }
        if (p.dirty && flush_page(&p) != 0) {
            continue;
        }
        if (!page_pin(&p)) {
            continue;
        }
        const bool mapped = (p.phys != 0 && wenkernel::mm::pgref_count(p.phys) > 1);
        page_put(&p);
        if (mapped) {
            continue; /* 有映射，不能丢 */
        }
        page_retire(&p, "pc:discard");
    }
    return 0;
}

int map_page(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t index, bool want_write,
             uint64_t* out_phys) {
    if (!attached_impl(sb) || out_phys == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    int err = 0;
    CachePage* p = page_get(sb, ino, index, true, &err, nullptr);
    if (p == nullptr) {
        return err;
    }
    if (want_write) {
        mark_dirty(p);
    }
    const uint64_t phys = p->phys;
    const bool ok = (phys != 0) && wenkernel::mm::pgref_inc(phys);
    page_put(p);
    if (!ok) {
        return -WENKERNEL_ENOMEM;
    }
    *out_phys = phys;
    return 0;
}

/* 前向声明：unmap_page 在定义之前就要用。 */
void harvest_phys(uint64_t phys);

/* 退一次「映射者」引用。契约（kernel/mm/pgref.h）：S == 0 表示「恰好 1 个
 * 所有者」；pgref_release 在减完**没有任何所有者**时才 pmm_release_pages_tag，
 * 还有别人持有时只递减（见 kernel/mm/pgref.h：pgref_dec 返回「减完后的剩余
 * 所有者数」，0 仅表示一个都不剩、调用方应释放物理页）。
 *
 * 这里有两件事必须分清：
 *  1) 缓存页自身那 1 份引用由 page_drop（缓存条目被淘汰/截断/失效时）归还；
 *     本函数只归还「文件映射」那 1 份。缓存还持有该页时刻意用 pgref_dec——
 *     不让「退映射引用」这个动作有机会释放物理页。旧口径（pgref_dec 把 2→0
 *     与 0 压成同一个返回值 0）下这里写的 pgref_release 会把仍属于缓存的页
 *     还给 pmm，随后 page_drop 再还一次 → `[pmm] DOUBLE RELEASE ... pc:invalid`
 *     紧跟在 `release pc:unmap` 之后。
 *  2) 缓存条目已经不存在时（truncate/invalidate_inode 会 page_drop 掉**仍被
 *     映射**的页：page_drop 只退缓存那份引用，页还活着）本函数不能提前
 *     return，否则这 1 份映射引用永远退不掉，页永久泄漏。
 *
 * 注意 pgref_count 对 S==0 返回 1（「恰好 1 个所有者」的隐含态），所以下面
 * `<= 1` 的语义是「**没有别的所有者/映射者**」，不是「页已被释放」。 */
void unmap_page(uint64_t phys) {
    if (phys == 0) {
        return;
    }
    /* 先按物理页收割脏位（内部 pin/放锁/put），再在锁内退引用，避免与
     * page_drop 的 pgref_release 交错成双重归还。 */
    harvest_phys(phys);
    const unsigned long long flags = pc_lock_acquire();
    uint16_t* o = owner_slot(phys);
    const bool owned = (o != nullptr && *o != 0 && s_pages[*o - 1].state != PC_FREE &&
                        s_pages[*o - 1].phys == phys);
    if (owned) {
        wenkernel::mm::pgref_dec(phys); /* 只退映射引用，物理页留在缓存 */
    } else if (wenkernel::mm::pgref_count(phys) <= 1) {
        /* 缓存条目已不在：没有别的所有者时才真释放。 */
        wenkernel::mm::pgref_release(phys, "pc:unmap");
    } else {
        wenkernel::mm::pgref_dec(phys);
    }
    pc_lock_release(flags);
}

/* 按物理页收割脏位：pin 住对应缓存页后放锁做 rmap 遍历（rmap 遍历可能
 * 很长，不能放在 pc_lock 的关中断临界区里）。 */
void harvest_phys(uint64_t phys) {
    CachePage* target = nullptr;
    const unsigned long long flags = pc_lock_acquire();
    uint16_t* o = owner_slot(phys);
    if (o != nullptr && *o != 0) {
        CachePage& p = s_pages[*o - 1];
        if (p.state == PC_READY && p.phys == phys) {
            p.users++;
            target = &p;
        }
    }
    pc_lock_release(flags);
    if (target == nullptr) {
        return;
    }
    harvest(target);
    page_put(target);
}

void note_dirty(uint64_t phys) {
    harvest_phys(phys);
}

bool owns_page(uint64_t phys) {
    const unsigned long long flags = pc_lock_acquire();
    uint16_t* o = owner_slot(phys);
    const bool owned = (o != nullptr && *o != 0 && s_pages[*o - 1].state != PC_FREE &&
                        s_pages[*o - 1].phys == phys);
    pc_lock_release(flags);
    return owned;
}

bool owns_inode_page(uint64_t phys, const void* sb, uint64_t ino) {
    const unsigned long long flags = pc_lock_acquire();
    uint16_t* o = owner_slot(phys);
    bool owned = false;
    if (o != nullptr && *o != 0) {
        const CachePage& p = s_pages[*o - 1];
        owned = p.state != PC_FREE && p.phys == phys && p.sb == sb && p.ino == ino;
    }
    pc_lock_release(flags);
    return owned;
}

int flush_phys(uint64_t phys) {
    CachePage* target = nullptr;
    {
        const unsigned long long flags = pc_lock_acquire();
        uint16_t* o = owner_slot(phys);
        if (o != nullptr && *o != 0) {
            CachePage& p = s_pages[*o - 1];
            if (p.state == PC_READY && p.phys == phys) {
                target = &p;
            }
        }
        pc_lock_release(flags);
    }
    if (target == nullptr) {
        return 0;
    }
    return flush_page(target);
}

int shrink(unsigned long long pages) {
    int freed = 0;
    for (unsigned long long i = 0; i < pages; i++) {
        if (!evict_one()) {
            break;
        }
        freed++;
    }
    return freed;
}

namespace {

void kflushd_entry(void* /*arg*/) {
    const unsigned long long hz = wenkernel::time::timer_frequency();
    unsigned long long period = (hz * kFlushPeriodMs) / 1000;
    if (period == 0) {
        period = 1;
    }
    unsigned long long age = (hz * kFlushAgeMs) / 1000;
    if (age == 0) {
        age = period;
    }
    unsigned long long next = wenkernel::time::timer_ticks() + period;
    for (;;) {
        const unsigned long long now = wenkernel::time::timer_ticks();
        const unsigned long long written_before =
            __atomic_load_n(&s_written, __ATOMIC_RELAXED);
        for (unsigned i = 0; i < kMaxCachePages; i++) {
            CachePage& p = s_pages[i];
            if (!p.used) {
                continue;
            }
            /* 内部 pin → harvest → 年龄判定 → 回写 → put。 */
            (void)flush_page_aged(&p, now, age);
        }
        /* 只统计真正回写的页：flush_page_aged 对「干净/未到年龄」也返回 0，
         * 以前按返回值计数会把所有干净的缓存页当成写过，每个周期都刷一行
         * 「kflushd wrote 90 pages」（M36 启动日志被它刷屏）。 */
        const unsigned long long flushed =
            __atomic_load_n(&s_written, __ATOMIC_RELAXED) - written_before;
        if (flushed > 0) {
            serial_write_str("[pcache] kflushd wrote ");
            serial_write_dec(flushed);
            serial_puts_line(" pages");
        }
        /* 周期等待必须**真正睡眠**：原来的 `hlt` 忙等让 kflushd 在调度器眼里
         * 永远是 Ready，而 BSP 的 idle 任务就是 kmain 的启动上下文（只在
         * pick_next 返回空时才被选中）。kflushd 一旦被选中就再也不阻塞，
         * 启动上下文从此拿不到 CPU——2026-11-21 定位的「[initramfs] entry 1
         * 之后一行不出」正是这样：解包中途被切走，再也不回来。 */
        const unsigned long long now2 = wenkernel::time::timer_ticks();
        if (now2 < next) {
            wenkernel::sched::task_sleep_ticks(next - now2);
        }
        next += period;
        if (next <= wenkernel::time::timer_ticks()) {
            /* 落后超过一个周期（例如长时间被换出）就重新对齐，不做补偿连跑。 */
            next = wenkernel::time::timer_ticks() + period;
        }
    }
}

bool s_flush_started = false;

} // namespace

void start_flush_thread(void) {
    if (s_flush_started) {
        return;
    }
    if (wenkernel::sched::task_create_kernel(kflushd_entry, nullptr, "kflushd", 0) == nullptr) {
        serial_puts_line("[pcache] kflushd spawn -> FAIL");
        return;
    }
    s_flush_started = true;
    serial_puts_line("[pcache] kflushd started");
}

#if WENKERNEL_SELFTEST
bool selftest(void) {
    serial_puts_line("[pcache] self-test");

    /* 内存里的假后端：验证缓存语义（读写命中、回写、截断、淘汰、映射引用），
     * 不依赖真实文件系统，initramfs 与盘根两种形态都能跑。 */
    constexpr uint64_t kFakeSize = 64 * 1024;
    static unsigned char s_backend[kFakeSize];
    static uint64_t s_backend_size = 0;

    static wenkernel_vfs_inodeops fake_ops{};
    fake_ops.read = [](wenkernel_vfs_superblock*, uint64_t, void* buf, uint64_t off,
                       uint64_t len) -> int64_t {
        if (off >= s_backend_size) {
            return 0;
        }
        uint64_t avail = s_backend_size - off;
        if (avail > len) {
            avail = len;
        }
        memcpy(buf, s_backend + off, avail);
        return static_cast<int64_t>(avail);
    };
    fake_ops.write = [](wenkernel_vfs_superblock*, uint64_t, const void* buf, uint64_t off,
                        uint64_t len) -> int64_t {
        if (off + len > kFakeSize) {
            return -WENKERNEL_ENOSPC;
        }
        if (len > 0) {
            memcpy(s_backend + off, buf, len);
        }
        if (off + len > s_backend_size) {
            s_backend_size = off + len;
        }
        return static_cast<int64_t>(len);
    };
    /* 假后端必须实现 setattr：文件长度（i_size）归后端所有。真实链路里
     * vfs_setattr 是「先 ops->setattr(ATTR_SIZE) 后端落长度，再
     * pcache::truncate 裁缓存视图」（kernel/fs/vfs.cpp:3565 与 :3569），
     * ext2 的 op_setattr 同样在这里 set_size。缺了它，后端 write 只增不减
     * （见上面 write 的 `off + len > s_backend_size` 判据），缓存侧裁得再对
     * 也缩不回后端长度——此前自测的 "truncate size not trimmed" 就出在这里：
     * 契约本身没被破坏，是自测漏了链路的上半截。 */
    fake_ops.setattr = [](wenkernel_vfs_superblock*, uint64_t,
                          const struct wenkernel_vfs_setattr* req) -> int {
        if (req == nullptr) {
            return -WENKERNEL_EINVAL;
        }
        if ((req->valid & WENKERNEL_ATTR_SIZE) != 0) {
            if (req->size > kFakeSize) {
                return -WENKERNEL_EFBIG;
            }
            if (req->size > s_backend_size) {
                /* 延展：新尾部按零填充（ext2 的 set_size 也是这么做的）。 */
                memset(s_backend + s_backend_size, 0, req->size - s_backend_size);
            }
            s_backend_size = req->size; /* 可增可减，与 ext2 set_size 一致 */
        }
        return 0;
    };
    static wenkernel_vfs_superblock fake_sb;
    fake_sb.magic = 0x5043414348453031ULL; /* "PCACHE01" */
    fake_sb.fs_data = nullptr;
    fake_sb.ops = &fake_ops;
    fake_sb.root_ino = 1;

    for (uint64_t i = 0; i < kFakeSize; i++) {
        s_backend[i] = static_cast<unsigned char>(i & 0xFF);
    }
    s_backend_size = 0;

    bool ok = true;
    if (attach(&fake_sb) != 0) {
        serial_puts_line("[pcache] self-test -> FAIL (attach)");
        return false;
    }

    /* 计数自洽断言：stats_snapshot 的 pages/dirty 是现扫 s_pages 得来的，而
     * s_used / s_dirty_pages 是增量维护的影子计数（/proc/meminfo 的
     * Cached/Dirty、淘汰路径的 s_used、脏页限流 kDirtyLimitPages 都读它们）。
     * 两者脱节的表现是「脏页限流永不触发」或「空转后强行把计数清零」，
     * 都会静默丢数据，所以在关键路径前后各校验一次。 */
    auto counters_consistent = []() -> bool {
        unsigned used = 0;
        unsigned long long dirty = 0;
        for (unsigned i = 0; i < kMaxCachePages; i++) {
            if (!s_pages[i].used) {
                continue;
            }
            used++;
            if (s_pages[i].dirty) {
                dirty++;
            }
        }
        const bool same = (used == s_used) && (dirty == s_dirty_pages);
        if (!same) {
            serial_write_str("[pcache] counter drift: used=");
            serial_write_dec(static_cast<unsigned long long>(used));
            serial_write_str("/");
            serial_write_dec(static_cast<unsigned long long>(s_used));
            serial_write_str(" dirty=");
            serial_write_dec(dirty);
            serial_write_str("/");
            serial_write_dec(s_dirty_pages);
            serial_puts_line("");
        }
        return same;
    };

    /* 1) 跨页写入：只进缓存，后端大小仍为 0。 */
    unsigned char wbuf[5000];
    for (unsigned i = 0; i < sizeof(wbuf); i++) {
        wbuf[i] = static_cast<unsigned char>((i * 7) & 0xFF);
    }
    if (write(&fake_sb, 42, wbuf, 100, sizeof(wbuf)) != static_cast<int64_t>(sizeof(wbuf))) {
        serial_puts_line("[pcache] FAIL: write length");
        ok = false;
    }
    if (s_backend_size != 0) {
        serial_puts_line("[pcache] FAIL: write went straight through");
        ok = false;
    }

    /* 2) 读回应一致（此时后端还是空的，证明数据来自缓存）。 */
    unsigned char rbuf[5000];
    memset(rbuf, 0, sizeof(rbuf));
    if (read(&fake_sb, 42, rbuf, 100, sizeof(rbuf)) !=
            static_cast<int64_t>(sizeof(rbuf)) ||
        !bytes_equal(rbuf, wbuf, sizeof(wbuf))) {
        serial_puts_line("[pcache] FAIL: read-back mismatch");
        ok = false;
    }

    /* 3) fsync 必须真的落盘，且内容一致。 */
    if (flush_inode(&fake_sb, 42) != 0) {
        serial_puts_line("[pcache] FAIL: fsync");
        ok = false;
    }
    if (s_backend_size != 100 + sizeof(wbuf)) {
        serial_puts_line("[pcache] FAIL: fsync did not write back");
        ok = false;
    }
    if (!bytes_equal(s_backend + 100, wbuf, sizeof(wbuf))) {
        serial_puts_line("[pcache] FAIL: write-back content mismatch");
        ok = false;
    }

    /* 4) 部分页写不得覆盖同页其它字节。 */
    const unsigned char patch[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    if (write(&fake_sb, 42, patch, 4096 + 10, 4) != 4) {
        serial_puts_line("[pcache] FAIL: partial write");
        ok = false;
    }
    flush_inode(&fake_sb, 42);
    if (!bytes_equal(s_backend + 4096 + 10, patch, 4)) {
        serial_puts_line("[pcache] FAIL: partial write content");
        ok = false;
    }
    if (s_backend[5000] != wbuf[5000 - 100]) {
        serial_puts_line("[pcache] FAIL: partial write clobbered neighbour");
        ok = false;
    }

    /* 5) 截断：EOF 之后的页必须消失，尾页收缩、后端长度真的变短。
     * 按 VFS 的真实链路走（见 file 顶部 setattr 的说明）：i_size 归后端，
     * pcache::truncate 只裁缓存视图。 */
    unsigned long long pages_before = 0;
    unsigned long long dirty_before = 0;
    stats_snapshot(&pages_before, &dirty_before, nullptr, nullptr, nullptr, nullptr);

    struct wenkernel_vfs_setattr cut{};
    cut.valid = WENKERNEL_ATTR_SIZE;
    cut.size = 3000;
    if (fake_ops.setattr == nullptr || fake_ops.setattr(&fake_sb, 42, &cut) != 0) {
        serial_puts_line("[pcache] FAIL: backend setattr(size)");
        ok = false;
    }
    truncate(&fake_sb, 42, cut.size);
    if (page_find(&fake_sb, 42, 1) != nullptr) {
        serial_puts_line("[pcache] FAIL: truncate kept page 1");
        ok = false;
    }
    /* 尾页必须收缩到 3000 字节，后面的旧数据不能留在缓存里（否则下次
     * 延展会被原样写回，等于截断没生效）。收缩同时必须置脏，否则那个 3000
     * 字节的收缩永远不会落盘。 */
    CachePage* tail = page_find(&fake_sb, 42, 0);
    if (tail == nullptr || tail->valid != 3000) {
        serial_puts_line("[pcache] FAIL: truncate tail page not shrunk");
        ok = false;
    } else if (!tail->dirty) {
        serial_puts_line("[pcache] FAIL: truncate did not dirty the tail page");
        ok = false;
    }
    /* Cached 视图自洽：EOF 之后的页被丢掉，缓存页数正好少 1。 */
    unsigned long long pages_after = 0;
    stats_snapshot(&pages_after, nullptr, nullptr, nullptr, nullptr, nullptr);
    if (pages_after + 1 != pages_before) {
        serial_puts_line("[pcache] FAIL: truncate did not drop a cached page");
        ok = false;
    }
    if (!counters_consistent()) {
        serial_puts_line("[pcache] FAIL: truncate counters drift");
        ok = false;
    }
    if (flush_inode(&fake_sb, 42) != 0) {
        serial_puts_line("[pcache] FAIL: fsync after truncate");
        ok = false;
    }
    /* 回写后：尾页干净、缓存页数不变、后端长度就是新长度。 */
    if (tail != nullptr && tail->dirty) {
        serial_puts_line("[pcache] FAIL: tail page still dirty after fsync");
        ok = false;
    }
    unsigned long long pages_flushed = 0;
    stats_snapshot(&pages_flushed, nullptr, nullptr, nullptr, nullptr, nullptr);
    if (pages_flushed != pages_after) {
        serial_puts_line("[pcache] FAIL: fsync changed cached pages");
        ok = false;
    }
    if (s_backend_size != 3000) {
        serial_puts_line("[pcache] FAIL: truncate size not trimmed");
        ok = false;
    }

    /* 6) 反复写同一页：写路径不得因脏页限流/回写失败报错，回写后计数归位。 */
    for (uint64_t i = 0; i < kMaxCachePages + 16; i++) {
        const unsigned char b = static_cast<unsigned char>(i);
        if (write(&fake_sb, 42, &b, 0, 1) != 1) {
            serial_puts_line("[pcache] FAIL: write under eviction");
            ok = false;
            break;
        }
    }
    flush_inode(&fake_sb, 42);
    if (!counters_consistent()) {
        serial_puts_line("[pcache] FAIL: counters drift after write loop");
        ok = false;
    }

    /* 7) 统计与映射引用。 */
    unsigned long long pages = 0;
    unsigned long long dirty = 0;
    unsigned long long hits = 0;
    unsigned long long misses = 0;
    unsigned long long written = 0;
    unsigned long long evicted = 0;
    stats_snapshot(&pages, &dirty, &hits, &misses, &written, &evicted);
    if (pages == 0 || written == 0) {
        serial_puts_line("[pcache] FAIL: stats");
        ok = false;
    }
    if (dirty > dirty_before) {
        /* 本 inode 刚 fsync 过：它不该再贡献脏页（Dirty 计数不得高于截断前的
         * 基线；低于基线说明别处的脏页被并发回写掉了，不算回归）。 */
        serial_puts_line("[pcache] FAIL: dirty pages after fsync");
        ok = false;
    }

    /* 7b) 映射引用与「谁释放缓存页的物理页」契约。
     * map_page 取 1 份映射引用；unmap_page 只退这 1 份，缓存自己那份仍在，
     * 所以此刻物理页必须仍属缓存（owns_page）且没有被还给 PMM。
     * 双重释放就是这么来的：旧实现让 unmap_page 走 pgref_release，在「还有
     * 1 个所有者」时也把页还给了 pmm，随后 invalidate 又还一次。 */
    const uint64_t free_before_map = wenkernel::mm::pmm_free_bytes();
    uint64_t phys = 0;
    if (map_page(&fake_sb, 42, 0, true, &phys) != 0 || phys == 0) {
        serial_puts_line("[pcache] FAIL: map_page");
        ok = false;
    } else {
        if (wenkernel::mm::pgref_count(phys) < 2) {
            serial_puts_line("[pcache] FAIL: map_page did not take a ref");
            ok = false;
        }
        if (!owns_page(phys)) {
            serial_puts_line("[pcache] FAIL: owns_page");
            ok = false;
        }
        note_dirty(phys);
        unmap_page(phys);
        if (wenkernel::mm::pgref_count(phys) != 1) {
            serial_puts_line("[pcache] FAIL: unmap_page ref leak");
            ok = false;
        }
        /* unmap 之后页必须仍在缓存里：缓存页被提前还给 pmm 会让下一次
         * page_drop / flush 访问已释放的页（DOUBLE RELEASE 的伴随后果）。 */
        if (!owns_page(phys)) {
            serial_puts_line("[pcache] FAIL: unmap_page released a cached page");
            ok = false;
        }
        if (wenkernel::mm::pmm_free_bytes() > free_before_map) {
            serial_puts_line("[pcache] FAIL: unmap_page returned the page to pmm");
            ok = false;
        }
    }

    /* 收尾：清空假后端的缓存条目与登记，避免污染后续自检。 */
    invalidate_inode(&fake_sb, 42);
    /* 缓存那一份引用也退掉之后，物理页应当真的回到 PMM（恰好一次：多退一次
     * 会被 pmm 的 DOUBLE RELEASE 检查拦下并打日志）。 */
    if (phys != 0 && wenkernel::mm::pmm_free_bytes() < free_before_map + kPageBytes) {
        serial_puts_line("[pcache] FAIL: invalidate did not return the cached page");
        ok = false;
    }
    if (!counters_consistent()) {
        serial_puts_line("[pcache] FAIL: counters drift after invalidate");
        ok = false;
    }
    detach_impl(&fake_sb);

    if (ok) {
        serial_puts_line("[pcache] self-test -> PASS");
    } else {
        serial_puts_line("[pcache] self-test -> FAIL");
    }
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::pcache

/* ---- C 桥（Rust syscall 层用；vfs.cpp 直接调 C++ 命名空间） ---- */

extern "C" int wenkernel_pagecache_attach(void* sb) {
    return wenkernel::pcache::attach(sb);
}

extern "C" int wenkernel_pagecache_attached(const void* sb) {
    return wenkernel::pcache::attached(
               const_cast<wenkernel_vfs_superblock*>(static_cast<const wenkernel_vfs_superblock*>(sb)))
               ? 1
               : 0;
}

extern "C" long long wenkernel_pagecache_read(void* sb, unsigned long long ino, void* buf,
                                          unsigned long long off, unsigned long long len) {
    return wenkernel::pcache::read(static_cast<wenkernel_vfs_superblock*>(sb), ino, buf, off, len);
}

extern "C" long long wenkernel_pagecache_write(void* sb, unsigned long long ino, const void* buf,
                                           unsigned long long off, unsigned long long len) {
    return wenkernel::pcache::write(static_cast<wenkernel_vfs_superblock*>(sb), ino, buf, off, len);
}

extern "C" int wenkernel_pagecache_fsync(void* sb, unsigned long long ino) {
    return wenkernel::pcache::flush_inode(static_cast<wenkernel_vfs_superblock*>(sb), ino);
}

extern "C" int wenkernel_pagecache_fsync_all(void) {
    return wenkernel::pcache::flush_all();
}

extern "C" int wenkernel_pagecache_truncate(void* sb, unsigned long long ino,
                                        unsigned long long new_size) {
    wenkernel::pcache::truncate(static_cast<wenkernel_vfs_superblock*>(sb), ino, new_size);
    return 0;
}

extern "C" int wenkernel_pagecache_invalidate(void* sb, unsigned long long ino) {
    return wenkernel::pcache::invalidate_inode(static_cast<wenkernel_vfs_superblock*>(sb), ino);
}

extern "C" int wenkernel_pagecache_msync(void* sb, unsigned long long ino, unsigned long long off,
                                     unsigned long long len, int flags) {
    return wenkernel::pcache::msync(static_cast<wenkernel_vfs_superblock*>(sb), ino, off, len, flags);
}

extern "C" int wenkernel_pagecache_readahead(void* sb, unsigned long long ino,
                                         unsigned long long off, unsigned long long len) {
    return wenkernel::pcache::readahead(static_cast<wenkernel_vfs_superblock*>(sb), ino, off, len);
}

extern "C" int wenkernel_pagecache_discard(void* sb, unsigned long long ino,
                                       unsigned long long off, unsigned long long len) {
    return wenkernel::pcache::discard(static_cast<wenkernel_vfs_superblock*>(sb), ino, off, len);
}

extern "C" int wenkernel_pagecache_map_page(void* sb, unsigned long long ino,
                                        unsigned long long index, int want_write,
                                        unsigned long long* out_phys) {
    uint64_t phys = 0;
    const int rc = wenkernel::pcache::map_page(static_cast<wenkernel_vfs_superblock*>(sb), ino, index,
                                           want_write != 0, &phys);
    if (rc == 0 && out_phys != nullptr) {
        *out_phys = phys;
    }
    return rc;
}

extern "C" void wenkernel_pagecache_unmap_page(unsigned long long phys) {
    wenkernel::pcache::unmap_page(phys);
}

extern "C" void wenkernel_pagecache_note_dirty(unsigned long long phys) {
    wenkernel::pcache::note_dirty(phys);
}

extern "C" int wenkernel_pagecache_owns(unsigned long long phys) {
    return wenkernel::pcache::owns_page(phys) ? 1 : 0;
}

extern "C" int wenkernel_pagecache_owns_inode(unsigned long long phys, const void* sb,
                                            unsigned long long ino) {
    return wenkernel::pcache::owns_inode_page(phys, sb, ino) ? 1 : 0;
}

extern "C" int wenkernel_pagecache_flush_phys(unsigned long long phys) {
    return wenkernel::pcache::flush_phys(phys);
}

extern "C" long long wenkernel_pagecache_stats(unsigned long long* pages,
                                           unsigned long long* dirty,
                                           unsigned long long* hits,
                                           unsigned long long* misses,
                                           unsigned long long* written,
                                           unsigned long long* evicted) {
    unsigned long long p = 0;
    unsigned long long d = 0;
    unsigned long long h = 0;
    unsigned long long m = 0;
    unsigned long long w = 0;
    unsigned long long e = 0;
    wenkernel::pcache::stats_snapshot(&p, &d, &h, &m, &w, &e);
    if (pages != nullptr) {
        *pages = p;
    }
    if (dirty != nullptr) {
        *dirty = d;
    }
    if (hits != nullptr) {
        *hits = h;
    }
    if (misses != nullptr) {
        *misses = m;
    }
    if (written != nullptr) {
        *written = w;
    }
    if (evicted != nullptr) {
        *evicted = e;
    }
    return 0;
}

extern "C" int wenkernel_pagecache_shrink(unsigned long long pages) {
    return wenkernel::pcache::shrink(pages);
}

/* pagetable 的 PTE_SHARED 叶子释放钩子（M15.1）：共享页的物理页不归地址
 * 空间所有，进程退出/execve/munmap 时只收割脏位并退还一次映射引用。 */
extern "C" void wenkernel_user_shared_unmap(unsigned long long phys,
                                        unsigned long long va) {
    (void)va;
    wenkernel::pcache::note_dirty(phys);
    wenkernel::pcache::unmap_page(phys);
}


