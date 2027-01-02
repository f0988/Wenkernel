/* SPDX-License-Identifier: GPL-3.0-or-later */
extern "C" unsigned long long wenkernel_copy_from_user_asm(void* dst, const void* src, unsigned long long len);
#include "config/build.h"
#include "kernel/sched/futex.h"

#include "arch/x86_64/mm/pagetable.h"
#include "config/serial.h"
#include "kernel/mm/pmm.h"
#include "kernel/sched/sched.h"
#include "kernel/sched/signal.h"
#include "kernel/time/timer.h"

/*
 * M8.7：futex 内核核心（单核）。
 *
 * 等待队列：64 桶哈希（键 = (mm, uaddr)），桶内为 Task::futex_next 单链。
 * 所有队列操作在 cli 临界区内完成；等待者状态置 Blocked 后调用 schedule()
 * 让出，由 futex_wake_user / futex_timeout_tick 置 Ready 入就绪链。
 */

namespace wenkernel::sched {

namespace {

constexpr u32 FUTEX_ANY = 0xFFFFFFFFu;
constexpr u64 FUTEX_KEY_GOLDEN = 0x9E3779B97F4A7C15ULL;
constexpr u64 USER_ADDR_LIMIT = 0x0000800000000000ULL; /* 47 位用户低半区上限 */

Task* g_buckets[FUTEX_BUCKETS];
/* 避免每个 tick 都扫描全部桶：没有定时等待者时可 O(1) 返回。 */
u64 g_timed_waiters = 0;

inline void irq_disable() { __asm__ volatile("cli" ::: "memory"); }
inline void irq_enable() { __asm__ volatile("sti" ::: "memory"); }

inline u8 bucket_of(u64 uaddr, u64 key) {
    u64 h = (uaddr >> 2) ^ (key * FUTEX_KEY_GOLDEN);
    return static_cast<u8>(h & (FUTEX_BUCKETS - 1));
}

/* 校验一个 4 字节可读地址：用户映射页或内核直接映射区（内核自测用）。 */
bool uaddr_u32_ok(u64 addr) {
    if ((addr & 3) != 0 || (addr & 0xFFF) > 0xFFC) {
        return false;
    }
    if (addr >= wenkernel::arch::DIRECT_MAP_BASE) {
        /* Kernel self-tests use direct-map words, but ring3 callers must never
         * turn futex into a kernel-memory read primitive. */
        Task* t = current();
        return !t || !t->is_user;
    }
    if (addr < 0x1000 || addr >= USER_ADDR_LIMIT) {
        return false;
    }
    uint64_t phys = 0;
    uint64_t flags = 0;
    if (!wenkernel::arch::pagetable_get_in(0, addr, &phys, &flags)) {
        return false;
    }
    return (flags & wenkernel::arch::PTE_USER) != 0;
}

/* 从桶链摘除 t（t->futex_waiting 必须为 true）。 */
void bucket_unlink(Task* t) {
    Task* prev = nullptr;
    for (Task* cur = g_buckets[t->futex_bucket]; cur; prev = cur, cur = cur->futex_next) {
        if (cur == t) {
            if (prev) {
                prev->futex_next = cur->futex_next;
            } else {
                g_buckets[t->futex_bucket] = cur->futex_next;
            }
            cur->futex_next = nullptr;
            return;
        }
    }
}

/* 把等待中的 t 挂入 (uaddr, key) 所在桶。 */
void bucket_link(Task* t, u64 uaddr, u64 key) {
    u8 b = bucket_of(uaddr, key);
    t->futex_uaddr = uaddr;
    t->futex_key = key;
    t->futex_bucket = b;
    t->futex_next = g_buckets[b];
    g_buckets[b] = t;
}

/* 唤醒等待中的 t：清等待标志、置 Ready 入就绪链。 */
void wake_waiter(Task* t, bool timed_out) {
    bucket_unlink(t);
    if (t->futex_deadline != 0) {
        if (g_timed_waiters > 0) --g_timed_waiters;
        t->futex_deadline = 0;
    }
    t->futex_waiting = false;
    t->futex_timed_out = timed_out;
    sched_enqueue_ready_locked(t);
}

} // namespace

i64 futex_wait_user(u64 uaddr, u32 expected, u32 bitset, u64 deadline_tick) {
    if (!uaddr_u32_ok(uaddr)) {
        return -22; /* -EINVAL */
    }
    irq_disable();
    /* Read through the fault-fixup copy path; never dereference a user VA directly. */
    u32 observed = 0;
    if (wenkernel_copy_from_user_asm(&observed, reinterpret_cast<const void*>(uaddr), sizeof(observed)) != 0) {
        irq_enable();
        return -14; /* -EFAULT */
    }
    if (observed != expected) {
        irq_enable();
        return -11; /* -EAGAIN */
    }
    u64 now = wenkernel::time::timer_ticks();
    if (deadline_tick != 0 && deadline_tick <= now) {
        irq_enable();
        return -110; /* -ETIMEDOUT（已过期） */
    }
    Task* t = current();
    if (!t || t->is_idle) {
        /* 只有真正需要阻塞时才拒绝 idle（非阻塞错误路径对内核自测/调用方透明）。 */
        irq_enable();
        return -22;
    }
    /* M8.8：已有待递送信号时不入睡，返回 -EINTR（用户态返回路径完成递送）。 */
    if (signal_deliverable(t)) {
        irq_enable();
        return -4; /* -EINTR */
    }
    t->futex_bitset = bitset;
    t->futex_timed_out = false;
    t->futex_deadline = deadline_tick;
    if (deadline_tick != 0) ++g_timed_waiters;
    t->futex_waiting = true;
    t->sig_woken = false;
    bucket_link(t, uaddr, task_mm_key(t));
    t->state = TaskState::Blocked;
    schedule(); /* 返回时中断已开；状态由唤醒方置 Ready */
    t->futex_deadline = 0;
    if (t->sig_woken) {
        t->sig_woken = false;
        return -4; /* -EINTR：被信号打断 */
    }
    return t->futex_timed_out ? -110 : 0;
}

i64 futex_wake_user(u64 uaddr, u32 n, u32 bitset) {
    if (!uaddr_u32_ok(uaddr)) return -14; /* -EFAULT */
    irq_disable();
    Task* me = current();
    u64 key = task_mm_key(me);
    u8 b = bucket_of(uaddr, key);
    i64 woken = 0;
    Task* cur = g_buckets[b];
    while (cur) {
        Task* next = cur->futex_next;
        if (woken < static_cast<i64>(n) && cur->futex_waiting && cur->futex_uaddr == uaddr &&
            cur->futex_key == key && (cur->futex_bitset & bitset) != 0) {
            wake_waiter(cur, false);
            woken++;
        }
        cur = next;
    }
    irq_enable();
    return woken;
}

i64 futex_requeue_user(u64 uaddr, u64 uaddr2, u32 wake_n, u32 requeue_n, const u32* cmp) {
    Task* caller = current();
    if ((uaddr >= wenkernel::arch::DIRECT_MAP_BASE && caller && caller->is_user) ||
        !uaddr_u32_ok(uaddr)) {
        return -14; /* -EFAULT */
    }
    if ((uaddr2 & 3) != 0) {
        return -22;
    }
    if ((uaddr2 >= wenkernel::arch::DIRECT_MAP_BASE && caller && caller->is_user) ||
        !uaddr_u32_ok(uaddr2)) {
        return -14; /* -EFAULT: target must be a valid user futex word */
    }
    if (cmp != nullptr && !uaddr_u32_ok(reinterpret_cast<u64>(cmp))) {
        return -14; /* -EFAULT */
    }
    irq_disable();
    Task* me = current();
    u64 key = task_mm_key(me);
    if (cmp != nullptr) {
        u32 observed = 0;
        u32 expected = 0;
        if (wenkernel_copy_from_user_asm(&observed, reinterpret_cast<const void*>(uaddr), sizeof(observed)) != 0 ||
            wenkernel_copy_from_user_asm(&expected, cmp, sizeof(expected)) != 0) {
            irq_enable();
            return -14; /* -EFAULT */
        }
        if (observed != expected) {
            irq_enable();
            return -11; /* -EAGAIN */
        }
    }
    u8 b = bucket_of(uaddr, key);
    i64 moved = 0;
    Task* cur = g_buckets[b];
    while (cur) {
        Task* next = cur->futex_next;
        if (cur->futex_waiting && cur->futex_uaddr == uaddr && cur->futex_key == key) {
            if (moved < static_cast<i64>(wake_n)) {
                wake_waiter(cur, false);
                moved++;
            } else if (moved < static_cast<i64>(wake_n) + static_cast<i64>(requeue_n)) {
                /* 重排到 uaddr2：摘链后按新键入桶（futex_uaddr 更新）。 */
                bucket_unlink(cur);
                bucket_link(cur, uaddr2, key);
                moved++;
            } else {
                break;
            }
        }
        cur = next;
    }
    irq_enable();
    return moved;
}

bool futex_timeout_tick() {
    /* 常见场景没有带超时的 futex waiter；避免每个时钟 tick 扫描 64 个桶。 */
    if (g_timed_waiters == 0) return false;
    u64 now = wenkernel::time::timer_ticks();
    bool woke = false;
    for (int b = 0; b < FUTEX_BUCKETS; ++b) {
        Task* cur = g_buckets[b];
        while (cur) {
            Task* next = cur->futex_next;
            if (cur->futex_waiting && cur->futex_deadline != 0 && cur->futex_deadline <= now) {
                wake_waiter(cur, true);
                woke = true;
            }
            cur = next;
        }
    }
    return woke;
}

void futex_remove_task(Task* t) {
    if (!t || !t->futex_waiting) {
        return;
    }
    irq_disable();
    bucket_unlink(t);
    if (t->futex_deadline != 0) {
        if (g_timed_waiters > 0) --g_timed_waiters;
        t->futex_deadline = 0;
    }
    t->futex_waiting = false;
    irq_enable();
}

bool futex_debug_timeout(Task* t) {
    if (!t || !t->futex_waiting) {
        return false;
    }
    irq_disable();
    wake_waiter(t, true);
    irq_enable();
    return true;
}

/* ---- 内核自测 ---- */

namespace {

struct FutexTestCtx {
    volatile int waiter_rc;
    volatile int waiter_done;
    volatile int timeout_rc;
    volatile int timeout_done;
    volatile int requeue_rc;
    volatile int requeue_done;
};

FutexTestCtx g_ft;

/* 自测字 word[0..4] 位于内核直接映射区：uaddr_u32_ok 对直射区恒有效。 */
u32* g_ft_words = nullptr;

void ft_reset() {
    for (int i = 0; i < 5; ++i) {
        g_ft_words[i] = 0;
    }
    g_ft.waiter_rc = 0x7FFF;
    g_ft.waiter_done = 0;
    g_ft.timeout_rc = 0x7FFF;
    g_ft.timeout_done = 0;
    g_ft.requeue_rc = 0x7FFF;
    g_ft.requeue_done = 0;
}

void ft_wait_forever(void*) {
    g_ft.waiter_rc = static_cast<int>(
        futex_wait_user(reinterpret_cast<u64>(&g_ft_words[0]), 0, FUTEX_ANY, 0));
    g_ft.waiter_done = 1;
}

void ft_wait_timeout(void*) {
    u64 now = wenkernel::time::timer_ticks();
    g_ft.timeout_rc = static_cast<int>(
        futex_wait_user(reinterpret_cast<u64>(&g_ft_words[1]), 0, FUTEX_ANY, now + 30));
    g_ft.timeout_done = 1;
}

void ft_wait_requeue(void*) {
    g_ft.requeue_rc = static_cast<int>(
        futex_wait_user(reinterpret_cast<u64>(&g_ft_words[2]), 0, FUTEX_ANY, 0));
    g_ft.requeue_done = 1;
}

/* 自旋让出直到 pred 为真或超过 timeout_ticks。
 * driver 运行在 idle 上不能阻塞，且其自旋不含真实睡眠：等待超时必须用 tick 限定。 */
bool ft_spin_until(volatile int* flag, u64 timeout_ticks) {
    u64 limit = wenkernel::time::timer_ticks() + timeout_ticks;
    while (!*flag && wenkernel::time::timer_ticks() < limit) {
        sched_yield();
    }
    return *flag != 0;
}

} // namespace

#if WENKERNEL_SELFTEST
int futex_selftest() {
    if (g_ft_words == nullptr) {
        u64 pa = wenkernel::mm::pmm_alloc_pages(0);
        if (pa == 0) {
            return 1;
        }
        g_ft_words = reinterpret_cast<u32*>(wenkernel::arch::DIRECT_MAP_BASE + pa);
    }
    ft_reset();

    Task* a = task_create_kernel(ft_wait_forever, nullptr, "ft-wait", 0);
    Task* b = task_create_kernel(ft_wait_timeout, nullptr, "ft-time", 0);
    Task* c = task_create_kernel(ft_wait_requeue, nullptr, "ft-req", 0);
    if (!a || !b || !c) {
        return 1;
    }
    /* 让三个等待者各自运行一次并阻塞。 */
    {
        u64 limit = wenkernel::time::timer_ticks() + 100;
        while ((!a->futex_waiting || !b->futex_waiting || !c->futex_waiting) &&
               wenkernel::time::timer_ticks() < limit) {
            if (g_ft.waiter_done || g_ft.timeout_done || g_ft.requeue_done) {
                break; /* 有等待者提前返回：异常 */
            }
            sched_yield();
        }
    }
    if (!a->futex_waiting || !b->futex_waiting || !c->futex_waiting) {
        return 2;
    }

    /* 1) wake 唤醒 word[0] 等待者。 */
    g_ft_words[0] = 1;
    i64 n = futex_wake_user(reinterpret_cast<u64>(&g_ft_words[0]), 1, FUTEX_ANY);
    if (n != 1) {
        return 3;
    }
    if (futex_wake_user(reinterpret_cast<u64>(&g_ft_words[0]), 1, FUTEX_ANY) != 0) {
        return 4; /* 无人等待时必须返回 0 */
    }
    if (!ft_spin_until(&g_ft.waiter_done, 100)) {
        return 5;
    }
    if (g_ft.waiter_rc != 0) {
        return 6;
    }

    /* 2) 超时：deadline=now+30，由 futex_timeout_tick 唤醒。 */
    if (!ft_spin_until(&g_ft.timeout_done, 200)) {
        return 7;
    }
    if (g_ft.timeout_rc != -110) {
        return 8;
    }

    /* 3) requeue：word[2] → word[3]（wake_n=0, requeue_n=1），再唤醒 word[3]。 */
    {
        const u32* cmp_val = &g_ft_words[4]; /* 恒 0，与 word[2] 现值一致 */
        i64 moved = futex_requeue_user(reinterpret_cast<u64>(&g_ft_words[2]),
                                       reinterpret_cast<u64>(&g_ft_words[3]), 0, 1, cmp_val);
        if (moved != 1) {
            return 9;
        }
        g_ft_words[3] = 1;
        if (futex_wake_user(reinterpret_cast<u64>(&g_ft_words[3]), 1, FUTEX_ANY) != 1) {
            return 10;
        }
        if (!ft_spin_until(&g_ft.requeue_done, 100)) {
            return 11;
        }
        if (g_ft.requeue_rc != 0) {
            return 12;
        }
    }

    /* 4) 值不匹配 → -EAGAIN（word[0] 现为 1）。 */
    i64 eagain = futex_wait_user(reinterpret_cast<u64>(&g_ft_words[0]), 0xDEADu, FUTEX_ANY, 0);
    if (eagain != -11) {
        return 13;
    }

    /* 5) 未对齐地址 → -EINVAL。 */
    if (futex_wait_user(reinterpret_cast<u64>(&g_ft_words[0]) | 1u, 0, FUTEX_ANY, 0) != -22) {
        return 14;
    }

    /* 6) 已过期 deadline → -ETIMEDOUT（不阻塞）。 */
    if (futex_wait_user(reinterpret_cast<u64>(&g_ft_words[1]), 0, FUTEX_ANY, 1) != -110) {
        return 15;
    }

    return 0;
}
#endif /* WENKERNEL_SELFTEST */

/* ---- C 桥（rust/wenkernel-sys/src/syscall.rs 调用） ---- */

extern "C" long long wenkernel_futex_wait(unsigned long long uaddr, unsigned int expected,
                                      unsigned int bitset, unsigned long long deadline_tick) {
    return futex_wait_user(uaddr, expected, bitset, deadline_tick);
}

extern "C" long long wenkernel_futex_wake(unsigned long long uaddr, unsigned int n,
                                      unsigned int bitset) {
    return futex_wake_user(uaddr, n, bitset);
}

extern "C" long long wenkernel_futex_requeue(unsigned long long uaddr, unsigned long long uaddr2,
                                         unsigned int wake_n, unsigned int requeue_n,
                                         unsigned long long cmp) {
    const u32* c = cmp != 0 ? reinterpret_cast<const u32*>(cmp) : nullptr;
    return futex_requeue_user(uaddr, uaddr2, wake_n, requeue_n, c);
}

} // namespace wenkernel::sched


