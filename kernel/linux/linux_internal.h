/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_LINUX_INTERNAL_H
#define WENKERNEL_KERNEL_LINUX_INTERNAL_H



#include "include/linux_abi/linux_abi.h"
#include "kernel/sched/sched.h"
#include "kernel/sched/task.h"
#include "kernel/sched/wait_queue.h"
#include "kernel/time/timer.h"

/* 由 kernel/time/timer.cpp 与 kernel/sched/signal.cpp 提供的 C 桥；
 * 这里只声明，避免把 Rust 侧头文件拉进 C++。 */
extern "C" unsigned long long wenkernel_monotonic_ns(void);
extern "C" unsigned long long wenkernel_signal_pending(void);
extern "C" unsigned long long wenkernel_uptime_ticks(void);

namespace wenkernel::linuxabi {

/* ---------------- 中断状态 ---------------- */

inline unsigned long irq_save() {
    unsigned long flags = 0;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags)::"memory");
    __asm__ volatile("cli" ::: "memory");
    return flags;
}

inline void irq_restore(unsigned long flags) {
    if ((flags & 0x200ul) != 0) {
        __asm__ volatile("sti" ::: "memory");
    } else {
        __asm__ volatile("cli" ::: "memory");
    }
}

inline void irq_disable() { __asm__ volatile("cli" ::: "memory"); }
inline void irq_enable() { __asm__ volatile("sti" ::: "memory"); }

inline bool irqs_enabled() {
    unsigned long flags = 0;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags)::"memory");
    return (flags & 0x200ul) != 0;
}

/* 当前上下文不能睡眠：中断未开（持有 cli 临界区）或正处在 idle。 */
inline bool sleep_forbidden() {
    if (!irqs_enabled()) {
        return true;
    }
    sched::Task* t = sched::current();
    return t == nullptr || t->is_idle;
}

/* ---------------- 时间 ---------------- */

inline unsigned long long now_ns() { return wenkernel_monotonic_ns(); }

inline unsigned long long tick_hz() {
    const unsigned long long f = time::timer_frequency();
    return f == 0 ? 100ull : f;
}

inline unsigned long long ns_to_ticks_ceil(unsigned long long ns) {
    if (ns == 0) {
        return 0;
    }
    const unsigned long long h = tick_hz();
    const unsigned long long whole = ns / 1000000000ull;
    const unsigned long long frac = ns % 1000000000ull;
    unsigned long long ticks = whole * h;
    ticks += (frac * h + 999999999ull) / 1000000000ull;
    return ticks == 0 ? 1 : ticks;
}

inline unsigned long long ticks_to_ns(unsigned long long ticks) {
    const unsigned long long h = tick_hz();
    return (ticks / h) * 1000000000ull + ((ticks % h) * 1000000000ull) / h;
}

/* 睡眠 ns 粒度不足一个 tick 时按一个 tick 睡（最少让出 CPU 一次）。 */
inline void sleep_ns(unsigned long long ns) {
    if (sleep_forbidden()) {
        return;
    }
    unsigned long long ticks = ns_to_ticks_ceil(ns);
    if (ticks == 0) {
        ticks = 1;
    }
    sched::task_sleep_ticks(ticks);
}

inline void sleep_ms(unsigned long ms) { sleep_ns(ms * 1000000ull); }

/* 忙等（不可睡眠上下文用）。用 TSC/单调钟对齐，不依赖固定循环次数。 */
inline void busy_wait_ns(unsigned long long ns) {
    const unsigned long long deadline = now_ns() + ns;
    while (now_ns() < deadline) {
        __asm__ volatile("pause" ::: "memory");
    }
}

/* ---------------- 等待队列桥接 ---------------- */

/*
 * 两条路：
 *   1) completion 的 swait_queue_head.task_list 仍是内嵌 list_head，
 *      struct list_head{next,prev} 与 sched::WaitQueue{head,tail} 同为两个
 *      指针，直接 reinterpret 复用（模块从不手工操作该链表）。
 *   2) 7.x 的 mutex/rwsem/semaphore 只留了 first_waiter 指针，没有内嵌
 *      等待队列空间，因此这两个原语改用「按锁地址索引的旁路槽表」——
 *      见 kernel/linux/locks.cpp 的 find_slot()/get_slot()。这里只提供队列
 *      指针上的重载，让两边的调用点长得一样。
 */
inline sched::WaitQueue* as_wait_queue(struct list_head* list) {
    return reinterpret_cast<sched::WaitQueue*>(list);
}

/*
 * 静态 LIST_HEAD_INIT / __MUTEX_INITIALIZER 会让 head==&head 自指，
 * 而 WaitQueue 约定空 == nullptr。凡进入实现前先归一化一次。
 */
inline void normalize_wait_list(struct list_head* list) {
    if (list->next == list && list->prev == list) {
        list->next = nullptr;
        list->prev = nullptr;
    }
}

/*
 * 在 IF=0 的临界区里「重新检查条件后睡眠」。返回后任务已是 Running，
 * 且 schedule() 的尾声已经开了中断（见 kernel/sched/sched.cpp:328）。
 */
inline bool sleep_locked(struct list_head* list) {
    return sched::wait_queue_sleep_locked(as_wait_queue(list));
}

inline bool sleep_locked(sched::WaitQueue* q) {
    return q != nullptr && sched::wait_queue_sleep_locked(q);
}

inline void wake_one(struct list_head* list) {
    normalize_wait_list(list);
    (void)sched::wait_queue_wake_one(as_wait_queue(list));
}

/* 直接对内核自己的等待队列唤醒（工作队列/旁路槽表内部用）。 */
inline void wake_one(sched::WaitQueue* q) {
    if (q != nullptr) {
        (void)sched::wait_queue_wake_one(q);
    }
}

inline unsigned wake_all(struct list_head* list) {
    normalize_wait_list(list);
    return sched::wait_queue_wake_all(as_wait_queue(list));
}

inline unsigned wake_all(sched::WaitQueue* q) {
    return q != nullptr ? sched::wait_queue_wake_all(q) : 0u;
}

/* ---------------- 当前任务 ---------------- */

inline unsigned long current_id() {
    sched::Task* t = sched::current();
    if (t == nullptr) {
        return 1;
    }
    return static_cast<unsigned long>(t->pid == 0 ? 1 : t->pid);
}

inline bool signal_pending() { return wenkernel_signal_pending() != 0; }

} // namespace wenkernel::linuxabi

#endif /* WENKERNEL_KERNEL_LINUX_INTERNAL_H */
