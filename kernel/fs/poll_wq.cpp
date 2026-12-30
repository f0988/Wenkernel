/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kernel/fs/poll_wq.h"
#include "kernel/fs/vfs.h" /* WENKERNEL_EINTR */

#include "kernel/sched/sched.h"
#include "kernel/sched/signal.h"
#include "kernel/sched/task.h"
#include "kernel/sched/wait_queue.h"
#include "kernel/time/timer.h"

namespace wenkernel::pollwq {
namespace {

sched::WaitQueue g_waiters{nullptr, nullptr};
unsigned long long g_generation = 0;

inline void irq_off() { __asm__ volatile("cli" ::: "memory"); }
inline void irq_on() { __asm__ volatile("sti" ::: "memory"); }

/* 读取调用方进入时的中断状态，供 signal 保持原状。 */
unsigned long long irq_flags() {
    unsigned long long f;
    __asm__ volatile("pushfq; popq %0" : "=r"(f));
    return f;
}

} // namespace
} // namespace wenkernel::pollwq

extern "C" unsigned long long wenkernel_poll_gen(void) {
    using namespace wenkernel::pollwq;
    const unsigned long long f = irq_flags();
    const bool was_on = (f & (1ULL << 9)) != 0;
    irq_off();
    const unsigned long long g = g_generation;
    if (was_on) irq_on();
    return g;
}

extern "C" void wenkernel_poll_signal(void) {
    using namespace wenkernel::pollwq;
    const unsigned long long f = irq_flags();
    const bool was_on = (f & (1ULL << 9)) != 0;
    irq_off();
    ++g_generation;
    wenkernel::sched::wait_queue_wake_all(&g_waiters);
    if (was_on) irq_on();
}

extern "C" long wenkernel_poll_block(unsigned long long observed_gen,
                                     unsigned long long ticks) {
    using namespace wenkernel::pollwq;
    wenkernel::sched::Task* t = wenkernel::sched::current();
    /* 内核上下文（idle/启动自测）没有第二个上下文能唤醒，直接返回让调用方
     * 退化为轮询一次，避免死等。 */
    if (t == nullptr || t->is_idle) {
        return observed_gen != g_generation ? 1 : 0;
    }

    irq_off();
    /* 关键：generation 比对与入队在同一关中断临界区。若扫描期间有 fd
     * 变化，signal 已经递增 gen，这里立刻返回让调用方重扫。 */
    if (g_generation != observed_gen) {
        irq_on();
        return 1;
    }
    if (wenkernel::sched::signal_deliverable(t)) {
        irq_on();
        return -WENKERNEL_EINTR;
    }
    if (ticks == 0) {
        irq_on();
        return 0; /* 契约：0 = 不睡，直接返回（调用方按超时处理）。 */
    }
    t->sig_woken = false;
    /* 超时：用 sleep_deadline + task_sleep_tick 的既有机制。注意
     * wait_queue_sleep_locked 会置 Blocked 并 schedule，deadline 到点时
     * task_wake() 会先 wait_queue_detach_locked 再置 Ready，两条唤醒路径
     * （signal 的 wake_all 与 timer 的 task_wake）互斥安全。 */
    t->sleep_deadline = wenkernel::time::timer_ticks() + ticks;
    if (!wenkernel::sched::wait_queue_sleep_locked(&g_waiters)) {
        t->sleep_deadline = 0;
        irq_on();
        return -WENKERNEL_EINTR;
    }
    t->sleep_deadline = 0;
    irq_on();
    if (t->sig_woken) {
        t->sig_woken = false;
        return -WENKERNEL_EINTR;
    }
    return 1; /* 被唤醒：调用方重扫（无论是否真有就绪 fd，重扫代价可接受）。 */
}
