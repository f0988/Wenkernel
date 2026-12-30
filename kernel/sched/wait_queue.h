/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_SCHED_WAIT_QUEUE_H
#define WENKERNEL_KERNEL_SCHED_WAIT_QUEUE_H

/*
 * Intrusive single-CPU wait queues.
 *
 * SMP RED LINE: these queues are protected only by disabling interrupts on
 * the local CPU; this is not cross-CPU synchronization. Before enabling SMP
 * queue users, protect queue/task linkage with an appropriate spinlock (and
 * define lock ordering for sleep/wakeup paths).
 *
 * Sleep protocol:
 *   1. Disable interrupts.
 *   2. Re-check the condition while interrupts are disabled.
 *   3. If still false, call wait_queue_sleep_locked().
 *
 * The condition check and enqueue/block transition must be in the same
 * interrupt-disabled critical section. Otherwise a wakeup can be lost.
 * Do not hold a spinlock across wait_queue_sleep_locked().
 */

#include "kernel/sched/sched.h"

namespace wenkernel::sched {

struct WaitQueue {
    Task* head;
    Task* tail;
};

inline void wait_queue_init(WaitQueue* q) {
    if (!q) return;
    q->head = nullptr;
    q->tail = nullptr;
}

/* Caller MUST have interrupts disabled. Detach a task woken by a signal or
 * another subsystem so it cannot remain linked while it retries the condition.
 * Invariant: wait_queue_owner, prev/next, and the queue's head/tail must agree.
 * This O(1) operation assumes that invariant; a mismatch indicates queue
 * corruption and must not be treated as a recoverable membership condition. */
inline void wait_queue_detach_locked(Task* t) {
    if (!t || !t->wait_queue_owner) return;
    WaitQueue* q = static_cast<WaitQueue*>(t->wait_queue_owner);
    Task* prev = t->wait_prev;
    Task* next = t->wait_next;
    if (prev) prev->wait_next = next;
    else if (q->head == t) q->head = next;
    if (next) next->wait_prev = prev;
    else if (q->tail == t) q->tail = prev;
    t->wait_prev = nullptr;
    t->wait_next = nullptr;
    t->wait_queue_owner = nullptr;
}

/* Caller MUST have interrupts disabled and must have re-checked its condition. */
inline bool wait_queue_sleep_locked(WaitQueue* q) {
    if (!q) return false;
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags));
    if (flags & (1ULL << 9)) return false; /* caller must hold the IRQ-disabled critical section */
    Task* t = current();
    if (!t || t->is_idle || t->state != TaskState::Running ||
        t->wait_queue_owner != nullptr) {
        return false;
    }

    t->wait_prev = q->tail;
    t->wait_next = nullptr;
    t->wait_queue_owner = q;
    if (q->tail) {
        q->tail->wait_next = t;
    } else {
        q->head = t;
    }
    q->tail = t;

    /* Publish the blocked state before scheduling; wakeups use the same IRQ guard. */
    t->state = TaskState::Blocked;
    schedule();
    return true;
}

inline bool wait_queue_wake_one(WaitQueue* q) {
    if (!q) return false;
    unsigned long long flags;
    /*
     * The flags read and CLI are not atomic: an IRQ could run between them.
     * Current callers update these queues from task context, not IRQ handlers.
     * If an IRQ-context caller is added, use an IRQ-safe save-and-disable
     * primitive and ensure the handler cannot touch the same queue.
     */
    __asm__ volatile("pushfq; popq %0" : "=r"(flags));
    __asm__ volatile("cli" ::: "memory");

    Task* t = q->head;
    if (!t) {
        if (flags & (1ULL << 9)) __asm__ volatile("sti" ::: "memory");
        return false;
    }

    q->head = t->wait_next;
    if (q->head) q->head->wait_prev = nullptr;
    else q->tail = nullptr;
    t->wait_prev = nullptr;
    t->wait_next = nullptr;
    t->wait_queue_owner = nullptr;
    if (t->state == TaskState::Blocked) {
        sched_enqueue_ready_locked(t);
    }

    if (flags & (1ULL << 9)) __asm__ volatile("sti" ::: "memory");
    return true;
}

inline unsigned wait_queue_wake_all(WaitQueue* q) {
    if (!q) return 0;
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags));
    __asm__ volatile("cli" ::: "memory");

    unsigned count = 0;
    Task* t = q->head;
    q->head = nullptr;
    q->tail = nullptr;
    while (t) {
        Task* next = t->wait_next;
        t->wait_prev = nullptr;
        t->wait_next = nullptr;
        t->wait_queue_owner = nullptr;
        if (t->state == TaskState::Blocked) {
            sched_enqueue_ready_locked(t);
            ++count;
        }
        t = next;
    }

    if (flags & (1ULL << 9)) __asm__ volatile("sti" ::: "memory");
    return count;
}

} // namespace wenkernel::sched

#endif /* WENKERNEL_KERNEL_SCHED_WAIT_QUEUE_H */

