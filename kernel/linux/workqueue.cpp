/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Linux 工作队列 / work_struct / delayed_work（M29 阶段 B）。
 *
 * 一个内核工作线程（wen_workqueue 内核任务）按 FIFO 顺序执行排队的工作项。
 * 与 Linux 的差异（都记在 docs/modules.md）：
 *  - 所有队列共用一个执行线程——没有 per-cpu / max_active / 优先级语义；
 *  - queue_work 的返回值语义保留：已在队列或正在执行时返回 false；
 *  - 延迟工作复用 kernel/linux/timers.cpp 的 timer_list 实现。
 *
 * 工作项状态用内核侧槽表记（不写模块的 work_struct 字段），只看 func。
 */

#include "kernel/linux/linux_internal.h"

namespace sched = wenkernel::sched;

namespace wenkernel::linuxabi {
namespace {

constexpr unsigned kMaxWorkItems = 64;
constexpr unsigned kQueueLen = 64;

struct WorkEntry {
    struct work_struct* work;
    struct workqueue_struct* wq;
    unsigned char state; /* 0 = 空闲，1 = 排队中，2 = 执行中 */
};

WorkEntry g_items[kMaxWorkItems];
struct work_struct* g_ring[kQueueLen];
unsigned g_ring_head;
unsigned g_ring_tail;
unsigned g_ring_count;

sched::WaitQueue g_worker_wait;
sched::Task* g_worker;
bool g_worker_starting;

WorkEntry* find_entry(struct work_struct* work) {
    for (unsigned i = 0; i < kMaxWorkItems; ++i) {
        if (g_items[i].state != 0 && g_items[i].work == work) {
            return &g_items[i];
        }
    }
    return nullptr;
}

WorkEntry* alloc_entry(struct work_struct* work) {
    for (unsigned i = 0; i < kMaxWorkItems; ++i) {
        if (g_items[i].state == 0) {
            g_items[i].work = work;
            g_items[i].wq = nullptr;
            g_items[i].state = 1;
            return &g_items[i];
        }
    }
    return nullptr;
}

bool ring_push(struct work_struct* work) {
    if (g_ring_count >= kQueueLen) {
        return false;
    }
    g_ring[g_ring_tail] = work;
    g_ring_tail = (g_ring_tail + 1u) % kQueueLen;
    ++g_ring_count;
    return true;
}

struct work_struct* ring_pop() {
    if (g_ring_count == 0) {
        return nullptr;
    }
    struct work_struct* work = g_ring[g_ring_head];
    g_ring_head = (g_ring_head + 1u) % kQueueLen;
    --g_ring_count;
    return work;
}

bool ring_remove(struct work_struct* work) {
    unsigned idx = g_ring_head;
    for (unsigned i = 0; i < g_ring_count; ++i) {
        if (g_ring[idx] == work) {
            /* 后面的元素整体前移（队列很短，直接搬）。 */
            unsigned j = idx;
            for (unsigned k = i; k + 1 < g_ring_count; ++k) {
                g_ring[j] = g_ring[(j + 1u) % kQueueLen];
                j = (j + 1u) % kQueueLen;
            }
            g_ring_tail = (g_ring_tail + kQueueLen - 1u) % kQueueLen;
            --g_ring_count;
            return true;
        }
        idx = (idx + 1u) % kQueueLen;
    }
    return false;
}

void worker_main(void* arg);

void ensure_worker() {
    if (g_worker != nullptr || g_worker_starting) {
        return;
    }
    if (sleep_forbidden()) {
        /* 中断上下文里不能建任务：交给下一次线程上下文的 enqueue。 */
        return;
    }
    g_worker_starting = true;
    sched::Task* t = sched::task_create_kernel(worker_main, nullptr,
                                               "wen_workqueue", 0);
    g_worker = t;
    g_worker_starting = false;
    if (t == nullptr) {
        printk("linux wq: cannot create worker thread; work runs inline\n");
    }
}

void worker_main(void* arg) {
    (void)arg;
    for (;;) {
        const unsigned long saved = irq_save();
        struct work_struct* work = ring_pop();
        if (work == nullptr) {
            (void)sched::wait_queue_sleep_locked(&g_worker_wait);
            irq_restore(saved);
            continue;
        }
        WorkEntry* entry = find_entry(work);
        if (entry != nullptr) {
            entry->state = 2;
        }
        irq_restore(saved);

        if (work->func != nullptr) {
            work->func(work);
        }

        const unsigned long done = irq_save();
        WorkEntry* still = find_entry(work);
        if (still != nullptr && still->state == 2) {
            still->state = 0;
            still->work = nullptr;
        }
        irq_restore(done);
    }
}

} // namespace
} // namespace wenkernel::linuxabi

/* ------------------------------------------------------------------ */
/* 系统工作队列                                                       */
/* ------------------------------------------------------------------ */

extern "C" {
struct workqueue_struct wen_wq_system = {"events", {0}};
struct workqueue_struct wen_wq_highpri = {"events_highpri", {0}};
struct workqueue_struct wen_wq_long = {"events_long", {0}};
struct workqueue_struct wen_wq_unbound = {"events_unbound", {0}};
struct workqueue_struct wen_wq_freezable = {"events_freezable", {0}};
struct workqueue_struct wen_wq_power_efficient = {"events_power_efficient",
                                                 {0}};

struct workqueue_struct* system_wq = &wen_wq_system;
struct workqueue_struct* system_highpri_wq = &wen_wq_highpri;
struct workqueue_struct* system_long_wq = &wen_wq_long;
struct workqueue_struct* system_unbound_wq = &wen_wq_unbound;
struct workqueue_struct* system_freezable_wq = &wen_wq_freezable;
struct workqueue_struct* system_power_efficient_wq = &wen_wq_power_efficient;
}

/* ------------------------------------------------------------------ */
/* 入队 / 调度                                                        */
/* ------------------------------------------------------------------ */

extern "C" bool queue_work(struct workqueue_struct* wq, struct work_struct* work) {
    if (work == nullptr) {
        return false;
    }
    using namespace wenkernel::linuxabi;
    const unsigned long saved = irq_save();
    WorkEntry* entry = find_entry(work);
    if (entry != nullptr && entry->state != 0) {
        irq_restore(saved);
        return false; /* 已排队或正在执行 */
    }
    if (entry == nullptr) {
        entry = alloc_entry(work);
        if (entry == nullptr) {
            printk("linux wq: work item table full (%u)\n", kMaxWorkItems);
            irq_restore(saved);
            return false;
        }
    }
    entry->wq = wq == nullptr ? system_wq : wq;
    entry->state = 1;
    if (!ring_push(work)) {
        entry->state = 0;
        entry->work = nullptr;
        printk("linux wq: queue full (%u)\n", kQueueLen);
        irq_restore(saved);
        return false;
    }
    irq_restore(saved);

    /* 建线程/唤醒都放到中断打开之后：task_create_kernel 会分配并可能调度。 */
    ensure_worker();
    if (g_worker != nullptr) {
        const unsigned long w = irq_save();
        wake_one(&g_worker_wait);
        irq_restore(w);
        return true;
    }

    /* 没有工作线程（中断上下文或创建失败）：就地执行，保证不丢工作。 */
    {
        const unsigned long inl = irq_save();
        entry->state = 2;
        (void)ring_remove(work);
        irq_restore(inl);
    }
    if (work->func != nullptr) {
        work->func(work);
    }
    {
        const unsigned long done = irq_save();
        WorkEntry* still = find_entry(work);
        if (still != nullptr) {
            still->state = 0;
            still->work = nullptr;
        }
        irq_restore(done);
    }
    return true;
}

extern "C" bool schedule_work(struct work_struct* work) {
    return queue_work(system_wq, work);
}

namespace {

/* delayed_work 里的 timer 回调：timer 在 dwork 内偏移 32（work 之后）。 */
void delayed_trampoline(struct timer_list* timer) {
    struct delayed_work* dwork = reinterpret_cast<struct delayed_work*>(
        reinterpret_cast<unsigned char*>(timer) -
        offsetof(struct delayed_work, timer));
    (void)queue_work(dwork->wq != nullptr ? dwork->wq : system_wq, &dwork->work);
}

} // namespace

extern "C" bool mod_delayed_work(struct workqueue_struct* wq,
                                 struct delayed_work* dwork,
                                 unsigned long delay) {
    if (dwork == nullptr) {
        return false;
    }
    dwork->wq = wq == nullptr ? system_wq : wq;
    dwork->timer.function = delayed_trampoline;
    const unsigned long expires =
        __atomic_load_n(&jiffies, __ATOMIC_RELAXED) + delay;
    return mod_timer(&dwork->timer, expires) == 0;
}

extern "C" bool schedule_delayed_work(struct delayed_work* dwork,
                                      unsigned long delay) {
    return mod_delayed_work(system_wq, dwork, delay);
}

/* ------------------------------------------------------------------ */
/* 取消 / 刷新                                                        */
/* ------------------------------------------------------------------ */

extern "C" bool cancel_work_sync(struct work_struct* work) {
    if (work == nullptr) {
        return false;
    }
    using namespace wenkernel::linuxabi;
    const unsigned long saved = irq_save();
    WorkEntry* entry = find_entry(work);
    if (entry == nullptr) {
        irq_restore(saved);
        return false;
    }
    if (entry->state == 1) {
        (void)ring_remove(work);
        entry->state = 0;
        entry->work = nullptr;
        irq_restore(saved);
        return true;
    }
    const bool running = entry->state == 2;
    irq_restore(saved);
    if (!running) {
        return false;
    }
    /* 等执行结束（单 CPU：等 worker 跑完这一项）。 */
    for (unsigned spin = 0; spin < 2000; ++spin) {
        const unsigned long s = irq_save();
        WorkEntry* e = find_entry(work);
        const bool busy = e != nullptr && e->state == 2;
        irq_restore(s);
        if (!busy) {
            break;
        }
        if (!sleep_forbidden()) {
            sched::task_sleep_ticks(1);
        } else {
            busy_wait_ns(100000ull);
        }
    }
    return false;
}

extern "C" bool cancel_delayed_work(struct delayed_work* dwork) {
    if (dwork == nullptr) {
        return false;
    }
    const int timer_was_pending = del_timer(&dwork->timer);
    const bool work_was_pending = cancel_work_sync(&dwork->work);
    return timer_was_pending != 0 || work_was_pending;
}

extern "C" bool cancel_delayed_work_sync(struct delayed_work* dwork) {
    if (dwork == nullptr) {
        return false;
    }
    const int timer_was_pending = del_timer_sync(&dwork->timer);
    const bool work_was_pending = cancel_work_sync(&dwork->work);
    return timer_was_pending != 0 || work_was_pending;
}

extern "C" bool flush_work(struct work_struct* work) {
    if (work == nullptr) {
        return false;
    }
    /* 等执行结束并把排队项摘下（cancel 的等待语义对 flush 同样适用）。 */
    (void)cancel_work_sync(work);
    using namespace wenkernel::linuxabi;
    const unsigned long saved = irq_save();
    WorkEntry* entry = find_entry(work);
    const bool busy = entry != nullptr && entry->state != 0;
    irq_restore(saved);
    return !busy;
}

extern "C" bool flush_workqueue(struct workqueue_struct* wq) {
    (void)wq;
    using namespace wenkernel::linuxabi;
    for (unsigned spin = 0; spin < 2000; ++spin) {
        const unsigned long saved = irq_save();
        bool busy = g_ring_count != 0;
        for (unsigned i = 0; i < kMaxWorkItems; ++i) {
            if (g_items[i].state == 2) {
                busy = true;
            }
        }
        irq_restore(saved);
        if (!busy) {
            return true;
        }
        if (!sleep_forbidden()) {
            sched::task_sleep_ticks(1);
        } else {
            busy_wait_ns(100000ull);
        }
    }
    return false;
}

extern "C" struct workqueue_struct* alloc_workqueue(const char* fmt,
                                                    unsigned int flags,
                                                    int max_active, ...) {
    (void)flags;
    (void)max_active;
    if (fmt == nullptr) {
        return nullptr;
    }
    struct workqueue_struct* wq = static_cast<struct workqueue_struct*>(
        kmalloc(sizeof(struct workqueue_struct), GFP_KERNEL));
    if (wq == nullptr) {
        return nullptr;
    }
    memset(wq, 0, sizeof(*wq));
    size_t len = strlen(fmt);
    if (len >= 32) {
        len = 31;
    }
    char* name = static_cast<char*>(kmalloc(len + 1, GFP_KERNEL));
    if (name != nullptr) {
        for (size_t i = 0; i < len; ++i) {
            name[i] = fmt[i];
        }
        name[len] = '\0';
        wq->name = name;
    }
    return wq;
}

extern "C" void destroy_workqueue(struct workqueue_struct* wq) {
    if (wq == nullptr || wq == system_wq || wq == system_highpri_wq ||
        wq == system_long_wq || wq == system_unbound_wq ||
        wq == system_freezable_wq || wq == system_power_efficient_wq) {
        return;
    }
    (void)flush_workqueue(wq);
    if (wq->name != nullptr) {
        kfree(wq->name);
    }
    kfree(wq);
}
