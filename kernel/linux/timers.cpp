/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Linux timer_list（M29 阶段 B）。
 *
 * 只用 6.8 的 40 字节 struct timer_list 布局做「模块 ↔ 内核」的句柄，
 * 真实状态放在本文件的槽表里（单 CPU，cli 保护），因此：
 *  - 解析时不信任模块写进结构体的任何东西；
 *  - 每个 timer 需要一次 init_timer_key/timer_setup（Linux 语义一样）。
 *
 * 触发：kernel/time/timer.cpp 的每个滴答会调用
 * wenkernel_linux_jiffies_tick()，后者再调 wenkernel_linux_timer_tick()，
 * 回调在中断上下文执行，与 Linux 软/硬中断回调同样只能做非睡眠工作。
 */

#include "kernel/linux/linux_internal.h"

/* 7.x 的 timer_setup() 是宏；加载器仍需要同名符号（旧 .ko 会直接引用），
 * 先解掉宏再给一个兼容实现。 */
#undef timer_setup

namespace wenkernel::linuxabi {
namespace {

constexpr unsigned kMaxTimers = 64;

enum SlotState : unsigned char {
    kSlotFree = 0,
    kSlotInited = 1,  /* 已 init，未挂起 */
    kSlotArmed = 2,   /* 挂起中，等待 expires */
    kSlotRunning = 3, /* 回调正在执行 */
};

struct TimerSlot {
    struct timer_list* timer;
    void (*func)(struct timer_list*);
    unsigned long expires;
    unsigned char state;
};

TimerSlot g_slots[kMaxTimers];

TimerSlot* find_slot(struct timer_list* timer) {
    for (unsigned i = 0; i < kMaxTimers; ++i) {
        if (g_slots[i].state != kSlotFree && g_slots[i].timer == timer) {
            return &g_slots[i];
        }
    }
    return nullptr;
}

TimerSlot* alloc_slot(struct timer_list* timer) {
    for (unsigned i = 0; i < kMaxTimers; ++i) {
        if (g_slots[i].state == kSlotFree) {
            g_slots[i].timer = timer;
            g_slots[i].func = nullptr;
            g_slots[i].expires = 0;
            g_slots[i].state = kSlotInited;
            return &g_slots[i];
        }
    }
    return nullptr;
}

/* 等待正在执行的回调跑完（调用方不能持有 cli 临界区）。 */
void wait_running(struct timer_list* timer) {
    for (unsigned spin = 0; spin < 2000; ++spin) {
        const unsigned long saved = irq_save();
        TimerSlot* s = find_slot(timer);
        const bool running = s != nullptr && s->state == kSlotRunning;
        irq_restore(saved);
        if (!running) {
            return;
        }
        if (!sleep_forbidden()) {
            sched::task_sleep_ticks(1);
        } else {
            busy_wait_ns(100000ull);
        }
    }
}

} // namespace
} // namespace wenkernel::linuxabi

/* ------------------------------------------------------------------ */
/* 初始化                                                             */
/* ------------------------------------------------------------------ */

/* 上游 7.x 的正名：timer_init_key()（取代 6.x 的 __init_timer/
 * __init_timer_key）。timer_setup() 宏就展开成它。 */
extern "C" void timer_init_key(struct timer_list* timer,
                               void (*func)(struct timer_list*),
                               unsigned int flags, const char* name, void* key) {
    (void)name;
    (void)key;
    if (timer == nullptr) {
        return;
    }
    using namespace wenkernel::linuxabi;
    const unsigned long saved = irq_save();
    TimerSlot* slot = find_slot(timer);
    if (slot == nullptr) {
        slot = alloc_slot(timer);
    }
    if (slot == nullptr) {
        irq_restore(saved);
        printk("linux timer: slot table full (%u); timer not initialized\n",
               kMaxTimers);
        return;
    }
    slot->func = func;
    slot->expires = 0;
    slot->state = kSlotInited;
    timer->function = func;
    timer->flags = flags;
    timer->expires = 0;
    timer->entry.next = nullptr;
    timer->entry.pprev = nullptr;
    irq_restore(saved);
}

/* 6.x 的旧名字，保留导出给旧 .ko。 */
extern "C" void init_timer_key(struct timer_list* timer,
                               void (*func)(struct timer_list*),
                               unsigned int flags, const char* name, void* key) {
    timer_init_key(timer, func, flags, name, key);
}

extern "C" void __init_timer_key(struct timer_list* timer,
                                 void (*func)(struct timer_list*),
                                 unsigned int flags, const char* name,
                                 void* key) {
    timer_init_key(timer, func, flags, name, key);
}

extern "C" void __init_timer(struct timer_list* timer,
                            void (*func)(struct timer_list*),
                            unsigned int flags) {
    timer_init_key(timer, func, flags, nullptr, nullptr);
}

/* Linux 的 timer_setup 是宏，但某些代码/旧模块会直接引用符号。 */
extern "C" void timer_setup(struct timer_list* timer,
                            void (*func)(struct timer_list*),
                            unsigned int flags) {
    timer_init_key(timer, func, flags, nullptr, nullptr);
}

/* ------------------------------------------------------------------ */
/* 挂起 / 取消                                                        */
/* ------------------------------------------------------------------ */

extern "C" int mod_timer(struct timer_list* timer, unsigned long expires) {
    if (timer == nullptr) {
        return 0;
    }
    using namespace wenkernel::linuxabi;
    const unsigned long saved = irq_save();
    TimerSlot* slot = find_slot(timer);
    if (slot == nullptr) {
        slot = alloc_slot(timer);
        if (slot == nullptr) {
            irq_restore(saved);
            printk("linux timer: slot table full (%u); timer dropped\n",
                   kMaxTimers);
            return 0;
        }
        slot->func = timer->function;
    }
    if (slot->func == nullptr) {
        slot->func = timer->function;
    }
    const int was_armed = slot->state == kSlotArmed ? 1 : 0;
    slot->func = timer->function != nullptr ? timer->function : slot->func;
    slot->expires = expires;
    slot->state = kSlotArmed;
    timer->expires = expires;
    irq_restore(saved);
    return was_armed;
}

extern "C" void add_timer(struct timer_list* timer) {
    if (timer == nullptr) {
        return;
    }
    if (timer->function == nullptr) {
        printk("linux timer: add_timer() on uninitialized timer\n");
        return;
    }
    (void)mod_timer(timer, timer->expires);
}

extern "C" void add_timer_on(struct timer_list* timer, int cpu) {
    (void)cpu;
    add_timer(timer);
}

extern "C" int timer_pending(const struct timer_list* timer) {
    if (timer == nullptr) {
        return 0;
    }
    using namespace wenkernel::linuxabi;
    const unsigned long saved = irq_save();
    TimerSlot* slot = find_slot(const_cast<struct timer_list*>(timer));
    const int armed = slot != nullptr && slot->state == kSlotArmed;
    irq_restore(saved);
    return armed;
}

extern "C" int del_timer(struct timer_list* timer) {
    if (timer == nullptr) {
        return 0;
    }
    using namespace wenkernel::linuxabi;
    const unsigned long saved = irq_save();
    TimerSlot* slot = find_slot(timer);
    int was_armed = 0;
    if (slot != nullptr && slot->state == kSlotArmed) {
        slot->state = kSlotInited;
        slot->expires = 0;
        was_armed = 1;
    }
    irq_restore(saved);
    return was_armed;
}

/* 7.x 正名：timer_delete_sync()；6.x 的 del_timer_sync() 保留为别名。 */
extern "C" int timer_delete_sync(struct timer_list* timer) {
    if (timer == nullptr) {
        return 0;
    }
    const int was_armed = del_timer(timer);
    using namespace wenkernel::linuxabi;
    wait_running(timer);
    return was_armed;
}

extern "C" int del_timer_sync(struct timer_list* timer) {
    return timer_delete_sync(timer);
}

/* 7.x 的 timer_delete()：不等待正在执行的回调。 */
extern "C" int timer_delete(struct timer_list* timer) { return del_timer(timer); }

/* timer_shutdown_sync()：取消并保证之后不能再被重新挂起（模块退出时用）。 */
extern "C" void timer_shutdown_sync(struct timer_list* timer) {
    (void)timer_delete_sync(timer);
}

/* ------------------------------------------------------------------ */
/* jiffies 辅助 / 滴答处理                                            */
/* ------------------------------------------------------------------ */

extern "C" unsigned long get_jiffies_64(void) {
    return __atomic_load_n(&jiffies, __ATOMIC_RELAXED);
}

extern "C" unsigned long msecs_to_jiffies(const unsigned int m) {
    using namespace wenkernel::linuxabi;
    const unsigned long long ticks =
        ns_to_ticks_ceil(static_cast<unsigned long long>(m) * 1000000ull);
    return ticks == 0 ? 1 : static_cast<unsigned long>(ticks);
}

extern "C" unsigned long round_jiffies(unsigned long j) {
    using namespace wenkernel::linuxabi;
    const unsigned long long h = tick_hz();
    if (h <= 1) {
        return j;
    }
    const unsigned long long unit = static_cast<unsigned long long>(h);
    const unsigned long long value = static_cast<unsigned long long>(j);
    return static_cast<unsigned long>(((value + unit - 1ull) / unit) * unit);
}

extern "C" unsigned long round_jiffies_relative(unsigned long j) {
    /* 本内核只有一个 CPU 时钟，相对量按同样粒度向上取整即可。 */
    return round_jiffies(j);
}

/* 7.x 的 up 变体：只向上取整（本内核无 deferred/idle 区别，与 round_* 同义）。 */
extern "C" unsigned long round_jiffies_up(unsigned long j) {
    return round_jiffies(j);
}

extern "C" unsigned long round_jiffies_up_relative(unsigned long j) {
    return round_jiffies(j);
}

/* 7.x 新增/改名的定时器入口，驱动常见调用点。 */
extern "C" void add_timer_local(struct timer_list* timer) { add_timer(timer); }

extern "C" void add_timer_global(struct timer_list* timer) { add_timer(timer); }

extern "C" int timer_delete_sync_try(struct timer_list* timer) {
    /* 非阻塞版本：只尝试取消，不等回调跑完。 */
    return del_timer(timer);
}

extern "C" int timer_shutdown(struct timer_list* timer) { return del_timer(timer); }

extern "C" int mod_timer_pending(struct timer_list* timer, unsigned long expires) {
    if (timer == nullptr || !timer_pending(timer)) {
        return 0;
    }
    return mod_timer(timer, expires);
}

extern "C" int timer_reduce(struct timer_list* timer, unsigned long expires) {
    if (timer == nullptr) {
        return 0;
    }
    if (timer_pending(timer) &&
        static_cast<long>(timer->expires - expires) <= 0) {
        return 0; /* 已更早，不动 */
    }
    return mod_timer(timer, expires);
}

extern "C" void wenkernel_linux_timer_tick(void) {
    using namespace wenkernel::linuxabi;
    const unsigned long now = __atomic_load_n(&jiffies, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < kMaxTimers; ++i) {
        TimerSlot* slot = &g_slots[i];
        if (slot->state != kSlotArmed) {
            continue;
        }
        if (static_cast<long>(slot->expires - now) > 0) {
            continue;
        }
        slot->state = kSlotRunning;
        struct timer_list* timer = slot->timer;
        void (*func)(struct timer_list*) = slot->func;
        if (func != nullptr && timer != nullptr) {
            func(timer);
        }
        if (slot->state == kSlotRunning) {
            slot->state = kSlotInited;
            slot->expires = 0;
        }
    }
}
