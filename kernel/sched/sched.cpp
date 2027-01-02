/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kernel/res/wrc_account.h"
#include "kernel/sched/sched.h"
#include "kernel/security/caps.h"
#include "kernel/sched/wait_queue.h"

#include "arch/x86_64/apic/lapic.h"
#include "arch/x86_64/cpu/cpu.h"
#include "arch/x86_64/cpu/gdt.h"
#include "arch/x86_64/cpu/msr.h"
#include "arch/x86_64/fpu/fpu.h"
#include "arch/x86_64/mm/pagetable.h"
#include "config/serial.h"
#include "kernel/lib/klog.h"   /* 临时诊断：irq 内节拍信标用 */
#include "kernel/time/timer.h"  /* 临时诊断：节拍信标取全局毫秒 */

/*
 * EEVDF 调度器（M4）；M11.1 多核化。
 * 就绪队列为一条全局链表，由 s_sched_lock（cli + 自旋）保护；
 * “当前任务/重调度标志”是 per-CPU 状态（Cpu，GS 段寻址）。
 * 每颗 CPU 拥有自己的静态 idle 任务（不进任务池，task_live_count
 * 不计入，kmain 的 drain 循环语义不变）。
 *
 * 切换协议（防 prev 栈在切换窗口被其他 CPU 抢占）：
 *   持锁时把 prev 置 Ready 入队并打 on_cpu=true；切到 next 前释放锁；
 *   next 在本 CPU 上跑起来后，由切换尾声清掉本 CPU 记录的 prev_task
 *   的 on_cpu。pick_next 只挑 !on_cpu 的任务（自己的 prev 例外——
 *   next==prev 的短路路径直接原地清掉）。
 */

namespace wenkernel::sched {

extern "C" void __switch_to(Task* prev, Task* next);
extern "C" void wenkernel_time_account_context_switch(void);
/* M12：cgroup CPU 带宽（kernel/cgroup/cgroup.cpp 实现）。timer_tick 在每个
 * 时钟滴答推进周期边界并解除节流；sched_tick 给当前任务记 tick。 */
extern "C" void wenkernel_cgroup_timer_tick();
extern "C" void wenkernel_cgroup_sched_tick(void* task);

namespace {

Task* s_ready_head = nullptr;
Task* s_ready_tail = nullptr;
u64 s_next_pid = 1;
u64 s_idle_root = 0;        /* M8.7：idle（内核线程）的根页表物理地址 */
Task s_idle_tasks[wenkernel::arch::kMaxCpus];

/* M11.1：就绪队列自旋锁。获取时关中断并原子占位；释放恢复 IF。
 * 调用方进入时若 IF=1，出来仍是 IF=1（schedule 恢复点亮的前提）。 */
volatile unsigned char s_sched_lock = 0;

inline bool irq_enabled() {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags));
    return (flags & (1ULL << 9)) != 0;
}
inline void irq_disable() { __asm__ volatile("cli" ::: "memory"); }
inline void irq_enable() { __asm__ volatile("sti" ::: "memory"); }

inline void lock_acquire(unsigned long long* saved_flags) {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags) : : "memory");
    irq_disable();
    while (__atomic_test_and_set(&s_sched_lock, __ATOMIC_ACQUIRE)) {
        __asm__ volatile("pause");
    }
    *saved_flags = flags;
}

inline void lock_release(unsigned long long saved_flags) {
    __atomic_clear(&s_sched_lock, __ATOMIC_RELEASE);
    if (saved_flags & (1ULL << 9)) {
        irq_enable();
    }
}

void enqueue(Task* t) {
    t->next = nullptr;
    if (s_ready_tail) {
        s_ready_tail->next = t;
    } else {
        s_ready_head = t;
    }
    s_ready_tail = t;
}

void unlink(Task* t) {
    Task* prev = nullptr;
    for (Task* cur = s_ready_head; cur; prev = cur, cur = cur->next) {
        if (cur == t) {
            if (prev) {
                prev->next = cur->next;
            } else {
                s_ready_head = cur->next;
            }
            if (s_ready_tail == cur) {
                s_ready_tail = prev;
            }
            cur->next = nullptr;
            return;
        }
    }
}

/* M11.1：跳过 on_cpu（仍在某颗 CPU 的切换窗口里跑着）的任务；
 * 例外是本 CPU 自己刚让出的 prev——next==prev 路径会立刻清掉它。 */
Task* pick_next(Task* own_prev) {
    if (!s_ready_head) {
        return nullptr;
    }
    i64 sum = 0;
    u64 wsum = 0;
    for (Task* t = s_ready_head; t; t = t->next) {
        if (t->on_cpu && t != own_prev) {
            continue;
        }
        if (t->cg_throttled || t->cg_frozen) {
            continue;
        }
        sum += t->vruntime * (i64)t->weight;
        wsum += t->weight;
    }
    i64 vtime = wsum ? sum / (i64)wsum : 0;

    Task* eligible = nullptr;
    Task* eligible_prev = nullptr;
    Task* fallback = nullptr;
    Task* fallback_prev = nullptr;
    Task* prev = nullptr;
    for (Task* t = s_ready_head; t; prev = t, t = t->next) {
        if (t->on_cpu && t != own_prev) {
            continue;
        }
        if (t->cg_throttled || t->cg_frozen) {
            continue;
        }
        if (t->vruntime <= vtime) {
            if (!eligible || t->deadline < eligible->deadline) {
                eligible = t;
                eligible_prev = prev;
            }
        }
        if (!fallback || t->vruntime < fallback->vruntime) {
            fallback = t;
            fallback_prev = prev;
        }
    }
    if (!eligible && !fallback) {
        return nullptr;
    }

    /* Reuse the predecessor found during selection instead of traversing
     * the ready queue a third time to unlink the selected task. */
    Task* chosen = eligible ? eligible : fallback;
    Task* chosen_prev = eligible ? eligible_prev : fallback_prev;
    if (chosen_prev) {
        chosen_prev->next = chosen->next;
    } else {
        s_ready_head = chosen->next;
    }
    if (s_ready_tail == chosen) {
        s_ready_tail = chosen_prev;
    }
    chosen->next = nullptr;
    return chosen;
}

/* per-CPU idle 任务的公共初始化。pid 0、Running、is_idle；不进任务池。 */
static void init_idle_task(Task* t, unsigned long long kstack_top) {
    char* raw = reinterpret_cast<char*>(t);
    for (u64 i = 0; i < sizeof(Task); ++i) {
        raw[i] = 0;
    }
    t->pid = 0;
    t->state = TaskState::Running;
    t->is_idle = true;
    t->kstack_top = kstack_top;
    t->weight = 1024;
    t->inv_weight = (1024ULL << 20) / t->weight;
    t->slice_ticks = SCHED_BASE_SLICE_TICKS;
    t->rem_ticks = SCHED_BASE_SLICE_TICKS;
    const char* nm = "idle";
    for (int i = 0; i < 15 && nm[i]; ++i) {
        t->name[i] = nm[i];
    }
    (void)wenkernel::arch::fpu::init_task(t);
    /* M13：idle 就是 BSP/AP 的内核上下文（BSP 上即 kmain 启动上下文）。
     * caps.h 约定「内核线程视为拥有全部能力」，但 idle 是有 Task 对象的，
     * current_has_cap() 不会走 t==nullptr 的放行分支，因此必须显式授予，
     * 否则启动期自测与初始化路径会被能力门挡住。 */
    wenkernel::security::cap_task_init(t);
}

} // namespace

Task* current() { return static_cast<Task*>(arch::this_cpu()->current); }

/* M36：per-CPU 抢占禁用计数（见 sched.h 说明）。 */
namespace {
unsigned g_preempt_depth[arch::kMaxCpus];
}

void sched_preempt_disable() {
    const unsigned i = arch::this_cpu()->index;
    if (i < arch::kMaxCpus) {
        __atomic_add_fetch(&g_preempt_depth[i], 1, __ATOMIC_RELAXED);
    }
}

void sched_preempt_enable() {
    const unsigned i = arch::this_cpu()->index;
    if (i < arch::kMaxCpus) {
        __atomic_sub_fetch(&g_preempt_depth[i], 1, __ATOMIC_RELAXED);
    }
}

bool sched_preempt_disabled() {
    const unsigned i = arch::this_cpu()->index;
    return i < arch::kMaxCpus &&
           __atomic_load_n(&g_preempt_depth[i], __ATOMIC_RELAXED) != 0;
}

u64 sched_weight_from_nice(int nice) {
    if (nice < -20) nice = -20;
    if (nice > 19) nice = 19;
    u64 w = 1024;
    if (nice >= 0) {
        for (int i = 0; i < nice; ++i) {
            w = (w * 4) / 5;
        }
    } else {
        for (int i = 0; i < -nice; ++i) {
            w = (w * 5) / 4;
        }
    }
    return w < 15 ? 15 : w;
}

unsigned long long sched_idle_root() {
    return s_idle_root;
}

void sched_init() {
    /* M8.6：idle（及所有内核线程）运行在内核根页表上 */
    s_idle_root = wenkernel::arch::pagetable_current_root();
    init_idle_task(&s_idle_tasks[0], wenkernel::arch::boot_kernel_stack_top());
    arch::Cpu* cpu = &arch::g_cpus[0];
    cpu->idle = &s_idle_tasks[0];
    cpu->current = &s_idle_tasks[0];
    cpu->prev_task = nullptr;
    cpu->need_resched = 0;
    s_ready_head = nullptr;
    s_ready_tail = nullptr;
}

/* M11.1：AP 上线前由 smp_init 调用，准备该 CPU 的 idle 任务与状态。
 * AP 的首个 schedule() 会把 ap_entry64 的栈保存进该 idle 任务的 rsp，
 * 之后一切切回 idle 都回到 ap_entry64 的 hlt 循环——与 BSP 上 kmain
 * 上下文成为 idle 的机制完全一致。 */
void sched_ap_prepare(unsigned idx, unsigned long long kstack_top) {
    if (idx == 0 || idx >= wenkernel::arch::kMaxCpus) {
        return;
    }
    init_idle_task(&s_idle_tasks[idx], kstack_top);
    arch::Cpu* cpu = &arch::g_cpus[idx];
    cpu->idle = &s_idle_tasks[idx];
    cpu->current = &s_idle_tasks[idx];
    cpu->prev_task = nullptr;
    cpu->need_resched = 0;
}

void sched_add_task(Task* t) {
    unsigned long long flags;
    lock_acquire(&flags);
    enqueue(t);
    lock_release(flags);
}

void sched_start() {
    irq_enable();
    schedule();
}

void schedule() {
    /* M36：抢占禁用窗口（持锁等待设备 I/O，irqwait_wait 临时开中断）内
     * 不切换任务，否则锁会被一个无法运行的持锁者一直占住。 */
    if (sched_preempt_disabled()) {
        return;
    }
    arch::Cpu* cpu = arch::this_cpu();
    unsigned long long flags;
    lock_acquire(&flags);

    Task* prev = static_cast<Task*>(cpu->current);
    if (prev && !prev->is_idle && prev->state == TaskState::Running) {
        prev->state = TaskState::Ready;
        enqueue(prev);
        prev->on_cpu = true;
    }

    Task* next = pick_next(prev);
    if (!next) {
        next = static_cast<Task*>(cpu->idle);
    }
    cpu->need_resched = 0;

    if (next == prev) {
        next->state = TaskState::Running;
        if (next->on_cpu) {
            __atomic_store_n(&next->on_cpu, false, __ATOMIC_RELEASE);
        }
        lock_release(flags);
        task_reap_dead_threads();
        return;
    }

    next->state = TaskState::Running;
    next->rem_ticks = next->slice_ticks;
    cpu->current = next;
    /* 切换窗口内 prev 的栈仍在使用：等 next 在本 CPU 跑起来后由
     * 下面的尾声清 on_cpu。记录在本 CPU 的 prev_task 槽。 */
    cpu->prev_task = prev;

    /* 释放就绪队列锁再做实际切换——持有全局锁做寄存器/页表切换
     * 会把其他 CPU 的 enqueue 全堵死。
     * M11 修正：释放锁用裸原子清位，**不**恢复 IF。lock_release 会按
     * saved_flags 开中断，若定时器恰在 lock_release 之后、__switch_to
     * 之前进来并再调一次 schedule()，内层会把 cpu->prev_task 覆盖成
     * nullptr；外层切换完成后 next 读到的 prior 已是 nullptr，外层 prev
     * 的 on_cpu 永远清不掉 → 该任务 Ready 却被 pick_next 当"仍在切换"
     * 跳过，单核上永久饿死。实测症状：dist 开机 init 的子进程退出后
     * 父进程 wait4 永不返回、shell 无提示符。IF 在切换尾声按 flags 恢复。 */
    __atomic_clear(&s_sched_lock, __ATOMIC_RELEASE);

    /* ring3→ring0 进入（中断/异常）与 syscall 入口都使用 TSS.rsp0；
     * 每次切换后必须指向当前任务自己的内核栈顶，避免多任务互踩。 */
    wenkernel::arch::tss_set_rsp0(next->kstack_top);

    /* M8.7：切换地址空间。用户进程/线程共享所属 mm 的 pml4；
     * 内核线程（mm==nullptr）回退到 idle 记录的内核根页表。 */
    u64 next_root = next->mm != nullptr ? next->mm->pml4_phys : s_idle_root;
    if (next_root != wenkernel::arch::pagetable_current_root()) {
        wenkernel::arch::pagetable_switch(next_root);
    }
    /* M8.6：用户进程切换 FS base（TLS）；内核线程不动（保持 0）。 */
    if (next->is_user) {
        wenkernel::arch::write_msr(0xC0000100, next->user_fs_base);
    }

    /* M9.3：任务切换前保存 prev 的 x87/SSE live 状态并恢复 next 的槽。 */
    wenkernel::arch::fpu::switch_tasks(prev, next);

    wenkernel_time_account_context_switch();
    __switch_to(prev, next);

    /* 该任务（next）被调度进来后从这里继续；此时 prev 已交出本 CPU，
     * 可以放回就绪池（清 on_cpu）。】新任务（fork 子进程 / 内核线程）
     * 首次被调度进来时不经过本函数，改由各自入口调 sched_switch_done()。 */
    sched_switch_done();

    /* M36：恢复**本任务进入 schedule() 时**的 IF（lock_acquire 保存的 flags），
     * 不再无条件 irq_enable()。原来那样做会让从 syscall（入口 cli）里阻塞后
     * 恢复的任务带着 IF=1 继续在内核执行，破坏「syscall 全程关中断」约定：
     * 持锁/持 cli 保护的临界区都可能被定时器抢占，同 CPU 另一任务随后在
     * IF=0 下死等这把锁——时钟进不来、看门狗不打印、整机静默挂死。 */
    if (flags & (1ULL << 9)) {
        irq_enable();
    }

    /* M8.7：回收已死的兄弟线程（内核栈/mm/fd 引用与任务槽）。 */
    task_reap_dead_threads();
}

/* 切换完成钩子：清掉被换出任务的 on_cpu。
 * 必须在**进入任务自己的上下文**后调用，且两条路径都要覆盖：
 *   ① 曾经被换出过的任务：从 schedule() 的 __switch_to 返回点继续 → 尾段调用；
 *   ② 从未运行过的新任务（fork 子进程、内核线程、bootstrap 用户任务）：
 *      入口在 task_clone_child_entry / task_start_entry，**不经过**
 *      schedule() 的返回路径 —— 若不清，被换出的父任务会一直是
 *      Ready+on_cpu，pick_next 视其为“仍在切换窗口”永久跳过，
 *      表现为单核上父进程 wait4 永不返回（dist 开机 init 卡死）。 */
void sched_switch_done() {
    arch::Cpu* cpu = arch::this_cpu();
    Task* prior = static_cast<Task*>(cpu->prev_task);
    if (prior && prior->on_cpu) {
        __atomic_store_n(&prior->on_cpu, false, __ATOMIC_RELEASE);
    }
    cpu->prev_task = nullptr;
}

void sched_tick() {
    wenkernel_cgroup_timer_tick();
    /* 定时睡眠到期唤醒：必须排在 idle 早退之前——idle 上下文同样要推进
     * 其他任务的睡眠计时（kflushd/kswapd 就睡在这里等唤醒）。 */
    task_sleep_tick();
    Task* t = current();
    if (!t || t->is_idle || t->state != TaskState::Running) {
        return;
    }
    t->cpu_ticks++;
    wenkernel::wrc::account::cpu_tick(t);
    wenkernel_cgroup_sched_tick(t);
    if (t->cg_throttled) {
        arch::this_cpu()->need_resched = 1;
    }
    /* M11 perf：用缓存的 inv_weight=(1024<<20)/weight 换掉每滴答 64 位除法
     * （一次除法 ~20-40 周期；x86 无 u64 除法指令，走 __udivdi3 软序列）。 */
    i64 dv = static_cast<i64>((SCHED_VIRT_PER_TICK * t->inv_weight) >> 20);
    if (dv < 1) {
        dv = 1;
    }
    t->vruntime += dv;
    if (t->rem_ticks > 0) {
        t->rem_ticks--;
    }
    if (t->rem_ticks == 0) {
        arch::this_cpu()->need_resched = 1;
    }
}

bool sched_need_resched() { return arch::this_cpu()->need_resched != 0; }

void sched_yield() {
    schedule();
}

i64 sched_now_vruntime() {
    Task* t = current();
    return t ? t->vruntime : 0;
}

u64 sched_next_pid() {
    return __atomic_fetch_add(&s_next_pid, 1, __ATOMIC_RELAXED);
}

/* M8.6：当前任务阻塞。置 Blocked 后调度走；被 task_wake 唤醒时从 schedule 里返回。
 * M36：保存调用方 IF 并在返回时恢复——schedule() 现在按 flags 恢复 IF，而
 * task_block 进来先 cli，若不自己恢复，内核线程（IF=1）睡醒后会变成 IF=0。 */
void task_block() {
    const bool was_enabled = irq_enabled();
    irq_disable();
    Task* t = current();
    if (t && !t->is_idle && t->state == TaskState::Running) {
        if (sched_preempt_disabled()) {
            /* 防御：抢占禁用窗口内 schedule() 会直接返回，若照常置 Blocked
             * 任务将永远停在 Blocked 且 IF=0（时钟进不来、无 [diag]）。
             * 打一行有上限的诊断并放弃本次阻塞（调用方重试即可）。 */
            static unsigned long long s_block_warn = 0;
            if (s_block_warn < 8) {
                ++s_block_warn;
                serial_write_str("[sched] task_block skipped (preempt disabled) pid=");
                serial_write_dec(t->pid);
                serial_write_str(" name=");
                serial_write_str(t->name);
                serial_write_str("\r\n");
            }
            if (was_enabled) {
                irq_enable();
            }
            return;
        }
        t->state = TaskState::Blocked;
        schedule();
    }
    if (was_enabled) {
        irq_enable();
    }
}

/* M8.6：唤醒阻塞任务。M11.1：多 CPU 在线时广播 resched IPI，
 * 打断可能在其他 CPU 上 hlt 的 idle，降低唤醒延迟。 */
void task_wake(Task* t) {
    if (!t || t->is_idle) {
        return;
    }
    const bool was_enabled = irq_enabled();
    irq_disable();
    unsigned long long flags;
    lock_acquire(&flags);
    /* Signals and other wake sources must unlink a task from any generic
     * wait queue before making it runnable again. */
    wait_queue_detach_locked(t);
    if (t->state == TaskState::Blocked) {
        t->state = TaskState::Ready;
        enqueue(t);
    }
    lock_release(flags);
    if (was_enabled) {
        irq_enable();
    }
    if (arch::cpu_online_count() > 1) {
        wenkernel::arch::lapic_send_resched();
    }
}

/* M8.7：调用方已关中断——置 Ready 并入就绪队列（调用方须保证 t 不在链上）。
 * M11.1：内部自行取队列锁（叶子级：不回调进调度器）。 */
void sched_enqueue_ready_locked(Task* t) {
    if (!t || t->is_idle) {
        return;
    }
    unsigned long long flags;
    lock_acquire(&flags);
    t->state = TaskState::Ready;
    enqueue(t);
    lock_release(flags);
}

/* M8.7：调用方已关中断——从就绪队列摘除。 */
void sched_remove_ready_locked(Task* t) {
    if (!t) {
        return;
    }
    unsigned long long flags;
    lock_acquire(&flags);
    unlink(t);
    lock_release(flags);
}

} // namespace wenkernel::sched


