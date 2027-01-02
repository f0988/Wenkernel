/* SPDX-License-Identifier: GPL-3.0-or-later */
extern "C" unsigned long long wenkernel_copy_to_user_asm(void* dst, const void* src, unsigned long long len);

#include "config/build.h"
#include "kernel/sched/task.h"

#include "arch/x86_64/fpu/fpu.h"
#include "arch/x86_64/mm/pagetable.h"
#include "kernel/fs/vfs.h"
#include "kernel/lib/klog.h"
#include "kernel/mm/pmm.h"
#include "kernel/res/wrc_account.h"
#include "kernel/security/caps.h"
#include "kernel/security/sec.h"
#include "kernel/sched/acct.h"
#include "kernel/sched/futex.h"
#include "kernel/sched/sched.h"
#include "kernel/sched/signal.h"
#include "kernel/time/timer.h"
/* M10.26 涓存椂璇婃柇锛堝楠屽悗绉婚櫎锛夛細itimer set/fired 閾捐矾纭銆?*/

/* M8.6锛歷fs 渚ф瘡杩涚▼ fd 琛ㄦ帴鍙ｏ紙vfs.cpp 瀹炵幇锛夈€?*/
extern "C" void wenkernel_vfs_task_fds_init(void** fds);
extern "C" void wenkernel_vfs_task_fds_fork(void* const* parent_fds, void** child_fds);
extern "C" void wenkernel_vfs_task_fds_release(void** fds);
/* M8.6锛歠ork 瀛愯繘绋嬮娆¤皟搴︽椂浠庝繚瀛樺抚鎭㈠鐢ㄦ埛鎬侊紙syscall_entry.asm 瀹炵幇锛屼笉杩斿洖锛夈€?*/
extern "C" void syscall_iret_frame(unsigned long long* frame);
/* M8.6锛氶《灞傜敤鎴蜂换鍔￠€€鍑烘椂鍚屾 uspace 鍏ㄥ眬閫€鍑虹爜锛坲space.cpp 瀹炵幇锛屼緵 kmain 鑷祴椹卞姩璇诲彇锛夈€?*/
extern "C" void wenkernel_uspace_note_exit(long long code);
/* M12锛歝group 褰掑睘璁拌处锛坘ernel/cgroup/cgroup.cpp 瀹炵幇锛夈€備换鍔″垱寤烘椂缁ф壙
 * 鐖剁粍骞惰鍏?pids.current锛涘洖鏀舵椂鍑忚鏁板苟 uncharge 鍐呭瓨銆?*/
extern "C" void wenkernel_cgroup_task_created(void* task);
extern "C" void wenkernel_cgroup_task_exit(void* task);
/* M15：SysV IPC 的进程生命周期钩子（kernel/ipc/sysvipc.cpp 实现）。
 * task_fork 在 fork 成功路径复制父的共享内存挂接记录；task_exit 在进程
 * 退出时摘掉本进程全部挂接（段引用归零则释放物理页）。 */
extern "C" void wenkernel_ipc_task_fork(unsigned long long parent_pid, unsigned long long child_pid);
extern "C" void wenkernel_ipc_task_exit(unsigned long long pid);
/* M15 sixth batch: POSIX per-process timers die with their thread group. */
extern "C" void wenkernel_ptimer_task_exit(long long tgid);
/* M21: advisory fcntl record locks are owned by the thread group and must be
 * dropped when it exits (flock/OFD locks follow the open file description and
 * are released by vfs's fileobj_put instead). */
extern "C" void wenkernel_filelock_task_exit(long long tgid);
extern "C" void wenkernel_keyring_task_fork(long long parent_tgid, long long child_tgid);
extern "C" void wenkernel_keyring_task_exit(long long tgid);
extern "C" unsigned long long wenkernel_ns_pid_local(unsigned long long global_pid);
extern "C" void wenkernel_native_task_exit(unsigned long long tgid);

namespace wenkernel::sched {

namespace {

constexpr int MAX_TASKS = 64;
constexpr unsigned KSTACK_ORDER = 4; /* 16 椤?= 64 KiB锛堝師 16 KiB 浼氳 ext2 璇昏矾寰?
                                      * 鐨勬繁 VFS 璋冪敤閾惧啓绌匡紝鏍堝抚鏁版嵁韪╁潖鐩搁偦鍐呭瓨锛?*/
constexpr u64 KSTACK_SIZE = (1ULL << 12) << KSTACK_ORDER;

Task g_pool[MAX_TASKS];
bool g_used[MAX_TASKS];
u64 g_next_pid = 1;
/* M16 补丁（2026-11-21）：内核线程 PID 区。常驻内核线程（kflushd/kswapd/
 * kksmd）在 init 之前创建，若与用户任务共用 g_next_pid 就会占掉 1..N，导致
 * task_reset_pid_alloc() 重置后 init 拿不到 PID 1（busybox init 会直接退出）。
 * 重置时把已存在的内核线程整体挪到这个区段，用户 PID 空间留给 1..kKernelPidBase-1。 */
constexpr u64 kKernelPidBase = 0x100000ULL;
u64 g_next_kpid = kKernelPidBase;
/* M11 perf：待回收 Dead 线程计数。无 schedule 尾声免去 64 槽全扫。
 * g_orphan_pending 单独统计「父已不在、无人 wait」的进程僵尸，供兜底回收。 */
static int g_dead_threads_pending = 0;
static int g_orphan_pending = 0;

/* M8.7锛氬湴鍧€绌洪棿 / fd 琛ㄥ紩鐢ㄦ睜銆?*/
Mm g_mm_pool[MAX_TASKS];
FdTable g_fdtab_pool[MAX_TASKS];

void copy_name(char* dst, const char* src) {
    int i = 0;
    for (; i < 15 && src[i]; ++i) {
        dst[i] = src[i];
    }
    dst[i] = 0;
}

/* M11.1锛氫换鍔℃睜鑷棆閿侊紙涓庤皟搴﹂槦鍒楅攣鏃犲祵濂楀叧绯伙細姹犻攣鐨勪复鐣屽尯
 * 涓嶈繘璋冨害鍣紝璋冨害璺緞鎸侀槦鍒楅攣鏃朵笉鍙栨睜閿侊級銆?*/
volatile unsigned char g_pool_lock = 0;

Task* alloc_task() {
    unsigned long long pool_flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(pool_flags) : : "memory");
    __asm__ volatile("cli" ::: "memory");
    while (__atomic_test_and_set(&g_pool_lock, __ATOMIC_ACQUIRE)) {
        __asm__ volatile("pause");
    }
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (!g_used[i]) {
            /* Reset intrusive wait-queue links when a task slot is reused. */
            g_pool[i].wait_prev = nullptr;
            g_pool[i].wait_next = nullptr;
            g_pool[i].wait_queue_owner = nullptr;
            /* M10.3锛氭Ы浣嶅鐢ㄦ椂 cwd 褰掍綅鏍圭洰褰曪紙闃叉棫鍊兼硠婕忓埌鏂颁换鍔★級銆?*/
            g_pool[i].cwd[0] = '/';
            g_pool[i].cwd[1] = 0;
            /* M25：进程根目录归位。 */
            g_pool[i].root[0] = '/';
            g_pool[i].root[1] = 0;
            g_pool[i].exe[0] = 0; /* exe 榛樿绌猴細鍐呮牳绾跨▼娌℃湁鏄犲儚 */
            /* M10.12锛氬嚟璇佸綊浣?root锛堟Ы澶嶇敤闃叉硠婕忥級銆?*/
            g_pool[i].uid = 0;
            g_pool[i].gid = 0;
            g_pool[i].euid = 0;
            g_pool[i].egid = 0;
            g_pool[i].suid = 0;
            g_pool[i].sgid = 0;
            /* M10.33锛氳繘绋嬬粍/浼氳瘽娓呴浂锛堟柊浠诲姟鏈綊缁勶紱鍒涘缓璺緞浼氬啓鍏ワ級銆?*/
            g_pool[i].pgid = 0;
            g_pool[i].sid = 0;
            /* M24：控制台绑定归位。槽位复用时不清理会把上一个任务的
             * TtyState 指针带给新任务（六个 getty 分不到各自 VT 的直接
             * 来源之一）。 */
            g_pool[i].console_ctx = nullptr;
            g_pool[i].wrc_cpu_ticks = 0;
            g_pool[i].wrc_task_charged = false;
            g_pool[i].wrc_cpu_budget_exceeded = false;
            /* M10.26锛氭Ы浣嶅鐢ㄦ椂娓?itimer锛堥槻鏃ц繘绋嬪畾鏃跺櫒娉勬紡鍒版柊浠诲姟锛夈€?*/
            g_pool[i].itimer_deadline = 0;
            g_pool[i].itimer_interval = 0;
            g_pool[i].on_cpu = false; /* M11.1 */
            /* M12锛氬懡鍚嶇┖闂翠笌 cgroup 褰掑睘褰掍綅锛堝垱寤鸿矾寰勯噸鏂拌祴鍊硷級銆?*/
            g_pool[i].nsproxy = nullptr;
            for (int c = 0; c < CGROUP_HIER_MAX; ++c) g_pool[i].cg[c] = nullptr;
            g_pool[i].cg_mem_bytes = 0;
            g_pool[i].cg_throttled = false;
            g_pool[i].cg_frozen = false;
            /* M13：安全状态归位（能力集/文件 id/no_new_privs/umask/
             * seccomp 过滤器链/landlock 域），否则槽位复用会带来上一任的权限。 */
            g_pool[i].fsuid = 0;
            g_pool[i].fsgid = 0;
            g_pool[i].umask = 022;
            g_pool[i].no_new_privs = false;
            g_pool[i].cap_inheritable = 0;
            g_pool[i].cap_permitted = 0;
            g_pool[i].cap_effective = 0;
            g_pool[i].cap_bounding = 0;
            g_pool[i].cap_ambient = 0;
            g_pool[i].seccomp_filter = nullptr;
            g_pool[i].landlock_dom = nullptr;
            /* M15：prctl/调度属性/I-O 优先级/mlock 记账同样必须归位，
             * 否则槽位复用会继承上一任的 pdeathsig、dumpable 或锁定额度。 */
            g_pool[i].pdeathsig = 0;
            g_pool[i].dumpable = 1;
            g_pool[i].child_subreaper = false;
            g_pool[i].keepcaps = false;
            g_pool[i].securebits = 0;
            g_pool[i].timerslack_ns = 50000;
            g_pool[i].oom_score_adj = 0;
            g_pool[i].nice = 0;
            g_pool[i].sched_policy = 0; /* SCHED_OTHER */
            g_pool[i].sched_priority = 0;
            g_pool[i].ioprio = 0;
            g_pool[i].mlock_bytes = 0;
            /* M15 第十批：ptrace 状态必须归零，否则复用槽会继承上一任的
             * tracer（新任务会在信号里莫名停下等一个早已消失的追踪者）。 */
            g_pool[i].ptrace_flags = 0;
            g_pool[i].ptrace_stop_sig = 0;
            g_pool[i].ptrace_tracer = 0;
            g_pool[i].ptrace_inject_sig = 0;
            g_pool[i].ptrace_regs = nullptr;
            /* 定时睡眠：槽位复用必须清掉上一任的睡眠截止，否则新任务一阻塞
             * 就会被 task_sleep_tick 当成到期任务提前唤醒。 */
            g_pool[i].sleep_deadline = 0;
            g_used[i] = true;
            __atomic_clear(&g_pool_lock, __ATOMIC_RELEASE);
            if (pool_flags & (1ULL << 9)) { __asm__ volatile("sti" ::: "memory"); }
            return &g_pool[i];
        }
    }
    __atomic_clear(&g_pool_lock, __ATOMIC_RELEASE);
    if (pool_flags & (1ULL << 9)) { __asm__ volatile("sti" ::: "memory"); }
    return nullptr;
}

} // namespace

/* M10.10锛氳 task.h 娉ㄩ噴銆備粎鏃犲瓨娲讳换鍔℃椂鍏佽閲嶇疆锛圥ID 涓嶆挒鍙凤級銆?*/
bool task_reset_pid_alloc() {
    /* M16 补丁（2026-11-21）：旧判据 task_live_count() > 0 在引入常驻内核线程
     * 之后永远成立（它们不退出），init 因此拿不到 PID 1，busybox init 打印
     * `init: must be run as PID 1` 后立即退出。改为：
     *   1) 只要求「没有存活的用户任务」；
     *   2) 把已有内核线程的 PID 整体挪到用户 PID 空间之外（kKernelPidBase 起），
     *      否则重置后 init 会与它们撞号（内核线程只被指针引用，pid 值不参与调度）。
     * 返回 false 的语义不变：仍有存活用户任务时不重置，调用方只打 WARN。 */
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (g_used[i] && g_pool[i].state != TaskState::Dead && g_pool[i].is_user) {
            return false;
        }
    }
    u64 kpid = kKernelPidBase;
    for (int i = 0; i < MAX_TASKS; ++i) {
        Task* t = &g_pool[i];
        if (!g_used[i] || t->state == TaskState::Dead || t->is_idle || t->is_user) {
            continue;
        }
        t->pid = kpid;
        t->pgid = kpid;
        t->sid = kpid;
        ++kpid;
    }
    g_next_kpid = kpid;
    g_next_pid = 1;
    /* 可见性：把「挪了几个内核线程」打出来，免得下次再靠猜（原来的 WARN 只在
     * 失败时说话，成功与否从日志上看不出区别）。 */
    {
        const int moved = static_cast<int>(kpid - kKernelPidBase);
        if (moved > 0) {
            KINFO("sched", "pid reset: %d kernel thread(s) moved above %d; user pids restart at 1",
                  moved, static_cast<int>(kKernelPidBase));
        }
    }
    return true;
}

/* 定时睡眠：见 sched.h 注释。这里的 hlt 分支只服务 idle（kmain 启动上下文），
 * 任务上下文一律走「置截止 tick + 阻塞」，把 CPU 让给 idle 或别的任务。 */
void task_sleep_ticks(unsigned long long ticks) {
    if (ticks == 0) {
        return;
    }
    Task* t = current();
    if (!t) {
        return;
    }
    if (t->is_idle) {
        const unsigned long long deadline = wenkernel::time::timer_ticks() + ticks;
        unsigned long long flags;
        __asm__ volatile("pushfq; popq %0" : "=r"(flags) : : "memory");
        const bool if_on = (flags & (1ULL << 9)) != 0;
        while (wenkernel::time::timer_ticks() < deadline) {
            if (if_on) {
                __asm__ volatile("hlt");
            } else {
                __asm__ volatile("pause");
            }
        }
        return;
    }
    if (t->state != TaskState::Running) {
        return;
    }
    t->sleep_deadline = wenkernel::time::timer_ticks() + ticks;
    task_block();
    t->sleep_deadline = 0;
}

/* 每个时钟滴答扫一遍任务池，唤醒睡眠到期的任务。MAX_TASKS 量级的线性扫描
 * 在 100 Hz 下开销可忽略；相比维护睡眠链表，省掉了并发摘链的全部麻烦。 */
void task_sleep_tick() {
    const unsigned long long now = wenkernel::time::timer_ticks();
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (!g_used[i]) {
            continue;
        }
        Task* t = &g_pool[i];
        if (t->sleep_deadline == 0 || t->state != TaskState::Blocked) {
            continue;
        }
        if (now < t->sleep_deadline) {
            continue;
        }
        t->sleep_deadline = 0;
        task_wake(t);
    }
}

extern "C" void task_start_entry() {
    __asm__ volatile("sti" ::: "memory");
    /* M11.1 淇锛氭柊浠诲姟涓嶇粡杩?schedule() 杩斿洖璺緞锛屽繀椤诲湪姝ゆ竻鎺?
     * 琚崲鍑虹埗浠诲姟鐨?on_cpu锛屽惁鍒欏畠 Ready+on_cpu 浼氳 pick_next 姘镐箙璺宠繃銆?*/
    wenkernel::sched::sched_switch_done();
    Task* t = current();
    /* 鏂颁换鍔′笉缁忚繃 schedule() 鐨勮繑鍥炶矾寰勶紝棣栨杩涘叆蹇呴』鎭㈠鑷繁鐨?FPU 妲姐€?*/
    wenkernel::arch::fpu::restore_task(t);
    t->entry(t->arg);
    task_exit();
}

Task* task_create_kernel(TaskEntry entry, void* arg, const char* name, int nice) {
    Task* t = alloc_task();
    if (!t) {
        return nullptr;
    }

    u64 phys = wenkernel::mm::pmm_alloc_pages(KSTACK_ORDER);
    if (!phys) {
        for (int i = 0; i < MAX_TASKS; ++i) {
            if (&g_pool[i] == t) {
                g_used[i] = false;
            }
        }
        return nullptr;
    }

    u64 base = wenkernel::arch::direct_map(phys);
    /* 16 瀵归綈鏍堥《锛氫綔 TSS.rsp0 / syscall 鍒囧叆鏍堥《锛堟爤鍐呭祵濂楀抚浠庨《鍚戜笅锛夈€?*/
    u64 stack_top = (base + KSTACK_SIZE) & ~0xFULL;
    /* 浣挎柊浠诲姟鍏ュ彛澶?rsp%16==8锛堢鍚?SysV 璋冪敤绾﹀畾锛夈€?*/
    u64 top = stack_top - 8;

    u64* sp = reinterpret_cast<u64*>(top);
    *--sp = reinterpret_cast<u64>(reinterpret_cast<void*>(&task_start_entry));
    *--sp = 0; /* rbp */
    *--sp = 0; /* rbx */
    *--sp = 0; /* r12 */
    *--sp = 0; /* r13 */
    *--sp = 0; /* r14 */
    *--sp = 0; /* r15 */

    t->rsp = reinterpret_cast<u64>(sp);
    t->pid = g_next_pid++;
    /* M10.33锛氬唴鏍哥嚎绋嬮粯璁よ嚜鎴愮粍涓庝細璇濓紙Linux 璇箟锛夈€?*/
    t->pgid = t->pid;
    t->sid = t->pid;
    t->state = TaskState::Ready;
    t->is_idle = false;
    t->kstack_phys = phys;
    t->kstack_top = stack_top;
    t->entry = entry;
    t->arg = arg;
    copy_name(t->name, name);
    t->cpu_ticks = 0;
    t->nice = nice;
    t->weight = sched_weight_from_nice(nice);
    t->inv_weight = (1024ULL << 20) / t->weight;
    t->vruntime = sched_now_vruntime();
    t->slice_ticks = SCHED_BASE_SLICE_TICKS;
    t->rem_ticks = SCHED_BASE_SLICE_TICKS;
    t->deadline = t->vruntime +
                  static_cast<i64>((SCHED_BASE_SLICE_TICKS * SCHED_VIRT_PER_TICK * 1024ULL) / t->weight);
    t->next = nullptr;

    /* M8.6/M8.7 瀛楁锛氬唴鏍哥嚎绋嬫棤鐢ㄦ埛鎬佺姸鎬併€?*/
    t->mm = nullptr;
    t->parent = nullptr;
    t->parent_pid = 0;
    t->exit_code = 0;
    t->exit_signal = 0;
    t->stop_signal = 0;
    t->stop_reported = false;
    t->cont_pending = false;
    t->is_user = false;
    /* M13：内核线程持全能力。任务池槽位归位时五组能力集被清零（见
     * alloc_task），在这里按「内核任务默认全能力」重新授予，否则内核线程
     * 走 vfs 的能力门（name_to_handle_at 要 CAP_DAC_READ_SEARCH、chmod 要
     * CAP_FOWNER 等）会意外 -EPERM。Linux 的 kthread 同样持 init_cred。 */
    wenkernel::security::cap_task_init(t);
    t->waiting = false;
    t->user_brk_start = 0;
    t->user_brk = 0;
    t->user_mmap_next = 0;
    t->user_fs_base = 0;
    t->tg_leader = nullptr;
    t->is_thread = false;
    t->clear_child_tid = 0;
    t->set_child_tid = 0;
    t->futex_next = nullptr;
    t->futex_uaddr = 0;
    t->futex_key = 0;
    t->futex_bitset = 0;
    t->futex_bucket = 0;
    t->futex_waiting = false;
    t->futex_timed_out = false;
    t->futex_deadline = 0;
    /* M8.8锛氫俊鍙峰缃〃锛堝唴鏍哥嚎绋嬩繚鐣欎竴浠介粯璁よ〃锛屼笉鍙備笌鐢ㄦ埛閫掗€侊紱姹犺€楀敖鏃堕€€鍖栦负鏃犱俊鍙凤級銆?*/
    t->sighand = sighand_alloc();
    signal_init_defaults(t, t->sighand);
    for (int i = 0; i < 16; ++i) {
        t->fork_frame[i] = 0;
    }
    t->fdtab = fdtab_alloc();
    if (t->fdtab) {
        wenkernel_vfs_task_fds_init(t->fdtab->fds);
    }
    (void)wenkernel::arch::fpu::init_task(t);

    /* M19: clear process-accounting state (slots are reused). */
    t->acct_start_ns = 0;
    t->acct_flag = 0;
    t->acct_minflt = 0;
    t->acct_majflt = 0;

    wenkernel::wrc::account::task_created(t);
    sched_add_task(t);
    return t;
}

/* M8.7锛欳LONE_CHILD_CLEARTID 鍔ㄤ綔鈥斺€旈€€鍑烘椂鍐?0 骞跺仛涓€娆?futex 鍞ら啋锛坧thread_join锛夈€?*/
void clear_child_tid_action(Task* t) {
    if (!t || t->clear_child_tid == 0) {
        return;
    }
    u64 addr = t->clear_child_tid;
    t->clear_child_tid = 0;
    const u32 zero = 0;
    if (wenkernel_copy_to_user_asm(reinterpret_cast<void*>(addr), &zero, sizeof(zero)) == 0) {
        futex_wake_user(addr, 1, 0xFFFFFFFFu);
    }
}

/* Linux set_tid_address(218)锛氬彧鐧昏鈥滅嚎绋嬮€€鍑烘椂娓呴浂骞?futex 鍞ら啋鈥濈殑鍦板潃銆?
 * 涓嶈兘绔嬪埢鎶?pid 鍐欒繘璇ュ湴鍧€鈥斺€攎usl 浼犺繘鏉ョ殑姝ｆ槸 &__thread_list_lock锛?
 * 鍚姩鏃跺啓涓€涓潪闆跺€间細璁╃嚎绋嬮摼琛ㄩ攣涓€寮€濮嬪氨鍛堚€滃凡琚寔鏈夆€濈姸鎬侊細
 * __tl_lock 鐨勮嚜姣旇緝鍒嗘敮鎶?tl_lock_count 寮勮剰锛屼箣鍚?pthread_create 鐨?
 * unlock 鍙仛璁℃暟閫掑噺銆佹案涓嶆竻閿侊紝瀛愮嚎绋嬪湪 pthread_exit 閲屾案涔呴樆濉?
 * 锛圡8.7 hello-threads 鐨?pthread_join 姝婚攣锛夈€?*/
extern "C" void wenkernel_task_set_clear_child_tid(unsigned long long addr) {
    Task* t = current();
    if (t) {
        t->clear_child_tid = addr;
    }
}

void task_exit_code(i64 code) {
    __asm__ volatile("cli" ::: "memory");
    Task* t = current();
    /* M19: append the acct(5) record while the fd table is still alive (the
     * accounting file is opened and closed for each record). */
    wenkernel::sched::acct_task_exit(t, static_cast<long long>(code));
    if (t) {
        /* 鐢ㄦ埛鍙鐨勬敹灏惧姩浣滐紙鍐呴儴鍙兘鐭殏寮€涓柇锛屾澶勪换鍔′粛 Running锛屽彲琚皟搴﹀洖鏉ワ級銆?*/
        clear_child_tid_action(t);
        /* 杩涚▼姝讳骸鍗抽噴鏀炬湰浠诲姟 fd 寮曠敤锛堝紩鐢ㄥ綊闆舵椂鍞ら啋绠￠亾瀵圭锛夛紱绾跨▼鍏变韩琛ㄤ粎鍑忓紩鐢ㄣ€?*/
        if (t->fdtab) {
            fdtab_put(t->fdtab);
            t->fdtab = nullptr;
        }
        __asm__ volatile("cli" ::: "memory");
        /* 椤跺眰浠诲姟锛堥┍鍔ㄧ洿鍚殑鐢ㄦ埛绋嬪簭锛屾棤鐖讹級锛氳褰?uspace 鍏ㄥ眬閫€鍑虹爜锛?
         * fork 瀛愯繘绋嬮€€鍑哄彧璧?wait4/zombie 璺緞锛涚嚎绋嬩笉浜у兊灏搞€?*/
        if (t->parent == nullptr && !t->is_thread) {
            wenkernel_uspace_note_exit(static_cast<long long>(code));
        }
        t->exit_code = code;
        /* M36 诊断：记录非线程任务退出（限量），用于发现 init/ld.so 静默退出
         * （无异常打印、无报错就没了）。上限 64 条避免后续 getty 重启刷屏。 */
        if (!t->is_thread) {
            static unsigned s_exit_logs = 0;
            if (s_exit_logs < 64) {
                ++s_exit_logs;
                klog_printf(KLOG_INFO, "exit", "pid=%u code=%d name=%s",
                            static_cast<unsigned>(t->pid), static_cast<int>(code), t->name);
            }
        }
        t->state = TaskState::Dead;
        Task* leader = task_group_leader(t);
        if (leader && task_find_tgid(leader->pid) == nullptr) {
            wenkernel_native_task_exit((unsigned long long)leader->pid);
        }
        if (t->is_thread) {
            __atomic_add_fetch(&g_dead_threads_pending, 1, __ATOMIC_RELEASE);
        } else if (t->parent == nullptr && t->pid != 1) {
            /* 没有父进程的进程僵尸：没有 wait 者，交给调度尾声兜底回收。 */
            __atomic_add_fetch(&g_orphan_pending, 1, __ATOMIC_RELEASE);
        }
        wenkernel::wrc::account::task_destroyed(t);
        /* M12锛歅ID 鍛藉悕绌洪棿 init 閫€鍑烘椂娓呯悊鍚屽懡鍚嶇┖闂翠换鍔°€?*/
        wenkernel::ns::task_exit(t);
        /* M15: drop this process's SysV shm attach records (threads share the
         * address space, so only a non-thread exit detaches). */
        if (!t->is_thread) {
            wenkernel_ipc_task_exit(t->pid);
            wenkernel_ptimer_task_exit((long long)t->pid);
            wenkernel_keyring_task_exit((long long)t->pid);
            wenkernel_filelock_task_exit((long long)t->pid);
        }
        /* M12锛氬懡鍚嶇┖闂?proxy 寮曠敤鍥炴敹銆?*/
        wenkernel::ns::proxy_put(t->nsproxy);
        t->nsproxy = nullptr;
        if (!t->is_thread) {
            /* M8.8锛氬悜鐖舵姇閫?SIGCHLD锛堥粯璁ゅ拷鐣ワ紱鐖舵湁 handler 鏃跺湪鍏堕€掗€佺偣澶勭悊锛夈€?*/
            if (t->parent && t->parent->state != TaskState::Dead) {
                signal_send(t->parent, SIGCHLD, 1 /* CLD_EXITED */, static_cast<u32>(t->pid));
            }
            /* 鐖惰繘绋嬭嫢闃诲鍦?wait4锛屽厛鍞ら啋瀹冩潵鏀跺壊鏈兊灏革紙纭繚 exit 娴佺▼琚墦鏂篃涓嶄涪鍞ら啋锛夈€?*/
            if (t->parent && t->parent->waiting) {
                t->parent->waiting = false;
                task_wake(t->parent);
            }
            /* M15: PR_SET_PDEATHSIG - deliver the registered parent-death signal
             * to every direct child that asked for one. */
            for (int i = 0; i < MAX_TASKS; ++i) {
                if (g_used[i] && g_pool[i].parent == t && g_pool[i].pdeathsig != 0) {
                    signal_send(&g_pool[i], g_pool[i].pdeathsig, 1, static_cast<u32>(t->pid));
                }
            }
            /* M15 batch 10: a dying tracer detaches its tracees (Linux does the
             * same). Without this the tracee would stay parked in the ptrace
             * stop loop forever, waiting for a CONT that can never come. */
            for (int i = 0; i < MAX_TASKS; ++i) {
                if (!g_used[i] || &g_pool[i] == t) {
                    continue;
                }
                if (g_pool[i].ptrace_tracer != t->pid) {
                    continue;
                }
                g_pool[i].ptrace_flags &= ~TASK_PTRACE_TRACED;
                g_pool[i].ptrace_tracer = 0;
                g_pool[i].ptrace_inject_sig = 0;
                g_pool[i].ptrace_regs = nullptr;
                if (g_pool[i].sig_stopped) {
                    g_pool[i].sig_stopped = false;
                    g_pool[i].stop_signal = 0;
                    g_pool[i].stop_reported = true;
                    task_wake(&g_pool[i]);
                }
            }
        }
    }
    schedule();
    for (;;) {
        __asm__ volatile("hlt");
    }
}

void task_exit() {
    task_exit_code(0);
}

/* fork/clone 鍏辩敤鐨勫瓙浠诲姟鍒涘缓銆?
 * share_vm: 鍏变韩鐖跺湴鍧€绌洪棿锛圕LONE_VM锛夛紱鍚﹀垯娣辨嫹璐濈敤鎴锋槧灏勩€?
 * share_files: 鍏变韩 fd 琛紙CLONE_FILES锛夛紱鍚﹀垯鎷疯礉銆?
 * is_thread: 绾跨▼锛堜笉浜у兊灏搞€乸arent 缃┖锛夈€?*/
Task* create_child_common(Task* parent, const u64 frame[16], bool share_vm, bool share_files,
                          bool share_sighand, bool is_thread, u64 child_stack, bool set_tls, u64 tls,
                          u64 ptid, u64 ctid, bool parent_settid, bool child_settid,
                          bool child_cleartid, u64 clone_flags) {
    Task* t = alloc_task();
    /* M19: mark the child as forked-without-exec and stamp its start time. */
    wenkernel::sched::acct_task_forked(t);
    if (!t) {
        klog_printf(KLOG_ERROR, "sched", "fork: no free task slot (live=%d)",
                    static_cast<int>(task_live_count()));
        return nullptr;
    }
    t->sighand = nullptr; /* 闃插鐢ㄦЫ鏃у€硷紱fail() 渚濊禆 */

    /* M10.3锛歠ork 缁ф壙鐖朵换鍔?cwd锛堝瓧绗︿覆鎷疯礉锛汣LONE_FS 涓嶅叡浜紝涓?fd 琛ㄥ垎绂伙級銆?*/
    for (int i = 0; i < TASK_CWD_MAX; ++i) {
        t->cwd[i] = parent->cwd[i];
        if (!parent->cwd[i]) break;
    }
    /* M25：根目录随 fork 继承（CLONE_FS 不共享，与 cwd 同）。 */
    for (int i = 0; i < TASK_CWD_MAX; ++i) {
        t->root[i] = parent->root[i];
        if (!parent->root[i]) break;
    }

    /* M10.3锛歟xe 璺緞鍚屾牱鎸?fork 璇箟缁ф壙锛坋xecve 鍓嶇殑瀛愯繘绋嬫寚鍚戝悓涓€鏄犲儚锛夈€?*/
    for (int i = 0; i < TASK_EXE_MAX; ++i) {
        t->exe[i] = parent->exe[i];
        if (!parent->exe[i]) break;
    }

    /* M10.12锛氬嚟璇佺户鎵匡紙fork 璇箟锛歶id/gid/euid/egid 鍏ㄦ嫹锛夈€?*/
    t->uid = parent->uid;
    t->gid = parent->gid;
    t->euid = parent->euid;
    t->egid = parent->egid;
    t->suid = parent->suid;
    t->sgid = parent->sgid;

    u64 phys = wenkernel::mm::pmm_alloc_pages(KSTACK_ORDER);
    if (!phys) {
        klog_printf(KLOG_ERROR, "sched", "fork: kstack alloc failed (live=%d)",
                    static_cast<int>(task_live_count()));
        for (int i = 0; i < MAX_TASKS; ++i) {
            if (&g_pool[i] == t) {
                g_used[i] = false;
            }
        }
        return nullptr;
    }

    u64 base = wenkernel::arch::direct_map(phys);
    u64 stack_top = (base + KSTACK_SIZE) & ~0xFULL;
    u64 top = stack_top - 8;
    u64* sp = reinterpret_cast<u64*>(top);
    *--sp = reinterpret_cast<u64>(reinterpret_cast<void*>(&task_clone_child_entry));
    *--sp = 0; /* rbp */
    *--sp = 0; /* rbx */
    *--sp = 0; /* r12 */
    *--sp = 0; /* r13 */
    *--sp = 0; /* r14 */
    *--sp = 0; /* r15 */

    /* 澶辫触璺緞璇婃柇锛氬彧鍦?fork/clone 鐪熸澶辫触鏃舵墦鍗颁竴琛岋紝鎸囧嚭鍗″湪鍝釜璧勬簮涓娿€?
     * 杩欐潯鏃ュ織鏄帓鏌ャ€岀敤鎴锋€?vfork 澶辫触浣嗗唴鏍告棤浠讳綍杈撳嚭銆嶇殑鍞竴绾跨储锛屼繚鐣欍€?*/
    auto fail = [&](const char* step) -> Task* {
        klog_printf(KLOG_ERROR, "sched", "fork: %s failed (live=%d, pid=%d)", step,
                    static_cast<int>(task_live_count()), static_cast<int>(t->pid));
        wenkernel::mm::pmm_release_pages(phys, KSTACK_ORDER);
        for (int i = 0; i < MAX_TASKS; ++i) {
            if (&g_pool[i] == t) {
                g_used[i] = false;
            }
        }
        t->mm = nullptr;
        t->fdtab = nullptr;
        if (t->sighand) {
            sighand_put(t->sighand);
            t->sighand = nullptr;
        }
        return nullptr;
    };

    t->rsp = reinterpret_cast<u64>(sp);
    t->pid = g_next_pid++;
    /* M10.33锛氬瓙浠诲姟缁ф壙鐖剁殑杩涚▼缁勪笌浼氳瘽锛坒ork 涓?CLONE_THREAD 閮界户鎵匡紝
     * 涓?Linux 涓€鑷达紱setsid/setpgid 鍐嶆樉寮忔崲锛夈€?*/
    t->pgid = parent->pgid;
    t->sid = parent->sid;
    /* M24：子任务继承父的控制台绑定。和真实 tty 一样，login fork 出的
     * shell 必须继续写父进程那个 VT；不继承的话子进程的 console 占位 fd
     * 会回落到"当前显示终端"，tty2 上的登录 shell 提示符就跑到 tty1 去了。 */
    t->console_ctx = parent->console_ctx;
    t->state = TaskState::Ready;
    t->is_idle = false;
    t->kstack_phys = phys;
    t->kstack_top = stack_top;
    t->entry = nullptr;
    t->arg = nullptr;
    copy_name(t->name, parent->name);
    t->cpu_ticks = 0;
    /* M15：子进程继承父的 nice 与调度属性（此前恒按 nice 0 重建权重，
     * 父进程 renice 过的子进程会静默回到默认权重）。 */
    t->nice = parent->nice;
    t->weight = sched_weight_from_nice(parent->nice);
    t->inv_weight = (1024ULL << 20) / t->weight;
    t->vruntime = sched_now_vruntime();
    t->slice_ticks = SCHED_BASE_SLICE_TICKS;
    t->rem_ticks = SCHED_BASE_SLICE_TICKS;
    t->deadline = t->vruntime +
                  static_cast<i64>((SCHED_BASE_SLICE_TICKS * SCHED_VIRT_PER_TICK * 1024ULL) / t->weight);
    t->next = nullptr;

    /* 鍦板潃绌洪棿锛氬叡浜埗 mm锛堢嚎绋嬶級锛屾垨鏂板缓骞舵繁鎷疯礉鐖惰繘绋嬬敤鎴锋槧灏勩€?
     * 鍐呮牳绾跨▼锛堝 init锛夋棤 mm锛氫互鍏跺綋鍓?CR3锛堝唴鏍告牴椤佃〃锛変负鐢ㄦ埛鏄犲皠鏉ユ簮銆?*/
    if (share_vm) {
        t->mm = mm_ref(parent->mm);
    } else {
        u64 src_root = parent->mm ? parent->mm->pml4_phys : wenkernel::arch::pagetable_current_root();
        u64 root = wenkernel::arch::pagetable_create_root();
        if (root == 0 || !wenkernel::arch::pagetable_clone_user(root, src_root)) {
            if (root != 0) {
                wenkernel::arch::pagetable_destroy_root(root);
            }
            return fail("pagetable-clone");
        }
        t->mm = mm_alloc(root);
        if (!t->mm) {
            wenkernel::arch::pagetable_destroy_root(root);
            return fail("mm-alloc");
        }
    }

    /* fd 琛細鍏变韩鐖惰〃锛圕LONE_FILES锛夛紝鎴栨嫹璐濄€?*/
    if (share_files) {
        t->fdtab = fdtab_ref(parent->fdtab);
    } else {
        t->fdtab = fdtab_alloc();
        if (!t->fdtab) {
            mm_put(t->mm);
            t->mm = nullptr;
            return fail("fdtab-alloc");
        }
        if (parent->fdtab) {
            wenkernel_vfs_task_fds_fork(parent->fdtab->fds, t->fdtab->fds);
            for (int i = 0; i < (TASK_FD_MAX + 63) / 64; ++i)
                t->fdtab->cloexec[i] = parent->fdtab->cloexec[i];
        }
    }

    /* M8.8锛氫俊鍙峰缃〃鈥斺€擟LONE_SIGHAND/绾跨▼鍏变韩锛屽惁鍒欏鍒讹紙fork 璇箟锛夈€?*/
    if (share_sighand) {
        t->sighand = sighand_ref(parent->sighand);
    } else {
        t->sighand = sighand_copy(parent->sighand);
    }
    if (!t->sighand) {
        mm_put(t->mm);
        t->mm = nullptr;
        if (t->fdtab) {
            fdtab_put(t->fdtab);
            t->fdtab = nullptr;
        }
        return fail("sighand-copy");
    }

    t->parent = is_thread ? nullptr : parent;
    t->parent_pid = parent->pid;
    t->exit_code = 0;
    t->exit_signal = 0;
    t->stop_signal = 0;
    t->stop_reported = false;
    t->cont_pending = false;
    t->is_user = true;
    t->waiting = false;
    t->user_brk_start = parent->user_brk_start;
    t->user_brk = parent->user_brk;
    t->user_mmap_next = parent->user_mmap_next;
    t->user_fs_base = set_tls ? tls : parent->user_fs_base;
    t->tg_leader = is_thread ? task_group_leader(parent) : nullptr;
    t->is_thread = is_thread;
    /* M12锛氬懡鍚嶇┖闂寸户鎵?鏂板缓锛屼互鍙?cgroup 褰掑睘缁ф壙锛坧ids.current 璁℃暟锛夈€?
     * 蹇呴』鏀惧湪 parent/tg_leader/is_thread 璧嬪€间箣鍚庯細cgroup::task_created 鎸?
     * `tg_leader ? tg_leader : parent` 鎺ㄥ褰掑睘锛屾棭浜庤祴鍊间細璇诲埌姹犳Ы澶嶇敤娈嬬暀鍊笺€?*/
    wenkernel::ns::task_created(t, parent, clone_flags);
    wenkernel_cgroup_task_created(t);
    t->clear_child_tid = child_cleartid ? ctid : 0;
    t->set_child_tid = child_settid ? ctid : 0;
    t->futex_next = nullptr;
    t->futex_uaddr = 0;
    t->futex_key = 0;
    t->futex_bitset = 0;
    t->futex_bucket = 0;
    t->futex_waiting = false;
    t->futex_timed_out = false;
    t->futex_deadline = 0;
    /* M8.8锛氫俊鍙风姸鎬佲€斺€攂locked/澶囩敤鏍堢户鎵跨埗锛宲ending 娓呯┖銆?*/
    t->sig_pending = 0;
    t->sig_fault_pending = 0;
    t->sig_blocked = parent->sig_blocked;
    t->sig_woken = false;
    t->sig_stopped = false;
    for (int i = 0; i < TASK_NSIG; ++i) {
        t->sig_info_code[i] = 0;
        t->sig_info_pid[i] = 0;
        t->sig_info_uid[i] = 0;
    }
    t->altstack_sp = parent->altstack_sp;
    t->altstack_size = parent->altstack_size;
    t->altstack_flags = parent->altstack_flags;
    for (int i = 0; i < 16; ++i) {
        t->fork_frame[i] = frame[i];
    }
    t->fork_frame[0] = 0; /* 瀛愪晶杩斿洖 0 */
    if (child_stack != 0) {
        t->fork_frame[9] = child_stack; /* 鐢ㄦ埛 RSP 妲戒綅 */
    }

    /* CLONE_PARENT_SETTID锛氬湪鍏变韩鍦板潃绌洪棿锛堟垨鐖剁┖闂达級鍐欏瓙 pid銆?*/
    if (parent_settid && ptid != 0) {
        const u32 parent_tid = static_cast<u32>(t->pid);
        if (wenkernel_copy_to_user_asm(reinterpret_cast<void*>(ptid), &parent_tid, sizeof(parent_tid)) != 0) {
            /* Roll back resources if the mapping changed after syscall preflight. */
            mm_put(t->mm);
            fdtab_put(t->fdtab);
            t->mm = nullptr;
            t->fdtab = nullptr;
            return fail("parent-settid-write");
        }
    }
    /* CLONE_CHILD_SETTID锛氬瓙棣栨杩涘叆鐢ㄦ埛鎬佸墠鍐欙紙task_clone_child_entry锛夈€?*/

    /* M9.3锛歠ork/clone 缁ф壙鐖朵换鍔″綋鍓?live FPU 鐘舵€侊紙鐖跺彲鑳藉皻鏈垏鍑猴級銆?*/
    if (!wenkernel::arch::fpu::inherit_state(parent, t)) {
        /* 涓嶅彲鐢ㄦ垨澶嶅埗澶辫触锛堝惈绂佺敤 FPU锛夛細鑷冲皯鎶婂瓙妲介噸缃负榛樿/娓呴浂銆?*/
        (void)wenkernel::arch::fpu::init_task(t);
    }

    /* M13：能力集/fsuid/fsgid/no_new_privs/umask 与 seccomp 过滤器链、
     * landlock 域一并在成功路径末端继承（放在所有失败路径之后，避免
     * 中途回滚时漏掉引用计数）。 */
    wenkernel::security::sec_task_fork(parent, t);

    /* M15：prctl/ioprio 的 fork 语义。
     * pdeathsig 不继承（Linux：子进程的父死信号在 fork 时清零，必须自己
     * prctl 再设一次）；mlock 不继承（锁定额度按进程独立）；dumpable/
     * timerslack/sched 策略与 ioprio 按 Linux 语义继承。 */
    t->pdeathsig = 0;
    t->dumpable = parent->dumpable;
    t->child_subreaper = parent->child_subreaper;
    t->keepcaps = false;
    t->securebits = parent->securebits;
    t->timerslack_ns = parent->timerslack_ns;
    /* M36：OOM 分数按 Linux 语义继承（systemd 在 fork 后、exec 前写子进程的
     * /proc/self/oom_score_adj，fork 若不复刻父值会在 exec 后丢失）。 */
    t->oom_score_adj = parent->oom_score_adj;
    t->sched_policy = parent->sched_policy;
    t->sched_priority = parent->sched_priority;
    t->ioprio = parent->ioprio;
    t->mlock_bytes = 0;
    /* M15 第十批：ptrace 不随 fork 继承（Linux 语义）——子进程出生时不
     * 处于被跟踪状态，PTRACE_TRACEME 之后由内核在 exec 时补一次 SIGTRAP
     * 停止（这里没有 exec 停止点，见 docs 的偏差说明）。 */
    t->ptrace_flags = 0;
    t->ptrace_stop_sig = 0;
    t->ptrace_tracer = 0;
    t->ptrace_inject_sig = 0;
    t->ptrace_regs = nullptr;
    /* M15：SysV 共享内存挂接记录随地址空间继承——fork 后子进程带着父亲
     * 的共享映射，记录不复制会让 shm_nattch 少计、IPC_RMID 提前释放还
     * 在别人页表里的页。CLONE_VM（线程共享 mm）不复制：同一个地址空间
     * 只有一份挂接记录，线程退出也不许 shmdt。 */
    if (!share_vm) {
        wenkernel_ipc_task_fork(parent->pid, t->pid);
        /* M15 batch 9: child inherits the parent's session/process keyrings
         * (Linux duplicates the keyring refs on fork; execve keeps them). */
        wenkernel_keyring_task_fork((long long)parent->pid, (long long)t->pid);
    }

    wenkernel::wrc::account::task_created(t);
    sched_add_task(t);
    return t;
}

/* fork锛氫互褰撳墠浠诲姟鐨勭敤鎴蜂笂涓嬫枃锛堜繚瀛樺抚锛夊厠闅嗕竴涓柊杩涚▼銆?*/
Task* task_create_forked(const u64 frame[16]) {
    Task* parent = current();
    if (!parent) {
        klog_printf(KLOG_ERROR, "sched", "fork: no current task");
        return nullptr;
    }
    return create_child_common(parent, frame,
                               /*share_vm=*/false, /*share_files=*/false, /*share_sighand=*/false,
                               /*is_thread=*/false, /*child_stack=*/0, /*set_tls=*/false, 0,
                               /*ptid=*/0, /*ctid=*/0, false, false, false, /*clone_flags=*/0);
}

/* M8.7锛歝lone锛堢嚎绋?杩涚▼锛夈€?*/
Task* task_clone(u64 flags, u64 child_stack, u64 ptid, u64 ctid, u64 tls, const u64 frame[16]) {
    Task* parent = current();
    if (!parent) {
        klog_printf(KLOG_ERROR, "sched", "clone: no current task");
        return nullptr;
    }
    /* 鍏佽鐨勬爣蹇楅泦鍚堬紙鍚綆浣?SIGCHLD 瀛愬瓧鑺傦級锛涘叾浣欒繑鍥?EINVAL 鐢辨ˉ灞傚鐞嗐€?*/
    if (flags & ~(CLONE_KNOWN_MASK | 0xFFULL)) {
        klog_printf(KLOG_ERROR, "sched", "clone: unknown flags 0x%llx (known=0x%llx)",
                    static_cast<unsigned long long>(flags),
                    static_cast<unsigned long long>(CLONE_KNOWN_MASK | 0xFFULL));
        return nullptr;
    }
    bool is_thread = (flags & CLONE_THREAD) != 0;
    /* Linux 的 CLONE_VM|CLONE_VFORK（glibc posix_spawn 的 clone3 路径）要求父进程
     * 挂起直到子进程 exec/exit；本内核没有实现 vfork 阻塞，若继续共享 mm，glibc
     * 父进程会立刻返回并 munmap 子栈，子进程随即写已解除映射的栈页 SIGSEGV。
     * 退化为独立地址空间副本（COW 语义与本内核 sys_vfork 相同），父子均可继续。 */
    bool vfork_like = (flags & CLONE_VFORK) != 0 && !is_thread;
    bool share_vm = !vfork_like && ((flags & CLONE_VM) != 0 || is_thread);
    bool share_files = (flags & CLONE_FILES) != 0;
    bool share_sighand = (flags & CLONE_SIGHAND) != 0 || is_thread;
    return create_child_common(parent, frame, share_vm, share_files, share_sighand, is_thread, child_stack,
                               (flags & CLONE_SETTLS) != 0, tls, ptid, ctid,
                               (flags & CLONE_PARENT_SETTID) != 0,
                               (flags & CLONE_CHILD_SETTID) != 0,
                               (flags & CLONE_CHILD_CLEARTID) != 0, flags);
}

/* clone 瀛愪换鍔￠娆¤皟搴﹀叆鍙ｏ細鍏堣ˉ鍐?CLONE_CHILD_SETTID锛屽啀鎭㈠鐢ㄦ埛涓婁笅鏂囥€?*/
extern "C" void task_clone_child_entry() {
    __asm__ volatile("sti" ::: "memory");
    /* M11.1 淇锛歠ork/clone 瀛愯繘绋嬮娆¤璋冨害杩涙潵锛屽悓鏍蜂笉缁忚繃
     * schedule() 杩斿洖璺緞 鈥斺€?蹇呴』鏇胯鎹㈠嚭鐨勭埗浠诲姟娓?on_cpu锛堣
     * sched_switch_done 娉ㄩ噴锛涘惁鍒欑埗杩涚▼鍦?wait4 閲屾案涔呴タ姝伙級銆?*/
    wenkernel::sched::sched_switch_done();
    Task* t = current();
    if (t) {
        /* 棣栨杩涘叆鐢ㄦ埛鎬佸墠鎭㈠鏈换鍔＄殑 FPU 妲斤紙涓嶇粡杩?schedule 杩斿洖璺緞锛夈€?*/
        wenkernel::arch::fpu::restore_task(t);
        if (t->set_child_tid != 0) {
            const u32 child_tid = static_cast<u32>(t->pid);
            (void)wenkernel_copy_to_user_asm(reinterpret_cast<void*>(t->set_child_tid), &child_tid, sizeof(child_tid));
            t->set_child_tid = 0;
        }
        syscall_iret_frame(t->fork_frame);
    }
    for (;;) {
        __asm__ volatile("hlt");
    }
}

void task_reap(Task* t) {
    if (!t || t == current()) {
        return;
    }
    unsigned long long pool_flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(pool_flags) : : "memory");
    __asm__ volatile("cli" ::: "memory");
    while (__atomic_test_and_set(&g_pool_lock, __ATOMIC_ACQUIRE)) {
        __asm__ volatile("pause");
    }
    /* M13：先放掉 seccomp 过滤器链与 landlock 域（槽位复用前必须归零）。 */
    wenkernel::security::sec_task_release(t);
    wenkernel::wrc::account::task_destroyed(t);
    /* 若子进程以被回收任务为父，重挂到 init（pid 1）或最近的 subreaper；
     * 旧实现挂到 t->tg_leader，而进程 leader 的 tg_leader 恒为 nullptr，
     * 等于把子进程变成 parent==nullptr 的孤儿——它退出后没有任何人能
     * wait，僵尸永久占用任务槽。 */
    Task* init_task = task_find_tgid(1);
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (g_used[i] && g_pool[i].parent == t) {
            Task* reaper = (init_task != nullptr && init_task != t) ? init_task : nullptr;
            g_pool[i].parent = reaper;
            g_pool[i].parent_pid = reaper != nullptr ? reaper->pid : 1;
        }
    }
    mm_put(t->mm);
    t->mm = nullptr;
    /* M12锛歝group 鍐呭瓨璁拌处/pids.current 鍥炴敹锛堥』鍦ㄥ湴鍧€绌洪棿閲婃斁鍚庯級銆?*/
    wenkernel_cgroup_task_exit(t);
    if (t->fdtab) {
        fdtab_put(t->fdtab);
        t->fdtab = nullptr;
    }
    if (t->sighand) {
        sighand_put(t->sighand);
        t->sighand = nullptr;
    }
    if (t->kstack_phys != 0) {
        wenkernel::mm::pmm_release_pages(t->kstack_phys, KSTACK_ORDER);
        t->kstack_phys = 0;
    }
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (&g_pool[i] == t) {
            g_used[i] = false;
        }
    }
    __atomic_clear(&g_pool_lock, __ATOMIC_RELEASE);
    if (pool_flags & (1ULL << 9)) { __asm__ volatile("sti" ::: "memory"); }
}

/* M8.7锛氬洖鏀?Dead 绾跨▼锛堥潪褰撳墠浠诲姟銆佺嚎绋嬩笉浜у兊灏革級銆傜敱璋冨害鎭㈠璺緞璋冪敤銆?*/
void task_reap_dead_threads() {
    /* 蹇矾寰勶細娌℃湁寰呭洖鏀剁嚎绋嬫椂鍏嶅幓 64 妲藉叏鎵紙schedule 姣忔鍒囨崲閮戒細璋冿級銆?*/
    const int threads = __atomic_load_n(&g_dead_threads_pending, __ATOMIC_ACQUIRE);
    const int orphans = __atomic_load_n(&g_orphan_pending, __ATOMIC_ACQUIRE);
    if (threads <= 0 && orphans <= 0) {
        return;
    }
    for (int i = 0; i < MAX_TASKS; ++i) {
        Task* t = &g_pool[i];
        if (!g_used[i] || t == current() || t->state != TaskState::Dead) {
            continue;
        }
        if (t->is_thread) {
            if (threads > 0) {
                task_reap(t);
                __atomic_sub_fetch(&g_dead_threads_pending, 1, __ATOMIC_RELEASE);
            }
        } else if (t->parent == nullptr && t->pid != 1) {
            if (orphans > 0) {
                task_reap(t);
                __atomic_sub_fetch(&g_orphan_pending, 1, __ATOMIC_RELEASE);
            }
        }
    }
}

/* M8.7锛歟xit_group 鈥斺€?缁堟鍚岀嚎绋嬬粍鍏朵粬浠诲姟锛岀劧鍚庢湰浠诲姟璧版甯搁€€鍑烘祦绋嬨€?*/
void task_exit_group(i64 code) {
    Task* me = current();
    if (me) {
        for (int i = 0; i < MAX_TASKS; ++i) {
            Task* t = &g_pool[i];
            if (!g_used[i] || t == me || t->state == TaskState::Dead) {
                continue;
            }
            if (task_group_leader(t) != task_group_leader(me)) {
                continue;
            }
            /* 缁勫唴鍏朵粬浠诲姟锛氫粠鍚勭瓑寰呯粨鏋勬憳闄ゅ悗鏍囪 Dead锛堣祫婧愮敱鍥炴敹璺緞閲婃斁锛夈€?*/
            __asm__ volatile("cli" ::: "memory");
            if (t->state == TaskState::Ready) {
                sched_remove_ready_locked(t);
            }
            if (t->futex_waiting) {
                futex_remove_task(t);
            }
            __asm__ volatile("sti" ::: "memory");
            clear_child_tid_action(t);
            t->exit_code = code;
            t->state = TaskState::Dead;
            if (t->is_thread) {
                __atomic_add_fetch(&g_dead_threads_pending, 1, __ATOMIC_RELEASE);
            }
        }
    }
    task_exit_code(code);
}

/* M10.34锛氬仠姝㈤€氱煡锛堣 task.h 娉ㄩ噴锛夈€傚湪鐩爣鑷繁鐨勯€掗€佷笂涓嬫枃璋冪敤
 * 锛坅ct_signal 鐨勯粯璁ゅ仠姝㈠姩浣滐級锛屾鍒荤洰鏍囧嵆灏嗚繘鍏?Blocked 鍋滄鎬併€?*/
void task_notify_stop(Task* t, int sig) {
    if (t == nullptr) {
        return;
    }
    t->stop_signal = static_cast<u32>(sig & 0x7F);
    t->stop_reported = false;
    Task* p = t->parent;
    if (p == nullptr) {
        return;
    }
    (void)signal_send(p, SIGCHLD, 5 /* CLD_STOPPED */, static_cast<u32>(t->pid));
    if (p->waiting) {
        p->waiting = false;
        task_wake(p);
    }
}

i64 task_wait_pid(i64 pid, i64* out_status, u64 options) {
    Task* me = current();
    if (!me) {
        return -10; /* -ECHILD锛氭棤璋冪敤涓婁笅鏂?*/
    }
    /* 瀛愯繘绋嬪綊灞炴寜绾跨▼缁勬瘮杈冿紙缁勫唴浠绘剰绾跨▼閮藉彲 wait锛夈€?*/
    Task* me_leader = task_group_leader(me);
    auto is_my_child = [&](const Task* c) {
        if (c->parent == nullptr) {
            return false;
        }
        return c->parent == me || task_group_leader(c->parent) == me_leader;
    };
    /* 鍏堟壘宸查€€鍑虹殑瀛愯繘绋嬶紙pid<=0 琛ㄧず浠绘剰瀛愯繘绋嬶級銆?*/
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (!g_used[i] || &g_pool[i] == me) {
            continue;
        }
        Task* c = &g_pool[i];
        if (!is_my_child(c) || c->state != TaskState::Dead) {
            continue;
        }
        if (pid > 0 && static_cast<u64>(pid) != c->pid) {
            continue;
        }
        if (out_status) {
            /* M8.8锛氫俊鍙疯嚧姝荤敤浣?7 浣?= signo锛圵TERMSIG锛夛紝鍚﹀垯涓洪€€鍑虹爜楂樺瓧鑺傘€?*/
            *out_status = c->exit_signal != 0
                              ? static_cast<i64>(c->exit_signal & 0x7F)
                              : static_cast<i64>((c->exit_code & 0xFF) << 8);
        }
        u64 child_pid = c->pid;
        /* M10.36锛歐NOWAIT 鎶ュ憡鍍靛案浣嗕笉鏀跺壊锛屽悗缁?wait 浠嶈兘鐪嬪埌鍚屼竴浜嬩欢銆?*/
        if ((options & TASK_WAIT_NOWAIT) == 0) {
            task_reap(c);
        }
        return static_cast<i64>(child_pid);
    }
    /* M10.35锛歋IGCONT 鎭㈠浜嬩欢锛圵IFCONTINUED = 0xFFFF锛夊彧鍦ㄨ皟鐢ㄨ€呬紶
     * WCONTINUED 鏃舵姤鍛婏紱鍏堜簬鍋滄鎬佹鏌ワ紝淇濇寔銆屽厛缁х画銆佸悗鍋滄銆嶉『搴忋€?*/
    if ((options & TASK_WAIT_CONTINUED) != 0) {
        for (int i = 0; i < MAX_TASKS; ++i) {
            if (!g_used[i] || &g_pool[i] == me) {
                continue;
            }
            Task* c = &g_pool[i];
            if (!is_my_child(c) || !c->cont_pending) {
                continue;
            }
            if (pid > 0 && static_cast<u64>(pid) != c->pid) {
                continue;
            }
            if (out_status) {
                *out_status = 0xFFFF;
            }
            /* M10.36锛歐NOWAIT 涓嶆秷璐规仮澶嶄簨浠躲€?*/
            if ((options & TASK_WAIT_NOWAIT) == 0) {
                c->cont_pending = false;
            }
            return static_cast<i64>(c->pid);
        }
    }
    /* M10.34/M10.35锛氬凡鍋滄涓旀湭鎶ュ憡鐨勫瓙杩涚▼锛圫IGTSTP/TTIN/TTOU 鐨?^Z
     * 浣滀笟鎺у埗锛夛細鎶ュ憡 WIFSTOPPED锛?sig << 8) | 0x7F锛変竴娆″悗缃?
     * stop_reported锛屼笉鏀跺壊锛堜换鍔′粛娲荤潃锛孲IGCONT 鎭㈠锛夈€侺inux 浠呭湪
     * WUNTRACED锛坵aitpid 璇箟锛変笅鎶ュ憡锛孧10.35 璧锋寜閫夐」闂ㄦ帶銆?*/
    if ((options & TASK_WAIT_UNTRACED) != 0) {
        for (int i = 0; i < MAX_TASKS; ++i) {
            if (!g_used[i] || &g_pool[i] == me) {
                continue;
            }
            Task* c = &g_pool[i];
            /* M15 batch 10: a traced task reports its stop to the tracer, not
             * to its parent (PTRACE_ATTACH may cross the process tree). Once a
             * tracer is registered only that tracer sees the stop, otherwise
             * the parent would get a duplicate WIFSTOPPED report. */
            bool mine = (c->ptrace_tracer != 0) ? (c->ptrace_tracer == me->pid)
                                                : is_my_child(c);
            if (!mine || !c->sig_stopped || c->stop_reported ||
                c->stop_signal == 0) {
                continue;
            }
            if (pid > 0 && static_cast<u64>(pid) != c->pid) {
                continue;
            }
            if (out_status) {
                *out_status = (static_cast<i64>(c->stop_signal) << 8) | 0x7F;
            }
            /* M10.36锛歐NOWAIT 涓嶆秷璐瑰仠姝簨浠躲€?*/
            if ((options & TASK_WAIT_NOWAIT) == 0) {
                c->stop_reported = true;
            }
            return static_cast<i64>(c->pid);
        }
    }
    /* 杩樻湁娲荤潃鐨勫瓙杩涚▼锛熻皟鐢ㄦ柟搴旈樆濉炵瓑寰呫€?*/
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (g_used[i] && &g_pool[i] != me &&
            (is_my_child(&g_pool[i]) || g_pool[i].ptrace_tracer == me->pid)) {
            return 0;
        }
    }
    return -10; /* -ECHILD */
}

/* wait4 闃诲鐗堬細缃?waiting 鍚庨噸鏌ヤ竴娆★紙瑕嗙洊琚崲鍑虹殑鎶㈠崰绐楀彛锛岄伩鍏嶆紡鍞ら啋锛夛紝
 * 纭鏃犳瀛愬悗鍐嶉樆濉烇紱琚敜閱掞紙鎴栬鎹㈠嚭鍐嶅洖鏉ワ級鍚庡惊鐜噸璇曘€?*/
i64 task_wait_block(i64 pid, i64* out_status, u64 options) {
    for (;;) {
        i64 r = task_wait_pid(pid, out_status, options);
        if (r != 0) {
            return r;
        }
        /* M10.35锛歐NOHANG 鍙湪鏃犲氨缁簨浠舵椂绔嬪嵆杩斿洖 0锛岀粷涓嶉樆濉炪€?*/
        if ((options & TASK_WAIT_NOHANG) != 0) {
            return 0;
        }
        Task* me = current();
        if (!me) {
            return -10;
        }
        me->waiting = true;
        r = task_wait_pid(pid, out_status, options);
        if (r != 0) {
            me->waiting = false;
            return r;
        }
        /* M8.8锛氬彲琚俊鍙锋墦鏂紙榛樿蹇界暐淇″彿涓嶇畻锛夈€?*/
        if (signal_deliverable(me)) {
            me->waiting = false;
            return -4; /* -EINTR */
        }
        task_block();
        me->waiting = false;
        /* 鍏堥噸鏌ュ兊灏革紙瀛愯繘绋嬮€€鍑轰細鍚屾椂鎶曢€?SIGCHLD锛屼笉鑳藉洜姝ゆ紡鏀讹級锛?
         * 涔嬪悗鎵嶆寜鍙€掗€佷俊鍙疯繑鍥?-EINTR銆?*/
        r = task_wait_pid(pid, out_status, options);
        if (r != 0) {
            return r;
        }
        if (signal_deliverable(me)) {
            return -4; /* -EINTR */
        }
    }
}

/* ---- M8.7锛歁m / FdTable 寮曠敤姹?---- */

Mm* mm_alloc(u64 pml4_phys) {
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (!g_mm_pool[i].used) {
            g_mm_pool[i].used = true;
            g_mm_pool[i].refs = 1;
            g_mm_pool[i].pml4_phys = pml4_phys;
            return &g_mm_pool[i];
        }
    }
    return nullptr;
}

/* refs 用原子操作：CLONE_FILES/CLONE_VM 会让多个线程同时 ref/put 同一张表，
 * 非原子增减可能让两张「引用计数为 1」的表被同时判定为归零（双重释放）。 */
Mm* mm_ref(Mm* mm) {
    if (mm) {
        __atomic_add_fetch(&mm->refs, 1, __ATOMIC_ACQ_REL);
    }
    return mm;
}

void mm_put(Mm* mm) {
    if (!mm) {
        return;
    }
    if (__atomic_sub_fetch(&mm->refs, 1, __ATOMIC_ACQ_REL) > 0) {
        return;
    }
    if (mm->pml4_phys != 0) {
        wenkernel::arch::pagetable_destroy_root(mm->pml4_phys);
    }
    mm->used = false;
    mm->pml4_phys = 0;
}

FdTable* fdtab_alloc() {
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (!g_fdtab_pool[i].used) {
            g_fdtab_pool[i].used = true;
            g_fdtab_pool[i].refs = 1;
            for (int k = 0; k < TASK_FD_MAX; ++k) {
                g_fdtab_pool[i].fds[k] = nullptr;
            }
            for (int k = 0; k < (TASK_FD_MAX + 63) / 64; ++k) {
                g_fdtab_pool[i].cloexec[k] = 0;
            }
            return &g_fdtab_pool[i];
        }
    }
    return nullptr;
}

FdTable* fdtab_ref(FdTable* ft) {
    if (ft) {
        __atomic_add_fetch(&ft->refs, 1, __ATOMIC_ACQ_REL);
    }
    return ft;
}

void fdtab_put(FdTable* ft) {
    if (!ft) {
        return;
    }
    /* M36 修复：refs 已被减到 0 的表再次 put 时，旧代码会再次执行
     * vfs_task_fds_release 把整张表（含 PID1 的 fd 0）清空。
     * 这里先挡下溢；再在归零时核对是否仍有存活任务引用该表
     * （CLONE_FILES 共享表的记账错误），有则保留引用并打日志。 */
    const int refs = __atomic_load_n(&ft->refs, __ATOMIC_ACQUIRE);
    if (refs <= 0) {
        klog_printf(KLOG_ERROR, "sched", "fdtab_put: underflow table=%p", ft);
        return;
    }
    if (__atomic_sub_fetch(&ft->refs, 1, __ATOMIC_ACQ_REL) > 0) {
        return;
    }
    Task* self = current();
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (g_used[i] && &g_pool[i] != self && g_pool[i].state != TaskState::Dead &&
            g_pool[i].fdtab == ft) {
            __atomic_add_fetch(&ft->refs, 1, __ATOMIC_ACQ_REL);
            klog_printf(KLOG_ERROR, "sched",
                        "fdtab_put: table=%p still held by pid=%u name=%s; keep refs",
                        ft, static_cast<unsigned>(g_pool[i].pid), g_pool[i].name);
            return;
        }
    }
    wenkernel_vfs_task_fds_release(ft->fds);
    ft->used = false;
}

/* M11.4锛歴wap 娣樻卑鎵弿鈥斺€旈亶鍘嗗叏閮ㄥ湪鐢ㄥ湴鍧€绌洪棿鏍归〉琛ㄣ€俫_mm_pool 閲岀殑
 * 鏍瑰彲鑳借澶氫釜浠诲姟鍏变韩锛堢嚎绋嬶級锛屾湰鍑芥暟鎸夋睜妲藉幓閲嶏紙姹犳湰韬竴妲戒竴鏍癸級銆?*/
void task_mm_foreach(void (*fn)(u64 root, void* ctx), void* ctx) {
    if (fn == nullptr) {
        return;
    }
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (g_mm_pool[i].used && g_mm_pool[i].pml4_phys != 0) {
            fn(g_mm_pool[i].pml4_phys, ctx);
        }
    }
}

u64 task_mm_key(const Task* t) {
    if (!t || !t->mm) {
        return 0;
    }
    return t->mm->pml4_phys;
}

Task* task_group_leader(Task* t) {
    if (!t) {
        return nullptr;
    }
    return t->tg_leader ? t->tg_leader : t;
}

Task* task_find_pid(u64 pid) {
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (g_used[i] && g_pool[i].state != TaskState::Dead && g_pool[i].pid == pid) {
            return &g_pool[i];
        }
    }
    return nullptr;
}

Task* task_find_tgid(u64 tgid) {
    /* 浼樺厛杩斿洖 leader 鏈韩锛涘惁鍒欒繑鍥炵粍鍐呬换涓€娲诲姩浠诲姟銆?*/
    Task* fallback = nullptr;
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (!g_used[i] || g_pool[i].state == TaskState::Dead) {
            continue;
        }
        Task* t = &g_pool[i];
        Task* leader = task_group_leader(t);
        if (leader && leader->pid == tgid) {
            if (t->pid == tgid) {
                return t;
            }
            if (!fallback) {
                fallback = t;
            }
        }
    }
    return fallback;
}

u64 task_live_count() {
    u64 n = 0;
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (g_used[i] && g_pool[i].state != TaskState::Dead) {
            n++;
        }
    }
    return n;
}

/* M13: enumerate the index-th task of the thread group led by pid (ascending pid). */
int task_thread_nth(u64 pid, unsigned index, long* out_tid) {
    Task* any = task_find_pid(pid);
    if (any == nullptr) {
        any = task_find_tgid(pid);
    }
    if (any == nullptr) {
        return -1;
    }
    Task* leader = task_group_leader(any);
    if (leader == nullptr) {
        return -1;
    }
    const u64 tgid = leader->pid;
    unsigned seen = 0;
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (!g_used[i] || g_pool[i].state == TaskState::Dead) {
            continue;
        }
        Task* t = &g_pool[i];
        Task* l = task_group_leader(t);
        if (l == nullptr || l->pid != tgid) {
            continue;
        }
        if (seen == index) {
            if (out_tid != nullptr) {
                *out_tid = (long)t->pid;
            }
            return 0;
        }
        seen++;
    }
    return 1;
}

/* ---- M10.26锛欼TIMER_REAL锛圫IGALRM 瀹氭椂鍣級 ---- */

namespace {

/* Linux si_code锛歋I_KERNEL = 0x80锛堝唴鏍稿唴閮ㄤ骇鐢熺殑淇″彿锛夈€?*/
constexpr u32 kSiKernel = 0x80;

} // namespace

bool itimer_tick() {
    bool woke = false;
    const u64 now = wenkernel::time::timer_ticks();
    for (int i = 0; i < MAX_TASKS; ++i) {
        Task* t = &g_pool[i];
        if (!g_used[i] || t->state == TaskState::Dead || t->itimer_deadline == 0) {
            continue;
        }
        if (now < t->itimer_deadline) {
            continue;
        }
        if (t->itimer_interval == 0) {
            t->itimer_deadline = 0;
        } else {
            t->itimer_deadline += t->itimer_interval;
        }
        /* Linux 璇箟锛歩timer 淇″彿鍙戠粰鏁翠釜绾跨▼缁勶紙leader 鐨?pending 浣嶏級銆?
         * 鏈疄鐜?signal_send 鎸?lwp 鎶曢€掞紱鍙戠粰 leader 涓庣嚎绋嬬粍璇箟鏈€鎺ヨ繎銆?*/
        Task* target = task_group_leader(t);
        if (target && signal_send(target, SIGALRM, kSiKernel, 0)) {
            woke = true;
        }
    }
    return woke;
}

extern "C" long long wenkernel_itimer_set(long long which, unsigned long long deadline,
                                      unsigned long long interval) {
    Task* t = current();
    if (!t) {
        return -1;
    }
    if (which != 0) { /* 鍙敮鎸?ITIMER_REAL */
        return -22;   /* -EINVAL */
    }
    t->itimer_deadline = deadline;
    t->itimer_interval = interval;
    return 0;
}

extern "C" long long wenkernel_itimer_get(long long which, unsigned long long* deadline,
                                      unsigned long long* interval) {
    Task* t = current();
    if (!t || which != 0) {
        return -22;
    }
    if (deadline) {
        *deadline = t->itimer_deadline;
    }
    if (interval) {
        *interval = t->itimer_interval;
    }
    return 0;
}

const char* task_state_name(TaskState s) {
    switch (s) {
        case TaskState::Ready:
            return "ready";
        case TaskState::Running:
            return "running";
        case TaskState::Blocked:
            return "blocked";
        case TaskState::Dead:
            return "dead";
    }
    return "?";
}

extern "C" unsigned long long wenkernel_current_pid() {
    Task* t = current();
    return t ? t->pid : 0ULL;
}

/* M8.6 C 妗ワ細鐢ㄦ埛鎬?fork/wait4/getppid/exit */
extern "C" long long wenkernel_task_fork(const unsigned long long* frame10) {
    if (frame10 == nullptr) {
        klog_printf(KLOG_ERROR, "sched", "fork: null syscall frame");
        return -12; /* -ENOMEM */
    }
    Task* child = task_create_forked(frame10);
    if (child == nullptr) {
        return -12;
    }
    klog_printf(KLOG_DEBUG, "sched", "fork -> pid %d", static_cast<int>(child->pid));
    return static_cast<long long>(child->pid);
}

extern "C" long long wenkernel_task_wait4(long long pid, long long* out_status,
                                      unsigned long long options) {
    /* out_status 涓哄唴鏍告寚閽堬紱鐢ㄦ埛鎬佸啓鍥炵敱 syscall.rs 渚?copy_to_user 瀹屾垚銆?
     * M10.35锛歰ptions 鐩存帴鐢?Linux wait4 浣嶅€硷紙WNOHANG=1/WUNTRACED=2/
     * WCONTINUED=8锛夛紝鏈煡浣嶅拷鐣ャ€?*/
    i64 st = 0;
    i64 r = task_wait_block(pid, &st, options);
    if (r > 0 && out_status != nullptr) {
        *out_status = st;
    }
    return static_cast<long long>(r);
}

extern "C" unsigned long long wenkernel_task_getppid() {
    Task* t = current();
    return t ? t->parent_pid : 0ULL;
}

extern "C" void wenkernel_task_exit(long long code) {
    task_exit_code(static_cast<i64>(code));
}

/* M8.7 C 妗ワ細clone锛堢嚎绋?杩涚▼锛?exit_group/tgid/sched_yield */
extern "C" long long wenkernel_task_clone(unsigned long long flags, unsigned long long child_stack,
                                      unsigned long long ptid, unsigned long long ctid,
                                      unsigned long long tls,
                                      const unsigned long long* frame) {
    if (frame == nullptr) {
        klog_printf(KLOG_ERROR, "sched", "clone: null syscall frame");
        return -22; /* -EINVAL */
    }
    if (flags & ~(CLONE_KNOWN_MASK | 0xFFULL)) {
        klog_printf(KLOG_ERROR, "sched", "clone: rejected flags 0x%llx (known=0x%llx)",
                    static_cast<unsigned long long>(flags),
                    static_cast<unsigned long long>(CLONE_KNOWN_MASK | 0xFFULL));
        return -22;
    }
    Task* child = task_clone(flags, child_stack, ptid, ctid, tls, frame);
    if (child == nullptr) {
        return -12; /* -ENOMEM */
    }
    klog_printf(KLOG_DEBUG, "sched", "clone(0x%x) -> pid %d", static_cast<unsigned>(flags),
                static_cast<int>(child->pid));
    return static_cast<long long>(child->pid);
}

extern "C" void wenkernel_task_exit_group(long long code) {
    task_exit_group(static_cast<i64>(code));
}

extern "C" unsigned long long wenkernel_current_tgid() {
    Task* t = current();
    if (!t) {
        return 0ULL;
    }
    Task* leader = task_group_leader(t);
    return leader ? leader->pid : 0ULL;
}

extern "C" void wenkernel_sched_yield(void) {
    sched_yield();
}

/* Rust-side wait loops (nanosleep / poll / rt_sigtimedwait / TCP retry / SysV IPC)
 * call this instead of bare `sched_yield` busy-polling. When `pick_next` yields
 * the caller itself (only runnable task), `schedule()` returns through the
 * short-circuit path that neither switches stacks nor restores IF, so a caller
 * looping inside the cli region of a syscall entry keeps interrupts disabled
 * forever and the LAPIC timer piles up in IRR. Sleeping blocks the task for
 * real and hands the CPU to idle (IF=1, hlt), so ticks resume. */
extern "C" void wenkernel_task_sleep_ticks(unsigned long long ticks) {
    task_sleep_ticks(ticks);
}

/* M10.3锛歏FS 鍙?璁惧綋鍓嶄换鍔?cwd銆倂fs.cpp 鍙０鏄?extern "C" 鍘熷瀷锛屼笉寮?sched 澶达紝
 * 缁存寔 sched 鈫?fs 鐨勫崟鍚戜緷璧栥€?*/
extern "C" const char* wenkernel_task_cwd(void) {
    Task* t = current();
    if (!t || !t->cwd[0]) {
        return "/";
    }
    return t->cwd;
}

/* 鎴愬姛杩斿洖 0锛涜矾寰勪负绌烘垨瓒呰繃 TASK_CWD_MAX-1 杩斿洖 -1锛堣皟鐢ㄦ柟杞?-ENAMETOOLONG锛夈€?
 * 瓒呴暱鏃跺厛鍐欏眬閮ㄧ紦鍐插啀鏁翠綋鎻愪氦锛宼->cwd 淇濇寔鍘熷€笺€?*/
extern "C" int wenkernel_task_set_cwd(const char* path) {
    Task* t = current();
    if (!t || !path || !path[0]) {
        return -1;
    }
    char tmp[TASK_CWD_MAX];
    int i = 0;
    while (path[i] && i < TASK_CWD_MAX - 1) {
        tmp[i] = path[i];
        ++i;
    }
    if (path[i]) {
        return -1;
    }
    tmp[i] = 0;
    for (int k = 0; k <= i; ++k) {
        t->cwd[k] = tmp[k];
    }
    return 0;
}

extern "C" const char* wenkernel_task_root(void) {
    Task* t = current();
    if (!t || !t->root[0]) {
        return "/";
    }
    return t->root;
}

/* M25: set the process root. Same contract as wenkernel_task_set_cwd. */
extern "C" int wenkernel_task_set_root(const char* path) {
    Task* t = current();
    if (!t || !path || !path[0]) {
        return -1;
    }
    char tmp[TASK_CWD_MAX];
    int i = 0;
    while (path[i] && i < TASK_CWD_MAX - 1) {
        tmp[i] = path[i];
        ++i;
    }
    if (path[i]) {
        return -1;
    }
    tmp[i] = 0;
    for (int k = 0; k <= i; ++k) {
        t->root[k] = tmp[k];
    }
    return 0;
}

/* M24：tty VT 行规程绑定。指针只对 kernel/tty 内部有意义，sched 侧不解释。 */
extern "C" void* wenkernel_task_console_ctx(void) {
    Task* t = current();
    return t != nullptr ? t->console_ctx : nullptr;
}

extern "C" void wenkernel_task_set_console_ctx(void* ctx) {
    Task* t = current();
    if (t != nullptr) {
        t->console_ctx = ctx;
    }
}

/* M10.3锛歏FS/procfs 鍙?璁惧綋鍓嶄换鍔?exe 璺緞銆傚彇渚ф棤褰撳墠浠诲姟鏃惰繑鍥炵┖涓诧紝
 * 璋冪敤鏂规嵁姝ゅ垽鏂€屼笉鏄彲鎵ц绋嬪簭銆嶏紙鍐呮牳绾跨▼銆佸惎鍔ㄦ棭鏈燂級銆?*/
extern "C" const char* wenkernel_task_exe(void) {
    Task* t = current();
    if (!t) {
        return "";
    }
    return t->exe;
}

/* 鎴愬姛杩斿洖 0锛涚┖璺緞鎴栬秴杩?TASK_EXE_MAX-1 杩斿洖 -1锛堜繚鎸佹棫鍊硷級銆?
 * execve 鎴愬姛鍚庤皟鐢紱绌轰覆鐢ㄤ簬娓呴櫎锛坒ork 鍓嶇殑鐘舵€侊級銆?*/
extern "C" int wenkernel_task_set_exe(const char* path) {
    Task* t = current();
    if (!t || !path) {
        return -1;
    }
    char tmp[TASK_EXE_MAX];
    int i = 0;
    while (path[i] && i < TASK_EXE_MAX - 1) {
        tmp[i] = path[i];
        ++i;
    }
    if (path[i]) {
        return -1;
    }
    tmp[i] = 0;
    for (int k = 0; k <= i; ++k) {
        t->exe[k] = tmp[k];
    }
    /* M19: a successful execve clears the AFORK accounting flag. */
    wenkernel::sched::acct_task_exec(t);
    return 0;
}

/* ---- M10.12锛氳繘绋嬪嚟璇?---- */
extern "C" unsigned wenkernel_task_get_uid(void) {
    Task* t = current();
    return t ? t->uid : 0;
}
extern "C" unsigned wenkernel_task_get_gid(void) {
    Task* t = current();
    return t ? t->gid : 0;
}
extern "C" unsigned wenkernel_task_get_euid(void) {
    Task* t = current();
    return t ? t->euid : 0;
}
extern "C" unsigned wenkernel_task_get_egid(void) {
    Task* t = current();
    return t ? t->egid : 0;
}
extern "C" unsigned wenkernel_task_get_suid(void) {
    Task* t = current();
    return t ? t->suid : 0;
}
extern "C" unsigned wenkernel_task_get_sgid(void) {
    Task* t = current();
    return t ? t->sgid : 0;
}
extern "C" int wenkernel_task_set_ids_ex(unsigned uid, unsigned gid, unsigned euid, unsigned egid,
                                         unsigned suid, unsigned sgid) {
    Task* t = current();
    if (!t) {
        return -1;
    }
    /* 0xFFFFFFFF 表示不修改。 */
    const unsigned KEEP = 0xFFFFFFFFu;
    if (uid != KEEP) t->uid = uid;
    if (gid != KEEP) t->gid = gid;
    if (euid != KEEP) t->euid = euid;
    if (egid != KEEP) t->egid = egid;
    if (suid != KEEP) t->suid = suid;
    if (sgid != KEEP) t->sgid = sgid;
    /* M13：凭证变化后按 Linux 规则重算能力集与 fsuid/fsgid。 */
    wenkernel::security::cap_on_uid_change(t);
    return 0;
}
extern "C" int wenkernel_task_set_ids(unsigned uid, unsigned gid, unsigned euid, unsigned egid) {
    Task* t = current();
    if (!t) {
        return -1;
    }
    const unsigned KEEP = 0xFFFFFFFFu;
    /* 兼容旧调用方：euid/egid 变化时同步 saved id。 */
    const unsigned suid = (euid != KEEP) ? euid : t->suid;
    const unsigned sgid = (egid != KEEP) ? egid : t->sgid;
    return wenkernel_task_set_ids_ex(uid, gid, euid, egid, suid, sgid);
}

/* ---- M10.33锛氳繘绋嬬粍 / 浼氳瘽 ----
 * 缁勬姇閫掑彧鑳藉疄鐜板湪鏈枃浠讹紙g_pool/g_used 鍦ㄥ尶鍚?namespace锛夈€傜粍鍐呮瘡涓繘绋?
 * 鍙懡涓竴娆★細fork 鍑烘潵鐨勪换鍔″嵆绾跨▼缁?leader锛孋LONE_THREAD 绾跨▼ is_thread
 * 涓?pgid 涓?leader 鐩稿悓锛屾晠鍙悜闈?is_thread 鐨勪换鍔℃姇閫掋€?*/
bool task_may_signal(const Task* target) {
    Task* me = current();
    /* 无任务上下文：tty/pty 的内核内部投递路径，保持放行。 */
    if (me == nullptr) return true;
    if (target == nullptr) return false;
    if (target == me) return true;
    if (wenkernel::security::current_has_cap(wenkernel::security::CAP_KILL)) {
        return true;
    }
    return me->euid == target->uid || me->euid == target->euid ||
           me->uid == target->uid || me->uid == target->euid;
}

u64 task_signal_pgrp(u64 pgid, int sig, u32 from_pid, u64* denied) {
    if (pgid == 0) {
        return 0;
    }
    /* from_pid == 0 表示内核内部投递（tty/pty 的行规程：Ctrl-C/Ctrl-\ 由
     * 写 master 的那个任务触发，但语义上发信者是内核）。Linux 里 tty 驱动
     * 不做凭证检查，这里同样放行，否则 root 写 master 时前台用户的 Ctrl-C
     * 会被 EPERM 吃掉。 */
    const bool kernel_origin = (from_pid == 0);
    u64 hit = 0;
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (!g_used[i]) {
            continue;
        }
        Task* t = &g_pool[i];
        if (t->state == TaskState::Dead || t->is_idle || t->is_thread) {
            continue;
        }
        if (t->pgid != pgid) {
            continue;
        }
        if (!kernel_origin && !task_may_signal(t)) {
            if (denied != nullptr) ++*denied;
            continue;
        }
        ++hit;
        if (sig != 0) {
            /* si_code = SI_USER(0)，与 signal.cpp::wenkernel_signal_kill 一致。 */
            (void)signal_send(t, sig, 0u, from_pid);
        }
    }
    return hit;
}

u64 task_signal_all_user(int sig, u32 from_pid, u64* denied) {
    u64 hit = 0;
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (!g_used[i]) {
            continue;
        }
        Task* t = &g_pool[i];
        if (t->state == TaskState::Dead || t->is_idle || !t->is_user) {
            continue;
        }
        /* PID 1 不被 kill(-1) 命中（Linux 语义）；线程组 leader 命中。 */
        if (t->pid == 1 || t->is_thread) {
            continue;
        }
        /* from_pid == 0：内核内部投递，不做凭证检查（同 task_signal_pgrp）。 */
        if (from_pid != 0 && !task_may_signal(t)) {
            if (denied != nullptr) ++*denied;
            continue;
        }
        ++hit;
        if (sig != 0) {
            (void)signal_send(t, sig, 0u, from_pid);
        }
    }
    return hit;
}

extern "C" unsigned long long wenkernel_task_pgid(void) {
    Task* t = current();
    return t ? static_cast<unsigned long long>(t->pgid) : 0ULL;
}

extern "C" unsigned long long wenkernel_task_sid(void) {
    Task* t = current();
    return t ? static_cast<unsigned long long>(t->sid) : 0ULL;
}

/* setsid(2)锛氳皟鐢ㄨ€呭凡鏄繘绋嬬粍缁勯暱锛堝惈 PID 1锛夆啋 EPERM锛涙垚鍔熷悗鑷垚鏂颁細璇?
 * 涓庢柊缁勶紝杩斿洖鏂颁細璇?id锛圠inux 杩斿洖 sid 鑰岄潪 0锛夈€?*/
extern "C" long long wenkernel_task_setsid(void) {
    Task* t = current();
    if (!t || t->pgid == t->pid) {
        return -1; /* EPERM */
    }
    t->sid = t->pid;
    t->pgid = t->pid;
    return static_cast<long long>(t->pid);
}

extern "C" long long wenkernel_task_get_pgid_of(long long pid) {
    Task* t = (pid == 0) ? current() : task_find_tgid(static_cast<u64>(pid));
    if (!t) {
        return -3; /* ESRCH */
    }
    return static_cast<long long>(t->pgid);
}

extern "C" long long wenkernel_task_get_sid_of(long long pid) {
    Task* t = (pid == 0) ? current() : task_find_tgid(static_cast<u64>(pid));
    if (!t) {
        return -3; /* ESRCH */
    }
    return static_cast<long long>(t->sid);
}

/* 缁勬槸鍚﹀瓨鍦細sid==0 琛ㄧず涓嶉檺浼氳瘽锛堝惈绾跨▼锛涚粍鐨勫瓨鍦ㄥ彧鐪嬫湁鏃犳垚鍛橈級銆?*/
static bool pgrp_in_session(u64 pgid, u64 sid) {
    if (pgid == 0) {
        return false;
    }
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (!g_used[i]) {
            continue;
        }
        const Task* t = &g_pool[i];
        if (t->state == TaskState::Dead || t->is_idle) {
            continue;
        }
        if (t->pgid != pgid) {
            continue;
        }
        if (sid != 0 && t->sid != sid) {
            continue;
        }
        return true;
    }
    return false;
}

extern "C" long long wenkernel_task_pgrp_in_session(long long pgid, long long sid) {
    if (pgid <= 0 || sid < 0) {
        return 0;
    }
    return pgrp_in_session(static_cast<u64>(pgid), static_cast<u64>(sid)) ? 1 : 0;
}

extern "C" long long wenkernel_task_set_pgid(long long pid, long long pgid) {
    Task* me = current();
    if (!me) {
        return -3; /* ESRCH */
    }
    if (pgid < 0) {
        return -22; /* EINVAL */
    }
    Task* target = task_find_tgid(pid == 0 ? me->pid : static_cast<u64>(pid));
    if (!target) {
        return -3; /* ESRCH */
    }
    /* 浼氳瘽 leader 涓嶈兘鎹㈢粍锛圠inux锛欵PERM銆俫etty鈫抣ogin鈫抋sh 閾句笂浜や簰 shell
     * 姝ｆ槸浼氳瘽 leader锛宎sh setjobctl 灏鹃儴鐨?setpgid(0, getpgrp()) 鍥犳
     * 杩斿洖 -EPERM锛屼笌 Linux 瀹炴満涓€鑷达級銆?*/
    if (target->sid == target->pid) {
        return -1; /* EPERM */
    }
    /* 鍙厑璁告敼鑷韩鎴栫洿鎺ュ瓙杩涚▼锛屼笖涓嶅緱璺ㄤ細璇濓紙Linux锛欵PERM锛夈€?*/
    if (target != me && target->parent_pid != me->pid) {
        return -1;
    }
    if (target->sid != me->sid) {
        return -1;
    }
    const u64 newpgrp = (pgid == 0) ? target->pid : static_cast<u64>(pgid);
    /* 鍔犲叆鏃㈡湁缁勬椂缁勫繀椤诲凡瀛樺湪浜庡悓浼氳瘽锛涜嚜寤烘柊缁勶紙pgid == 鐩爣 pid锛夋斁琛岋紝
     * 瑕嗙洊 shell 鐨勪袱绉嶆儻鐢ㄦ硶锛氬瓙渚?setpgid(0,0) 涓庣埗渚?setpgid(child,child)銆?*/
    if (newpgrp != target->pid && !pgrp_in_session(newpgrp, target->sid)) {
        return -1;
    }
    target->pgid = newpgrp;
    /* 绾跨▼闅忕粍锛欳LONE_THREAD 绾跨▼涓?leader 鍏变韩 pgid锛屼竴骞舵敼鍐欍€?*/
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (!g_used[i]) {
            continue;
        }
        Task* th = &g_pool[i];
        if (th->state == TaskState::Dead || !th->is_thread) {
            continue;
        }
        if (task_group_leader(th) == target) {
            th->pgid = newpgrp;
        }
    }
    return 0;
}

/* ---- M10.12锛?proc/<pid> 渚т换鍔℃灇涓句笌淇℃伅 ---- */

/* 鏁版椿鍔ㄤ换鍔★紙涓嶅惈 idle锛夈€?*/
extern "C" unsigned wenkernel_proc_pid_count(void) {
    unsigned n = 0;
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (g_used[i] && !g_pool[i].is_idle) {
            ++n;
        }
    }
    return n;
}

/* 绗?index 涓椿鍔ㄤ换鍔＄殑 pid锛? 璧凤紝涓嶅惈 idle锛夛紱瓒婄晫杩斿洖 -1銆?*/
extern "C" long wenkernel_proc_pid_at(unsigned index) {
    unsigned n = 0;
    for (int i = 0; i < MAX_TASKS; ++i) {
        if (g_used[i] && !g_pool[i].is_idle) {
            if (n == index) {
                return (long)g_pool[i].pid;
            }
            ++n;
        }
    }
    return -1;
}

/* 鎸?pid 鎷?exe 璺緞锛涜繑鍥炴嫹璐濆瓧鑺傛暟锛堜笉鍚?NUL锛夛紝鏃犱换鍔?绌?exe 杩斿洖 0銆?*/
extern "C" long wenkernel_proc_task_exe(unsigned pid, char* buf, unsigned len) {
    if (!buf || len == 0) {
        return 0;
    }
    Task* t = task_find_pid(pid);
    if (!t || !t->exe[0]) {
        return 0;
    }
    unsigned i = 0;
    while (t->exe[i] && i < len - 1) {
        buf[i] = t->exe[i];
        ++i;
    }
    buf[i] = 0;
    return (long)i;
}

/* 鎸?pid 濉?ppid / cpu_ticks / 浠诲姟鍚嶏紱杩斿洖 0 鎴愬姛锛?1 鏃犱换鍔°€?*/
extern "C" long wenkernel_proc_task_stat(unsigned pid, long* ppid, long* ticks,
                                     char* name, unsigned name_len) {
    Task* t = task_find_pid(pid);
    if (!t) {
        return -1;
    }
    if (ppid) {
        *ppid = (long)t->parent_pid;
    }
    if (ticks) {
        *ticks = (long)t->cpu_ticks;
    }
    if (name && name_len > 0) {
        unsigned i = 0;
        while (t->name[i] && i < name_len - 1) {
            name[i] = t->name[i];
            ++i;
        }
        name[i] = 0;
    }
    return 0;
}

/* M10.33锛氭寜 pid 鍙栬繘绋嬬粍/浼氳瘽 id锛?proc stat/status 鐢級锛?1 = 鏃犱换鍔°€?*/
extern "C" long wenkernel_proc_task_pgrp_sid(unsigned pid, long* pgid, long* sid) {
    Task* t = task_find_pid(pid);
    if (!t) {
        return -1;
    }
    if (pgid) {
        *pgid = static_cast<long>(t->pgid);
    }
    if (sid) {
        *sid = static_cast<long>(t->sid);
    }
    return 0;
}

/* ---- M10.18锛?proc/<pid> 琛ュ叏 ---- */

/* execve/exec 鎴愬姛鍚庣敱 uspace.cpp 璋冪敤锛氭妸 argv 鎸?NUL 鍒嗛殧鍐欒繘 Task.argv锛?
 * 瓒呴暱鎴柇锛堟渶鍚庝竴涓弬鏁板彲鑳戒笉瀹屾暣锛夈€傝繑鍥?blob 鏈夋晥瀛楄妭鏁帮紙鍚粨灏?0锛夈€?*/
extern "C" long wenkernel_task_set_argv(const char* const* argv, int argc) {
    Task* t = current();
    if (!t) {
        return 0;
    }
    const unsigned cap = (unsigned)TASK_ARGV_MAX;
    unsigned n = 0;
    for (int i = 0; i < argc; ++i) {
        const char* s = argv ? argv[i] : nullptr;
        if (!s) {
            break;
        }
        while (*s && n + 1 < cap) {
            t->argv[n++] = *s++;
        }
        if (n + 1 < cap) {
            t->argv[n++] = 0;
        }
    }
    if (n >= cap) {
        n = cap - 1;
    }
    t->argv[n] = 0; /* 淇濊瘉缁撳熬 0锛涙棤鍙傛暟鏃?blob = 鍗曚釜 NUL */
    t->argv_len = n + 1;
    return (long)t->argv_len;
}

extern "C" int wenkernel_proc_task_ids(unsigned pid, unsigned* uid, unsigned* gid,
                                   unsigned* euid, unsigned* egid) {
    Task* t = task_find_pid(pid);
    if (!t) {
        return -1;
    }
    if (uid) *uid = t->uid;
    if (gid) *gid = t->gid;
    if (euid) *euid = t->euid;
    if (egid) *egid = t->egid;
    return 0;
}

extern "C" long wenkernel_proc_task_cwd(unsigned pid, char* buf, unsigned len) {
    if (!buf || len == 0) {
        return -1;
    }
    Task* t = task_find_pid(pid);
    if (!t) {
        return -1;
    }
    const char* s = t->cwd[0] ? t->cwd : "/";
    unsigned i = 0;
    while (s[i] && i < len - 1) {
        buf[i] = s[i];
        ++i;
    }
    buf[i] = 0;
    return (long)i;
}

extern "C" long wenkernel_proc_task_root(unsigned pid, char* buf, unsigned len) {
    if (!buf || len == 0) {
        return -1;
    }
    Task* t = task_find_pid(pid);
    if (!t) {
        return -1;
    }
    const char* s = t->root[0] ? t->root : "/";
    unsigned i = 0;
    while (s[i] && i < len - 1) {
        buf[i] = s[i];
        ++i;
    }
    buf[i] = 0;
    return (long)i;
}

/* 鍘熸牱鍥炴斁 argv blob锛堝惈鍐呴儴 NUL 涓庣粨灏?NUL锛夈€傛棤浠诲姟 -1锛涙湭 execve 鏃?
 * argv_len 涓?0锛岃繑鍥?0锛堜笌 Linux 鐨勭┖ cmdline 涓€鑷达級銆?*/
extern "C" long wenkernel_proc_task_argv(unsigned pid, char* buf, unsigned len) {
    if (!buf || len == 0) {
        return -1;
    }
    Task* t = task_find_pid(pid);
    if (!t) {
        return -1;
    }
    unsigned n = t->argv_len;
    if (n > (unsigned)TASK_ARGV_MAX) {
        n = (unsigned)TASK_ARGV_MAX;
    }
    if (n > len) {
        n = len;
    }
    for (unsigned i = 0; i < n; ++i) {
        buf[i] = t->argv[i];
    }
    return (long)n;
}

extern "C" long wenkernel_proc_task_fd_nth(unsigned pid, unsigned index, long* out_fd) {
    Task* t = task_find_pid(pid);
    if (!t || !out_fd) {
        return -1;
    }
    void* const* fds = t->fdtab ? (void* const*)t->fdtab->fds : nullptr;
    int fd = -1;
    int64_t rc = vfs::vfs_fd_nth_in(fds, index, &fd);
    if (rc != 0) {
        return rc > 0 ? 1 : rc;
    }
    *out_fd = (long)fd;
    return 0;
}

extern "C" long wenkernel_proc_task_fd_link(unsigned pid, long fd, char* buf,
                                        unsigned len) {
    Task* t = task_find_pid(pid);
    if (!t) {
        return -WENKERNEL_EBADF;
    }
    void* const* fds = t->fdtab ? (void* const*)t->fdtab->fds : nullptr;
    return (long)vfs::vfs_fd_link_in(fds, (int)fd, buf, (uint64_t)len);
}

/* M36：/proc/<pid>/fdinfo/<fd> 文本。 */
extern "C" long wenkernel_proc_task_fdinfo(unsigned pid, long fd, char* buf,
                                           unsigned len) {
    Task* t = task_find_pid(pid);
    if (!t) {
        return -WENKERNEL_EBADF;
    }
    void* const* fds = t->fdtab ? (void* const*)t->fdtab->fds : nullptr;
    return (long)vfs::vfs_fdinfo_in(fds, (int)fd, buf, (uint64_t)len);
}

/* Linux /proc/<pid>/stat 鐨勭涓変釜瀛楁锛圧/S/D/Z/T锛夈€傛湰鍐呮牳鍙湁鍥涚浠诲姟
 * 鐘舵€侊紝Ready/Running 閮芥槧灏勪负 R锛孊locked 涓?S锛孌ead 涓?Z銆?*/
extern "C" int wenkernel_proc_task_state(unsigned pid, char* out) {
    Task* t = task_find_pid(pid);
    if (!t) {
        return -1;
    }
    if (out) {
        switch (t->state) {
        case TaskState::Running:
        case TaskState::Ready:
            *out = 'R';
            break;
        case TaskState::Blocked:
            *out = 'S';
            break;
        case TaskState::Dead:
            *out = 'Z';
            break;
        default:
            *out = '?';
            break;
        }
    }
    return 0;
}

/* ---- M15: prctl / scheduling attributes / I-O priority / mlock bridges ----
 * Task name, nice, scheduling policy, ioprio and the mlock accounting live only
 * in the C++ Task; the Rust syscall layer reaches them through these entry
 * points. Convention: 0 or -errno, queries report through POD out-parameters. */

constexpr u64 TASK_MLOCK_MAX = 64ULL << 20; /* per-process mlock cap (64 MiB) */

/* Recompute the EEVDF weight/deadline pair after a nice change. */
static void task_apply_nice(Task* t, int nice) {
    if (nice < -20) nice = -20;
    if (nice > 19) nice = 19;
    t->nice = nice;
    u64 w = sched_weight_from_nice(nice);
    if (w == 0) w = 1024;
    t->weight = w;
    t->inv_weight = (1024ULL << 20) / w;
    t->slice_ticks = SCHED_BASE_SLICE_TICKS;
    t->rem_ticks = SCHED_BASE_SLICE_TICKS;
    t->deadline = t->vruntime +
                  static_cast<i64>((SCHED_BASE_SLICE_TICKS * SCHED_VIRT_PER_TICK * 1024ULL) / w);
}

extern "C" long long wenkernel_task_set_name(const char* name) {
    Task* t = current();
    if (!t || !name) {
        return -WENKERNEL_EINVAL;
    }
    copy_name(t->name, name);
    return 0;
}

extern "C" long long wenkernel_task_get_name(char* out, unsigned long long cap) {
    Task* t = current();
    if (!t || !out || cap == 0) {
        return -WENKERNEL_EINVAL;
    }
    unsigned long long i = 0;
    for (; i + 1 < cap && t->name[i]; ++i) {
        out[i] = t->name[i];
    }
    out[i] = 0;
    return 0;
}

/* sig < 0 queries (prctl PR_GET_PDEATHSIG); 0..64 sets. */
extern "C" long long wenkernel_task_pdeathsig(long long sig) {
    Task* t = current();
    if (!t) {
        return -WENKERNEL_EINVAL;
    }
    if (sig < 0) {
        return t->pdeathsig;
    }
    if (sig > 64) {
        return -WENKERNEL_EINVAL;
    }
    t->pdeathsig = static_cast<int>(sig);
    return 0;
}

/* value < 0 queries; otherwise 0..2 (Linux SUID_DUMP_*). */
extern "C" long long wenkernel_task_dumpable(long long value) {
    Task* t = current();
    if (!t) {
        return -WENKERNEL_EINVAL;
    }
    if (value < 0) {
        return t->dumpable;
    }
    if (value > 2) {
        return -WENKERNEL_EINVAL;
    }
    t->dumpable = static_cast<int>(value);
    return 0;
}

extern "C" long long wenkernel_task_subreaper(long long value) {
    Task* t = current();
    if (!t) {
        return -WENKERNEL_EINVAL;
    }
    if (value < 0) {
        return t->child_subreaper ? 1 : 0;
    }
    if (value > 1) {
        return -WENKERNEL_EINVAL;
    }
    t->child_subreaper = value != 0;
    return 0;
}

extern "C" long long wenkernel_task_keepcaps(long long value) {
    Task* t = current();
    if (!t) {
        return -WENKERNEL_EINVAL;
    }
    if (value < 0) {
        return t->keepcaps ? 1 : 0;
    }
    if (value > 1) {
        return -WENKERNEL_EINVAL;
    }
    t->keepcaps = value != 0;
    return 0;
}

extern "C" long long wenkernel_task_securebits(long long value) {
    Task* t = current();
    if (!t) {
        return -WENKERNEL_EINVAL;
    }
    if (value < 0) {
        return static_cast<long long>(t->securebits);
    }
    if ((static_cast<unsigned long long>(value) & ~0xFFULL) != 0) {
        return -WENKERNEL_EINVAL;
    }
    t->securebits = static_cast<unsigned long long>(value);
    return 0;
}

/* value == 0 queries; Linux accepts <= 1 s of slack, keep the same bound. */
extern "C" long long wenkernel_task_timerslack(unsigned long long value) {
    Task* t = current();
    if (!t) {
        return -WENKERNEL_EINVAL;
    }
    if (value == 0) {
        return static_cast<long long>(t->timerslack_ns);
    }
    if (value > 1000000000ULL) {
        return -WENKERNEL_EINVAL;
    }
    t->timerslack_ns = value;
    return 0;
}

/* M36：/proc/<pid>/oom_score_adj。pid<=0 表示当前任务；写值范围
 * [-1000,1000]（Linux 语义），越界 -EINVAL。
 * 若传入的是调用方 PID 命名空间局部号而 task_find_pid 只认全局号，
 * 回退比较当前任务的局部号，保证 /proc/self/oom_score_adj 可用。 */
static Task* find_proc_task(long long pid) {
    if (pid <= 0) {
        return current();
    }
    Task* t = task_find_pid(static_cast<u64>(pid));
    if (t) {
        return t;
    }
    Task* cur = current();
    if (!cur) {
        return nullptr;
    }
    unsigned long long lp = wenkernel_ns_pid_local(cur->pid);
    if (lp != 0 && lp == static_cast<unsigned long long>(pid)) {
        return cur;
    }
    if (cur->tg_leader) {
        lp = wenkernel_ns_pid_local(cur->tg_leader->pid);
        if (lp != 0 && lp == static_cast<unsigned long long>(pid)) {
            return cur;
        }
    }
    return nullptr;
}

extern "C" long long wenkernel_task_oom_score_adj_get(long long pid) {
    Task* t = find_proc_task(pid);
    if (!t) {
        return -WENKERNEL_ESRCH;
    }
    return t->oom_score_adj;
}

extern "C" long long wenkernel_task_oom_score_adj_set(long long pid, long long value) {
    if (value < -1000 || value > 1000) {
        return -WENKERNEL_EINVAL;
    }
    Task* t = find_proc_task(pid);
    if (!t) {
        return -WENKERNEL_ESRCH;
    }
    t->oom_score_adj = static_cast<int>(value);
    return 0;
}

extern "C" long long wenkernel_task_set_nice(long long nice) {
    Task* t = current();
    if (!t) {
        return -WENKERNEL_EINVAL;
    }
    if (nice < -20 || nice > 19) {
        return -WENKERNEL_EINVAL;
    }
    task_apply_nice(t, static_cast<int>(nice));
    return t->nice;
}

extern "C" long long wenkernel_task_get_nice(void) {
    Task* t = current();
    return t ? t->nice : -WENKERNEL_EINVAL;
}

extern "C" long long wenkernel_task_set_sched(long long policy, long long priority, long long nice) {
    Task* t = current();
    if (!t) {
        return -WENKERNEL_EINVAL;
    }
    /* SCHED_OTHER(0) / SCHED_FIFO(1) / SCHED_RR(2) / SCHED_BATCH(3) /
     * SCHED_IDLE(5). 本内核没有实时调度器：策略与优先级只记账，调度行为
     * 仍按 EEVDF 权重（nice）执行，属已记录偏差。 */
    if (policy < 0 || policy > 5 || policy == 4) {
        return -WENKERNEL_EINVAL;
    }
    if (priority < 0 || priority > 99) {
        return -WENKERNEL_EINVAL;
    }
    if (nice < -20 || nice > 19) {
        return -WENKERNEL_EINVAL;
    }
    t->sched_policy = static_cast<int>(policy);
    t->sched_priority = static_cast<int>(priority);
    task_apply_nice(t, static_cast<int>(nice));
    return 0;
}

/* pid 版：pid <= 0 或等于自身 → 当前任务；否则按 pid 查表。
 * 对别的任务改策略/优先级需要 CAP_SYS_NICE（Linux 同规则）。 */
extern "C" long long wenkernel_task_set_sched_pid(long long pid, long long policy, long long priority,
                                              long long nice) {
    Task* self = current();
    Task* t = (pid <= 0) ? self : task_find_pid(static_cast<u64>(pid));
    if (!t) {
        return -WENKERNEL_ESRCH;
    }
    if (t != self && !wenkernel::security::current_has_cap(wenkernel::security::CAP_SYS_NICE)) {
        return -WENKERNEL_EPERM;
    }
    if (policy < 0 || policy > 5 || policy == 4) {
        return -WENKERNEL_EINVAL;
    }
    if (priority < 0 || priority > 99) {
        return -WENKERNEL_EINVAL;
    }
    if (nice < -20 || nice > 19) {
        return -WENKERNEL_EINVAL;
    }
    t->sched_policy = static_cast<int>(policy);
    t->sched_priority = static_cast<int>(priority);
    task_apply_nice(t, static_cast<int>(nice));
    return 0;
}

/* pid 版查询；同时回填目标 pid（pid==0 时调用方需要知道究竟查了谁）。 */
extern "C" long long wenkernel_task_get_sched_pid(long long pid, long long* policy,
                                              long long* priority, long long* nice,
                                              long long* out_pid) {
    Task* t = (pid <= 0) ? current() : task_find_pid(static_cast<u64>(pid));
    if (!t) {
        return -WENKERNEL_ESRCH;
    }
    if (policy) *policy = t->sched_policy;
    if (priority) *priority = t->sched_priority;
    if (nice) *nice = t->nice;
    if (out_pid) *out_pid = static_cast<long long>(t->pid);
    return 0;
}

extern "C" long long wenkernel_task_set_ioprio_pid(long long pid, long long value) {
    Task* self = current();
    Task* t = (pid <= 0) ? self : task_find_pid(static_cast<u64>(pid));
    if (!t) {
        return -WENKERNEL_ESRCH;
    }
    if (t != self && !wenkernel::security::current_has_cap(wenkernel::security::CAP_SYS_NICE)) {
        return -WENKERNEL_EPERM;
    }
    if (value < 0 || value > 0xFFFF) {
        return -WENKERNEL_EINVAL;
    }
    t->ioprio = static_cast<int>(value);
    return 0;
}

extern "C" long long wenkernel_task_get_ioprio_pid(long long pid) {
    Task* t = (pid <= 0) ? current() : task_find_pid(static_cast<u64>(pid));
    return t ? t->ioprio : -WENKERNEL_ESRCH;
}

extern "C" long long wenkernel_task_get_sched(long long* policy, long long* priority, long long* nice) {
    Task* t = current();
    if (!t) {
        return -WENKERNEL_EINVAL;
    }
    if (policy) *policy = t->sched_policy;
    if (priority) *priority = t->sched_priority;
    if (nice) *nice = t->nice;
    return 0;
}

extern "C" long long wenkernel_task_set_ioprio(long long value) {
    Task* t = current();
    if (!t) {
        return -WENKERNEL_EINVAL;
    }
    if (value < 0 || value > 0xFFFF) {
        return -WENKERNEL_EINVAL;
    }
    t->ioprio = static_cast<int>(value);
    return 0;
}

extern "C" long long wenkernel_task_get_ioprio(void) {
    Task* t = current();
    return t ? t->ioprio : -WENKERNEL_EINVAL;
}

extern "C" long long wenkernel_task_mlock_add(unsigned long long bytes) {
    Task* t = current();
    if (!t) {
        return -WENKERNEL_EINVAL;
    }
    if (bytes > TASK_MLOCK_MAX || t->mlock_bytes + bytes > TASK_MLOCK_MAX) {
        return -WENKERNEL_ENOMEM;
    }
    t->mlock_bytes += bytes;
    return 0;
}

extern "C" void wenkernel_task_mlock_sub(unsigned long long bytes) {
    Task* t = current();
    if (!t) {
        return;
    }
    t->mlock_bytes = bytes >= t->mlock_bytes ? 0 : t->mlock_bytes - bytes;
}

extern "C" unsigned long long wenkernel_task_mlock_bytes(void) {
    Task* t = current();
    return t ? t->mlock_bytes : 0;
}

/* ---- M15 batch 10: ptrace ---- */

/* Attach the calling task as tracer of `pid`. `seize` skips the initial
 * SIGSTOP (PTRACE_SEIZE semantics: the target keeps running until the next
 * signal). Returns 0 or a negative errno; the tracee's registers snapshot is
 * only valid while it sits in a ptrace stop. */
extern "C" long wenkernel_ptrace_attach(long long pid, long long seize) {
    Task* me = current();
    if (!me) {
        return -WENKERNEL_EINVAL;
    }
    Task* t = task_find_pid((u64)pid);
    if (!t) {
        return -WENKERNEL_ESRCH;
    }
    if (t == me || !t->is_user) {
        return -WENKERNEL_EPERM;
    }
    if ((t->ptrace_flags & TASK_PTRACE_TRACED) != 0) {
        return -WENKERNEL_EPERM;
    }
    /* Same-uid is enough; crossing uids needs CAP_SYS_PTRACE (Linux uses the
     * full ptrace_may_access ladder, this is the degenerate two-step form). */
    if (t->uid != me->uid &&
        !wenkernel::security::current_has_cap(wenkernel::security::CAP_SYS_PTRACE)) {
        return -WENKERNEL_EPERM;
    }
    t->ptrace_flags |= TASK_PTRACE_TRACED;
    t->ptrace_tracer = me->pid;
    me->ptrace_flags |= TASK_PTRACE_TRACER;
    if (seize == 0) {
        /* PTRACE_ATTACH delivers SIGSTOP and only returns once the tracee has
         * actually stopped, so that the tracer can immediately wait4 it. */
        wenkernel_signal_kill((long long)t->pid, 19 /* SIGSTOP */);
        for (int spin = 0; spin < 100000; ++spin) {
            if (t->sig_stopped || (t->ptrace_flags & TASK_PTRACE_TRACED) == 0) {
                break;
            }
            if (t->state == TaskState::Dead) {
                break;
            }
            sched_yield();
        }
    }
    return 0;
}

/* PTRACE_TRACEME: the caller asks its own parent to trace it. */
extern "C" long wenkernel_ptrace_traceme(void) {
    Task* me = current();
    if (!me) {
        return -WENKERNEL_EINVAL;
    }
    if ((me->ptrace_flags & TASK_PTRACE_TRACED) != 0) {
        return -WENKERNEL_EPERM;
    }
    me->ptrace_flags |= TASK_PTRACE_TRACED;
    me->ptrace_tracer = me->parent ? me->parent->pid : 0;
    if (me->parent) {
        me->parent->ptrace_flags |= TASK_PTRACE_TRACER;
    }
    return 0;
}

/* Drop the trace relationship. A stopped tracee is resumed first, otherwise it
 * would sit blocked forever inside act_signal(). */
extern "C" long wenkernel_ptrace_detach(long long pid, long long sig) {
    Task* me = current();
    Task* t = task_find_pid((u64)pid);
    if (!me || !t) {
        return -WENKERNEL_ESRCH;
    }
    if (t->ptrace_tracer != me->pid) {
        return -WENKERNEL_EPERM;
    }
    t->ptrace_flags &= ~TASK_PTRACE_TRACED;
    t->ptrace_tracer = 0;
    t->ptrace_inject_sig = (sig > 0 && sig <= 64) ? (u64)sig : 0;
    me->ptrace_flags &= ~TASK_PTRACE_TRACER;
    if (t->sig_stopped) {
        t->sig_stopped = false;
        t->stop_signal = 0;
        t->stop_reported = true;
        task_wake(t);
    }
    return 0;
}

/* PTRACE_CONT / PTRACE_SYSCALL: resume a stopped tracee, optionally injecting
 * one signal. `sig == 0` suppresses the signal that caused the stop. */
extern "C" long wenkernel_ptrace_resume(long long pid, long long sig) {
    Task* me = current();
    Task* t = task_find_pid((u64)pid);
    if (!me || !t) {
        return -WENKERNEL_ESRCH;
    }
    if (t->ptrace_tracer != me->pid) {
        return -WENKERNEL_EPERM;
    }
    if (!t->sig_stopped) {
        return -WENKERNEL_ESRCH;
    }
    t->ptrace_inject_sig = (sig > 0 && sig <= 64) ? (u64)sig : 0;
    t->sig_stopped = false;
    t->stop_signal = 0;
    t->stop_reported = true;
    task_wake(t);
    return 0;
}

extern "C" long wenkernel_ptrace_kill(long long pid) {
    Task* t = task_find_pid((u64)pid);
    if (!t) {
        return -WENKERNEL_ESRCH;
    }
    wenkernel_signal_kill((long long)t->pid, 9 /* SIGKILL */);
    return 0;
}

/* Query hook used by the Rust side: flags / tracer / last stop signal. */
extern "C" long wenkernel_ptrace_state(long long pid, unsigned long long* out_flags,
                                   long long* out_tracer,
                                   long long* out_stop_sig) {
    Task* t = task_find_pid((u64)pid);
    if (!t) {
        return -WENKERNEL_ESRCH;
    }
    if (out_flags) {
        *out_flags = t->ptrace_flags;
    }
    if (out_tracer) {
        *out_tracer = (long long)t->ptrace_tracer;
    }
    if (out_stop_sig) {
        *out_stop_sig = t->sig_stopped ? (long long)t->stop_signal : 0;
    }
    return 0;
}

/* ---- M15 batch 11: kcmp(312) ---- */

/* Compare the kernel objects two tasks hold. Return 0 when they are the same
 * object, 1 when they differ, negative errno on error (Linux semantics; the
 * syscall returns the comparison as a positive-or-zero result).
 *
 * Honest gaps: this kernel has no fs_struct and no io_context, so KCMP_FS
 * degrades to "same thread group" (threads created with CLONE_FS share the
 * cwd/session state in a single task group here) and KCMP_IO always reports
 * "same" because every task has the null io context. KCMP_SYSVSEM likewise
 * compares thread groups: the SysV undo list lives in kernel/ipc/sysvipc.cpp
 * keyed by pid, and only threads of one process share it. */
extern "C" long wenkernel_kcmp(long long pid1, long long pid2, long long type,
                           unsigned long long idx1, unsigned long long idx2) {
    /* pid 0 指当前 CPU 的 idle（BSP 上即 kmain 启动上下文）。它按设计不进任务池
     * （见 sched.cpp:164 的 init_idle_task），task_find_pid(0) 因此恒为 nullptr；
     * 而 pid==0 在本内核别处一律解作「当前任务」（task.cpp:1534/2016 等）。这里
     * 显式对齐同一约定，否则启动链自测的 pid1=pid2=0 直接吃 -ESRCH。用户态拿不到
     * pid 0（Linux 同样不把 0 当合法 pid），对外语义不变。 */
    auto resolve = [](long long pid) -> Task* {
        if (pid == 0) {
            return current();
        }
        return task_find_pid((u64)pid);
    };
    Task* t1 = resolve(pid1);
    Task* t2 = resolve(pid2);
    if (t1 == nullptr || t2 == nullptr) {
        return -WENKERNEL_ESRCH;
    }
    Task* me = current();
    if (me != nullptr && t1->uid != me->uid &&
        !wenkernel::security::current_has_cap(wenkernel::security::CAP_SYS_PTRACE)) {
        return -WENKERNEL_EPERM;
    }
    switch (type) {
    case 0: { /* KCMP_FILE：两个 fd 是否指向同一个打开文件描述 */
        if (idx1 >= TASK_FD_MAX || idx2 >= TASK_FD_MAX) {
            return -WENKERNEL_EBADF;
        }
        if (t1->fdtab == nullptr || t2->fdtab == nullptr) {
            return -WENKERNEL_EBADF;
        }
        void* a = t1->fdtab->fds[idx1];
        void* b = t2->fdtab->fds[idx2];
        if (a == nullptr || b == nullptr) {
            return -WENKERNEL_EBADF;
        }
        return a == b ? 0 : 1;
    }
    case 1: /* KCMP_VM */
        return t1->mm == t2->mm ? 0 : 1;
    case 2: /* KCMP_FILES */
        return t1->fdtab == t2->fdtab ? 0 : 1;
    case 3: /* KCMP_FS：无 fs_struct，按线程组近似 */
        return t1->tg_leader == t2->tg_leader ? 0 : 1;
    case 4: /* KCMP_SIGHAND */
        return t1->sighand == t2->sighand ? 0 : 1;
    case 5: /* KCMP_IO：本内核没有 io_context，视作同一（空）上下文 */
        return 0;
    case 6: /* KCMP_SYSVSEM：undo 列表按进程记账 */
        return t1->tg_leader == t2->tg_leader ? 0 : 1;
    default:
        return -WENKERNEL_EOPNOTSUPP;
    }
}

/* Self-test for kcmp: everything is observable from kernel context because the
 * compared objects are the current task's own mm / fd table / sighand. */
#if WENKERNEL_SELFTEST
extern "C" bool wenkernel_kcmp_selftest(void) {
    Task* me = current();
    if (me == nullptr) {
        return false;
    }
    const long long self = (long long)me->pid;
    if (wenkernel_kcmp(self, self, 1, 0, 0) != 0) { /* KCMP_VM */
        return false;
    }
    if (wenkernel_kcmp(self, self, 2, 0, 0) != 0) { /* KCMP_FILES */
        return false;
    }
    if (wenkernel_kcmp(self, self, 4, 0, 0) != 0) { /* KCMP_SIGHAND */
        return false;
    }
    if (wenkernel_kcmp(self, 0x7FFFFFF0LL, 1, 0, 0) != -WENKERNEL_ESRCH) {
        return false;
    }
    if (wenkernel_kcmp(self, self, 9, 0, 0) != -WENKERNEL_EOPNOTSUPP) {
        return false;
    }
    return true;
}
#endif /* WENKERNEL_SELFTEST */
} // namespace wenkernel::sched

