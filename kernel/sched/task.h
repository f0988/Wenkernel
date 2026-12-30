/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_SCHED_TASK_H
#define WENKERNEL_KERNEL_SCHED_TASK_H

#include "kernel/ns/ns.h"

/*
 * 任务控制块与内核线程（M4）。
 * 首成员 rsp 必须位于结构体偏移 0，供上下文切换汇编 __switch_to 使用。
 */

namespace wenkernel::sched {

using u64 = unsigned long long;
using i64 = long long;
using u32 = unsigned int;
using u8 = unsigned char;

/* M12.1：命名空间代理（kernel/ns/ns.h）。Task 只持指针，NS 子系统负责
 * 引用计数与写时复制。
 * 注意命名空间：NsProxy 在 `wenkernel::ns` 里，而本文件身处 `wenkernel::sched`，
 * 曾经的 `namespace ns { struct NsProxy; }` 会在这里另起一个
 * `wenkernel::sched::ns` 把外面的 `wenkernel::ns` 遮住，连带下面
 * `ns::NS_CLONE_MASK` 也解析失败（kernel/sched/task.h:69）。 */
using ns::NsProxy;

/* M12.2：cgroup 归属层级数：0 = v2 统一层级，1..4 = v1 的
 * cpu/memory/pids/cpuset 四个独立层级。 */
constexpr int CGROUP_HIER_MAX = 5;

enum class TaskState : unsigned {
    Ready = 0,
    Running = 1,
    Blocked = 2,
    Dead = 3,
};

struct Task;
struct Sighand;
using TaskEntry = void (*)(void*);

/* M8.7：地址空间引用（pml4 可由多个任务共享，如线程）。 */
struct Mm {
    bool used;
    int refs;
    u64 pml4_phys; /* 进程根页表物理地址；0 = 沿用内核根页表 */
};

/* M8.7：fd 表引用（CLONE_FILES 时线程共享同一张表）。
 * M36：每任务 fd 上限从 32 提到 256——systemd/udev 同时持有大量 socket、
 * inotify、epoll 与日志 fd，32 槽导致大量 openat/socket 返回 -EMFILE。
 * 必须与 kernel/fs/vfs.cpp 的 FDS_MAX 及 Rust procfs 的 PROC_FD_MAX 一致。 */
constexpr int TASK_FD_MAX = 256;

struct FdTable {
    bool used;
    int refs;
    void* fds[TASK_FD_MAX];
    unsigned long long cloexec[(TASK_FD_MAX + 63) / 64]; /* per-fd FD_CLOEXEC */
};

/* Linux CLONE_* 标志（x86_64）。 */
constexpr u64 CLONE_VM             = 0x00000100;
constexpr u64 CLONE_FS             = 0x00000200;
constexpr u64 CLONE_FILES          = 0x00000400;
constexpr u64 CLONE_SIGHAND        = 0x00000800;
constexpr u64 CLONE_VFORK          = 0x00004000;
constexpr u64 CLONE_THREAD         = 0x00010000;
constexpr u64 CLONE_SYSVSEM        = 0x00040000;
constexpr u64 CLONE_SETTLS         = 0x00080000;
constexpr u64 CLONE_PARENT_SETTID  = 0x00100000;
constexpr u64 CLONE_CHILD_CLEARTID = 0x00200000;
constexpr u64 CLONE_DETACHED       = 0x00400000; /* musl pthread 设置；语义=不产僵尸，与本实现线程模型一致，可忽略 */
constexpr u64 CLONE_CHILD_SETTID   = 0x01000000;
constexpr u64 CLONE_PIDFD          = 0x00001000;
constexpr u64 CLONE_CLEAR_SIGHAND  = 0x100000000ULL;
constexpr u64 CLONE_INTO_CGROUP    = 0x200000000ULL;

/* 允许的 CLONE 标志集合（其余位返回 EINVAL）。CLONE_INTO_CGROUP 是 clone3
 * 专用位：当前内核不按 cgroup fd 迁移子任务，接受并忽略（CLONE_KNOWN_MASK
 * 直接放行，task_clone 内除校验外不关心该位）。 */
constexpr u64 CLONE_KNOWN_MASK =
    CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_VFORK | CLONE_THREAD |
    CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID |
    CLONE_DETACHED | CLONE_CHILD_SETTID | CLONE_PIDFD | CLONE_CLEAR_SIGHAND |
    CLONE_INTO_CGROUP | ns::NS_CLONE_MASK;

/* M8.8：信号数量（Linux x86_64：1..64）。 */
constexpr int TASK_NSIG = 64;

/* M10.3：cwd 缓冲长度（含结尾 0）。与 Rust 侧 CWD_BUF_MAX 保持一致。 */
constexpr int TASK_CWD_MAX = 256;

/* M10.3：exe 路径缓冲长度（含结尾 0）。/proc/self/exe 的目标。 */
constexpr int TASK_EXE_MAX = 256;

/* M10.18：argv blob 缓冲长度（NUL 分隔、末尾补 0）。/proc/<pid>/cmdline 直接
 * 回放这块内存；超长 argv 在 execve 时截断（最后一个参数可能不完整）。 */
constexpr int TASK_ARGV_MAX = 512;

struct Task {
    u64 rsp;                /* 偏移 0：切换时保存的内核栈指针 */
    u64 pid;
    TaskState state;
    bool is_idle;
    u64 kstack_phys;        /* 内核栈物理基址 */
    u64 kstack_top;         /* 内核栈虚拟栈顶（16 对齐；TSS.rsp0 / syscall 切入） */
    TaskEntry entry;
    void* arg;
    char name[16];
    u64 cpu_ticks;          /* 累计运行滴答 */
    /* EEVDF 记账 */
    i64 vruntime;
    i64 deadline;
    u64 weight;
    /* M11 perf：缓存 (1024<<20)/weight，免 sched_tick 每滴答 64 位除法。 */
    u64 inv_weight;
    u64 slice_ticks;
    u64 rem_ticks;
    /* 定时睡眠截止 tick（绝对；0 = 不在睡眠）。task_sleep_ticks 置值后阻塞，
     * sched_tick 每滴答扫描到期者唤醒；槽位复用时清零。 */
    u64 sleep_deadline;
    /* 就绪链 */
    Task* next;

    /* M8.6：进程/用户态支持 */
    Task* parent;           /* 父任务（fork 关系；wait4 唤醒用） */
    u64 parent_pid;         /* 父 pid（getppid；fork 时记录） */
    i64 exit_code;          /* 退出码（僵尸保留，wait4 收割） */
    u32 exit_signal;        /* M8.8：致死的信号号（0=正常退出；wait 状态 WIFSIGNALED） */
    bool is_user;           /* 是否用户态进程 */
    bool waiting;           /* 是否阻塞在 wait4（子退出时清 + 唤醒） */
    u64 user_brk_start;     /* 用户态 brk 起始 */
    u64 user_brk;           /* 用户态当前 brk */
    u64 user_mmap_next;     /* 用户态 mmap 分配游标 */
    u64 user_fs_base;       /* 用户态 TLS FS 基址 */
    u64 fork_frame[16];     /* fork 子进程恢复帧：rax,rdi,rsi,rdx,r10,r8,r9,rcx(rip),r11(rflags),rsp,
                             * rbx,rbp,r12,r13,r14,r15（与 SyscallFrame 布局一致） */
    FdTable* fdtab;         /* M8.7：fd 表引用（CLONE_FILES 共享） */
    /* M10.3：当前工作目录（绝对规范化路径）。存字符串而不是 inode：VFS 全部
     * 接口按路径走，getcwd 直接返回；fork 继承，CLONE_FS 不共享（记录偏差）。 */
    char cwd[TASK_CWD_MAX];
    /* M28：进程根目录（chroot/pivot_root）。绝对规范化路径，默认 "/"。
     * 路径解析以它为下界：绝对路径从 root 起算，".." 不会越过 root。
     * fork 继承；与 cwd 一样按字符串保存（VFS 全部接口按路径走）。 */
    char root[TASK_CWD_MAX];
    /* M10.3：当前进程映像的绝对路径（execve 时写入，fork 继承）。
     * 空串表示内核线程或尚未 execve。/proc/self/exe 即读这里。 */
    char exe[TASK_EXE_MAX];
    /* M10.18：execve 时的 argv（NUL 分隔 blob，末尾补 0），/proc/<pid>/cmdline
     * 直接回放；fork 继承。首字节为 0 表示尚未 execve 或内核线程。 */
    char argv[TASK_ARGV_MAX];
    /* blob 的有效字节数（含最后一个参数后的 NUL）。blob 内部有 NUL 分隔，
     * 不能靠首尾 0 判断长度，故单独记录。 */
    u32 argv_len;

    /* M10.12：进程凭证（uid/gid 真实值 + 有效值）。内核不做完整权限强制
     * （access/open 按 root 放行），仅用于 getuid/geteuid 等 syscall 报告、
     * setuid/setgid 校验与 /proc/<pid>/status 展示。fork 继承。 */
    u32 uid;
    u32 gid;
    u32 euid;
    u32 egid;

    /* M10.33：进程组与会话。Linux 语义——新建任务默认自成组/会话
     * （pgid = sid = pid），fork/clone 子任务继承父的 pgid/sid；
     * setsid(2) 换会话并自成组，setpgid(2) 在同会话内换组。tty 前台
     * 进程组、kill(0)/kill(-pgid)/kill(-1) 与 /proc/<pid>/{stat,status}
     * 的 pgrp/session 字段都以此为准。 */
    u64 pgid;
    u64 sid;

    /* M8.7：地址空间与线程 */
    Mm* mm;                 /* 地址空间引用；nullptr = 内核线程/顶层进程沿用内核根页表 */
    Task* tg_leader;        /* 线程组 leader；nullptr = 自身即 leader */
    bool is_thread;         /* CLONE_THREAD 线程 */
    u64 clear_child_tid;    /* CLONE_CHILD_CLEARTID 地址（线程退出写 0 + futex 唤醒） */
    u64 set_child_tid;      /* CLONE_CHILD_SETTID 地址（首次进用户态前写自身 pid） */

    /* 通用等待队列链；与 futex 专用链分离，避免跨队列链表冲突。 */
    Task* wait_prev;          /* 通用等待队列前驱：支持 O(1) 摘除 */
    Task* wait_next;
    void* wait_queue_owner;

    /* M8.7：futex 等待状态（仅 futex 等待队列使用） */
    Task* futex_next;       /* 桶内等待链 */
    u64 futex_uaddr;        /* 等待的用户地址 */
    u64 futex_key;          /* 等待键的 mm 部分 */
    u32 futex_bitset;       /* 匹配位集 */
    u8 futex_bucket;        /* 所在等待桶（摘除用） */
    bool futex_waiting;     /* 是否在等待链上 */
    bool futex_timed_out;   /* 超时唤醒标志（wait 返回 -ETIMEDOUT） */
    u64 futex_deadline;     /* 绝对 tick 超时；0 = 无限 */

    /* M10.26：ITIMER_REAL（setitimer/alarm）状态。deadline 为绝对
     * wenkernel::time::timer_ticks() 值，0 = 无定时器；interval 为周期
     * ticks，0 = 单次。fork 不复制（Linux 语义：子进程 itimer 清空），
     * execve 保留（Linux 语义）。到时由 itimer_tick() 发 SIGALRM。 */
    u64 itimer_deadline;
    u64 itimer_interval;

    /* M8.8：信号状态 */
    Sighand* sighand;       /* 信号处置表（fork 复制；CLONE_SIGHAND 共享） */
    u64 sig_pending;        /* 待决位图（bit = sig-1） */
    u64 sig_fault_pending;  /* 同步异常强制递送位图（不受阻塞掩码过滤） */
    u64 sig_blocked;        /* 阻塞掩码 */
    bool sig_woken;         /* 被信号唤醒（阻塞接口应返回 -EINTR） */
    bool sig_stopped;       /* SIGSTOP 停止中（SIGCONT 恢复） */
    u32 sig_info_code[TASK_NSIG]; /* 每信号 siginfo.si_code */
    u32 sig_info_pid[TASK_NSIG];  /* 每信号 siginfo.si_pid */
    u64 altstack_sp;        /* sigaltstack 备用栈基址（0 = 未设置） */
    u64 altstack_size;      /* 备用栈大小 */
    u32 altstack_flags;     /* 0 或 SS_DISABLE */

    /* M9.3：FXSAVE64 区域（x87 + XMM0..15 + MXCSR）。16 字节对齐。 */
    alignas(16) unsigned char fpu_state[512];

    /* WRC 记账状态：cpu ticks 只在成功 charge 时累加；task 标志防止未
     * 记账的任务在销毁路径误 uncharge。 */
    u64 wrc_cpu_ticks;
    bool wrc_task_charged;
    bool wrc_cpu_budget_exceeded;

    /* M11.1：SMP 切换窗口标志——prev 已入就绪队列但尚未完成
     * __switch_to（栈仍在原 CPU 使用）期间为 true；pick_next 会
     * 跳过此类任务，由切换尾声清零。追加在结构体末尾，不影响
     * rsp 等汇编依赖的头部字段偏移。 */
    bool on_cpu;

    /* M10.34：停止态报告（wait4 的 WIFSTOPRED 面）。stop_signal 为致停
     * 信号（0 = 未停止）；stop_reported 表示本次停止已经过 wait4 报告
     * （避免重复投递 WIFSTOPPED）。SIGCONT 恢复时两者清零，再次停止
     * 会重新通知父。 */
    u32 stop_signal;
    bool stop_reported;

    /* M10.35：SIGCONT 恢复的待报告事件（wait4 的 WIFCONTINUED 面）。
     * 置位后由 wait4 消费一次（0xFFFF）；再次停止不覆盖它，保证
     * 「先继续、后停止」的事件顺序。 */
    bool cont_pending;

    /* ---- M12：命名空间与 cgroup（追加在末尾，不影响汇编依赖的头部偏移） ---- */
    ns::NsProxy* nsproxy;   /* 为空表示内核线程，按默认命名空间处理 */
    void* cg[CGROUP_HIER_MAX]; /* Cgroup*：0=v2，1=cpu，2=memory，3=pids，4=cpuset */
    u64 cg_mem_bytes;       /* 本任务在当前 memory 层级已记账的字节数 */
    bool cg_throttled;      /* cpu.max 配额用尽，调度器暂时跳过 */
    bool cg_frozen;         /* cgroup.freeze=1（调度器跳过） */

    /* ---- M13：安全子系统（kernel/security） ----
     * 凭证的完整形态：五组能力集 + 文件访问专用 id + no_new_privs。
     * 追加在结构体末尾，不影响汇编依赖的头部偏移。详见 kernel/security/caps.h。 */
    u32 fsuid;              /* 文件访问用 uid（setfsuid(2) 改；默认跟随 euid） */
    u32 fsgid;              /* 文件访问用 gid（同上） */
    u32 umask;              /* umask(2)，默认 022；创建路径由 syscall 层应用 */
    bool no_new_privs;      /* prctl(PR_SET_NO_NEW_PRIVS)：execve 不得提权 */
    u64 cap_inheritable;
    u64 cap_permitted;
    u64 cap_effective;
    u64 cap_bounding;
    u64 cap_ambient;
    /* seccomp 过滤器链与 landlock 域名：引用计数对象，生命周期由
     * kernel/security 管理。这里只放不透明指针，避免 sched 反向依赖 security。 */
    void* seccomp_filter;
    void* landlock_dom;

    /* ---- M13：I/O 记账（/proc/<pid>/io） ----
     * rchar/wchar 按 Linux 语义统计「经 read/write 搬动的字节数」，
     * 含管道与 socket（不区分是否真的打到块设备）；syscr/syscw 是
     * 系统调用次数。由 kernel/fs/vfs.cpp 的 wenkernel_vfs_read/write 桥累加，
     * fork 不继承（子进程从 0 开始，与 Linux 一致）。 */
    u64 io_rchar;
    u64 io_wchar;
    u64 io_rsys;
    u64 io_wsys;
    u64 io_rbytes;          /* 实际读到的块设备字节（本内核等同 rchar） */
    u64 io_wbytes;          /* 实际写出的块设备字节（本内核等同 wchar） */

    /* ---- M15：prctl / 调度属性 / I/O 优先级 / mlock 记账 ----
     * 全部追加在末尾，不影响汇编依赖的头部偏移。fork/exec 语义见
     * create_child_common 与 syscall 层 execve 收尾。 */
    int pdeathsig;          /* prctl(PR_SET_PDEATHSIG)：父进程退出时投递的信号 */
    int dumpable;           /* prctl(PR_SET_DUMPABLE)，默认 1（/proc/<pid> 可访问） */
    bool child_subreaper;   /* prctl(PR_SET_CHILD_SUBREAPER)：孤儿重挂到本进程 */
    bool keepcaps;          /* prctl(PR_SET_KEEPCAPS)：setuid 后保留 permitted */
    u64 securebits;         /* prctl(PR_SET_SECUREBITS)：SECBIT_* 低 8 位 */
    u64 timerslack_ns;      /* prctl(PR_SET_TIMERSLACK)，默认 50000 ns */
    int oom_score_adj;      /* /proc/<pid>/oom_score_adj，-1000..1000，默认 0 */
    int nice;               /* 调度 nice（-20..19），EEVDF 权重由此换算 */
    int sched_policy;       /* SCHED_OTHER/FIFO/RR：本内核无实时调度，仅记账 */
    int sched_priority;     /* 实时优先级 0..99，仅记账 */
    int ioprio;             /* ioprio_set(2) 的 16 位编码（低 3 位为 class） */
    u64 mlock_bytes;        /* 已 mlock 的字节数（每进程上限见 sys_mlock） */
 bool mlock_future;      /* mlockall(MCL_FUTURE)：后续 mmap 的页直接置 PTE_LOCKED */
    /* ---- M15 第十批：ptrace 状态 ---- */

    u32 ptrace_flags;       /* TASK_PTRACE_* 位；0 表示与 ptrace 无关 */
    u32 ptrace_stop_sig;    /* 最近一次 ptrace 停止的起因信号 */
    u64 ptrace_tracer;      /* tracer 的全局 pid（0 = 无） */
    u64 ptrace_inject_sig;  /* PTRACE_CONT 注入的信号；0 = 抑制原信号 */
    void* ptrace_regs;      /* 停止期间的寄存器快照地址（RegView*，运行时为空） */

    /* ---- M19: process accounting (acct(2)) ----
     * Appended at the end so the assembly-visible header offsets stay
     * unchanged. See kernel/sched/acct.h. */
    u64 acct_start_ns;      /* monotonic ns at fork; 0 = unknown */
    u8 acct_flag;           /* ACCT_FLAG_* bits */
    u64 acct_minflt;        /* minor page faults */
    u64 acct_majflt;        /* major page faults */

    /* M24：当前任务绑定的控制台 VT 行规程状态（TtyState*，不透明指针）。
     * 为空表示沿用 tty1；由 /dev/ttyN 的 read/write/ioctl 显式绑定。
     * 追加在末尾，不影响汇编依赖的头部偏移。 */
    void* console_ctx;

    /* 每信号 siginfo.si_uid（发送者 uid；追加在末尾，不影响汇编偏移）。 */
    u32 sig_info_uid[TASK_NSIG];

    /* Linux saved set-user/group ID（setresuid/setresgid 与 setuid exec 语义）。
     * 追加在末尾，不影响汇编依赖的头部偏移。 */
    u32 suid;
    u32 sgid;
};

/* M15 第十批：ptrace 标志。 */
constexpr u32 TASK_PTRACE_TRACED = 1u << 0; /* 本任务被跟踪 */
constexpr u32 TASK_PTRACE_TRACER = 1u << 1; /* 本任务跟踪了别的任务 */

/* M10.35：wait4 options（值与 Linux <sys/wait.h> 一致）。 */
#define TASK_WAIT_NOHANG 1
#define TASK_WAIT_UNTRACED 2
#define TASK_WAIT_CONTINUED 8
/* M10.36：waitid 的 WNOWAIT（Linux 值）——报告事件但保留可等待状态，
 * 不收割僵尸、不清 continued/stopped 的待报告标志。wait4 不认该位。 */
#define TASK_WAIT_NOWAIT 0x01000000

/* 当前运行任务。 */
Task* current();

/* 状态名（用于日志）。 */
const char* task_state_name(TaskState s);

/* 创建一个内核线程（尚未运行，进入就绪队列）。返回任务或 nullptr。 */
Task* task_create_kernel(TaskEntry entry, void* arg, const char* name, int nice);

/* 退出当前任务（不返回）。 */
void task_exit() __attribute__((noreturn));

/* 新任务首次进入内核线程体前的引导函数（由 __switch_to 首次返回进入）。 */
extern "C" void task_start_entry();

/* 仍在活动（非 Dead 且非 idle）的任务数。 */
u64 task_live_count();

/* M13：同线程组（tgid = 指定 pid 的 leader）的第 index 个任务，按 pid 升序。
 * 供 /proc/<pid>/task/ 枚举；越界返回 1，pid 不存在返回 -1。 */
int task_thread_nth(u64 pid, unsigned index, long* out_tid);

/* M10.10：用户态冷启动（dist 模式 init 接管）前重置 PID 计数器。
 * Linux 语义里 init 必须是 PID 1（busybox init 显式检查 getpid()==1）；
 * 自研调度器的内核自测任务（demo worker/futex/FPU ctx）与用户进程共用
 * 同一 pid 计数空间且退出后号不复用，会把 1 号吃掉。此函数仅在**无存活
 * 任务**时重置（有存活任务返回 false，避免 PID 撞号）。 */
bool task_reset_pid_alloc();

/* M8.6 API */

/* 每进程 fd 表容量（0..2 为 console，3..31 动态分配）。 */
constexpr int TASK_FD_LIMIT = 32;

/* fork：以当前任务的用户上下文（syscall 帧）克隆一个用户进程。
 * frame 为 16 个 qword：rax,rdi,rsi,rdx,r10,r8,r9,rcx(rip),r11(rflags),rsp,
 * rbx,rbp,r12,r13,r14,r15（与 SyscallFrame 布局一致）。 */
Task* task_create_forked(const u64 frame[16]);

/* 带退出码退出当前任务（用户进程；成为僵尸等待父 wait4 收割）。
 * 若父任务阻塞在 wait4，则唤醒父。不返回。 */
void task_exit_code(i64 code) __attribute__((noreturn));

/* 收割僵尸任务：释放内核栈、用户页表、fd 引用与任务槽。 */
void task_reap(Task* t);

/* wait4 支持：收割一个已退出的子进程。
 * options 见 TASK_WAIT_*：UNTRACED 才报告停止态，CONTINUED 才报告恢复态，
 * NOHANG 由 task_wait_block 消费。
 * 返回收割的 pid；无任何子进程返回 -ECHILD(10)；有子但未退出返回 0（调用方应阻塞等待）。 */
i64 task_wait_pid(i64 pid, i64* out_status, u64 options);

/* wait4 阻塞版：有活子进程时阻塞当前任务直到其退出再收割；options 含
 * TASK_WAIT_NOHANG 时不阻塞（无事件返回 0）。
 * 返回收割的 pid，或 -ECHILD(10)（无任何子进程）。 */
i64 task_wait_block(i64 pid, i64* out_status, u64 options);

/* ---- M8.7 API ---- */

/* 地址空间 / fd 表引用池（task.cpp 实现）。 */
Mm* mm_alloc(u64 pml4_phys);
Mm* mm_ref(Mm* mm);
void mm_put(Mm* mm);
FdTable* fdtab_alloc(void);
FdTable* fdtab_ref(FdTable* ft);
void fdtab_put(FdTable* ft);

/* 任务的地址空间键（futex 按 (mm, 地址) 区分等待者）；内核线程为 0。 */
u64 task_mm_key(const Task* t);

/* M11.4：遍历全部在用地址空间的根页表（含去重；pml4_phys=0 跳过）。
 * swap 淘汰扫描用。 */
void task_mm_foreach(void (*fn)(u64 root, void* ctx), void* ctx);

/* 线程组 leader（nullptr 字段时返回自身）。 */
Task* task_group_leader(Task* t);

/* clone（线程/进程）：flags 为 Linux CLONE_*；frame 布局同 task_create_forked。
 * 成功返回新任务；失败 nullptr。 */
Task* task_clone(u64 flags, u64 child_stack, u64 ptid, u64 ctid, u64 tls, const u64 frame[16]);

/* clone 子任务首次被调度时的内核入口。 */
extern "C" void task_clone_child_entry();

/* 带退出码结束整个线程组（exit_group 语义）。不返回。 */
void task_exit_group(i64 code) __attribute__((noreturn));

/* 回收 Dead 线程（非当前任务）；由调度恢复路径调用。 */
void task_reap_dead_threads();

/* ---- M8.8 API ---- */

/* 按 lwp pid（任务自身 pid）查找活动任务；找不到返回 nullptr。 */
Task* task_find_pid(u64 pid);

/* 按线程组 id（leader 的 pid）查找组内活动任务（优先 leader）；找不到返回 nullptr。 */
Task* task_find_tgid(u64 tgid);

/* ---- M10.26：ITIMER_REAL（SIGALRM 定时器） ---- */
/* 定时 tick：扫描全部活动任务，deadline 到期者发 SIGALRM（signal_send，
 * 会唤醒 Blocked 任务）；单次到期清零，周期则推进一个 interval。
 * 返回是否有任务被唤醒（调用方据此决定是否立即重调度）。 */
bool itimer_tick();

/* ---- M10.3：当前工作目录 ----
 * VFS 只按路径工作，cwd 以绝对规范化路径字符串存放在 Task.cwd 里。
 * 取侧永不返回 nullptr（无当前任务或空串时给 "/"）；设侧超长返回 -1，
 * 此时旧值保持不变。 */
extern "C" const char* wenkernel_task_cwd(void);
extern "C" int wenkernel_task_set_cwd(const char* path);
/* M28：进程根目录（chroot/pivot_root）。取侧永不返回 nullptr（默认 "/"），
 * 设侧超长返回 -1 且旧值保持不变。 */
extern "C" const char* wenkernel_task_root(void);
extern "C" int wenkernel_task_set_root(const char* path);
/* M24：当前任务绑定的 VT 行规程状态（void*，来自 kernel/tty/tty.cpp）。 */
extern "C" void* wenkernel_task_console_ctx(void);
extern "C" void wenkernel_task_set_console_ctx(void* ctx);

/* ---- M10.3：当前进程映像路径 ----
 * execve 成功后由 uspace.cpp 写入绝对路径，fork 继承。空串表示内核线程
 * 或尚未 execve，此时 /proc/self/exe 的 readlink 返回 -ENOENT（与 Linux 一致）。 */
extern "C" const char* wenkernel_task_exe(void);
extern "C" int wenkernel_task_set_exe(const char* path);

/* ---- M10.12：进程凭证 ----
 * getter 返回当前任务的 uid/gid/euid/egid（无当前任务或内核线程时 0）。
 * setter 一次性写四个 id（setuid/setgid 实现侧用），返回 0。 */
extern "C" unsigned wenkernel_task_get_uid(void);
extern "C" unsigned wenkernel_task_get_gid(void);
extern "C" unsigned wenkernel_task_get_euid(void);
extern "C" unsigned wenkernel_task_get_egid(void);
extern "C" int wenkernel_task_set_ids(unsigned uid, unsigned gid,
                                      unsigned euid, unsigned egid);

/* ---- M10.33：进程组 / 会话 ----
 * 组投递只能实现在 task.cpp（任务池 g_pool/g_used 在其匿名 namespace）；
 * sig == 0 只计数不投递（kill(-pgid, 0) 的存在性检查）。组内每个进程只
 * 命中一次（非 is_thread 的任务即线程组 leader，线程经继承共享 pgid）。 */
/* kill 权限判定（Linux 子集）：同 uid/euid，或调用者持有 CAP_KILL。
 * 内核上下文（无 current）放行，供 tty/pty 等内核内部投递使用。 */
bool task_may_signal(const Task* target);

u64 task_signal_pgrp(u64 pgid, int sig, u32 from_pid, u64* denied = nullptr);
/* kill(-1)：除 PID 1 外全部用户进程（内核线程不可信号，Linux 同）。 */
u64 task_signal_all_user(int sig, u32 from_pid, u64* denied = nullptr);
/* M10.34：子任务进入停止态（SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU 默认动作）
 * 时通知父：置 stop_signal/清 stop_reported、投 SIGCHLD(CLD_STOPPED)
 * 并唤醒阻塞在 wait4 的父。signal.cpp 的停止递送路径调用。 */
void task_notify_stop(Task* t, int sig);

/* 当前任务的 pgid/sid（无当前任务时 0）。 */
extern "C" unsigned long long wenkernel_task_pgid(void);
extern "C" unsigned long long wenkernel_task_sid(void);
/* setsid(2)：调用者已是组长 → -1(EPERM)；否则 pgid = sid = pid，
 * 返回新会话 id。 */
extern "C" long long wenkernel_task_setsid(void);
/* getpgid(2)/getsid(2)：pid 为 0 表示自身；无任务 → -3(ESRCH)。
 * 返回目标的 pgid/sid。 */
extern "C" long long wenkernel_task_get_pgid_of(long long pid);
extern "C" long long wenkernel_task_get_sid_of(long long pid);
/* setpgid(2)（Linux 策略子集）：目标是会话 leader、跨会话、目标既非自身
 * 也非自身子进程 → -1(EPERM)；pgid<0 → -22(EINVAL)；无任务 → -3(ESRCH)。
 * pgid==0 → 取目标 pid（自成新组）；pgid==目标 pid → 新建组；否则组必须
 * 已存在于目标会话（同 Linux）。线程随 leader 一起换组。 */
extern "C" long long wenkernel_task_set_pgid(long long pid, long long pgid);
/* 组是否存在：sid==0 表示不限会会话。返回 1 存在 / 0 不存在。 */
extern "C" long long wenkernel_task_pgrp_in_session(long long pgid, long long sid);

/* ---- M10.12：/proc/<pid> 侧任务枚举与信息 ---- */
extern "C" unsigned wenkernel_proc_pid_count(void);
extern "C" long wenkernel_proc_pid_at(unsigned index);            /* -1 = 越界 */
extern "C" long wenkernel_proc_task_exe(unsigned pid, char* buf, unsigned len);
extern "C" long wenkernel_proc_task_stat(unsigned pid, long* ppid, long* ticks,
                                         char* name, unsigned name_len);
/* M10.33：按 pid 取进程组/会话 id（/proc stat/status 用）；
 * 返回 0 成功，-1 无任务。 */
extern "C" long wenkernel_proc_task_pgrp_sid(unsigned pid, long* pgid, long* sid);

/* ---- M10.18：/proc/<pid> 补全 ---- */
/* argv blob 写入当前任务（execve/exec 路径调用）；argc<0 视为 0。
 * 超过 TASK_ARGV_MAX 的部分截断，返回写入字节数（含结尾 0）。 */
extern "C" long wenkernel_task_set_argv(const char* const* argv, int argc);
/* 按 pid 查四个凭证 id；成功返回 0，无任务返回 -1。 */
extern "C" int wenkernel_proc_task_ids(unsigned pid, unsigned* uid, unsigned* gid,
                                       unsigned* euid, unsigned* egid);
/* 按 pid 拷 cwd；返回字节数（不含 NUL），无任务返回 -1。 */
extern "C" long wenkernel_proc_task_cwd(unsigned pid, char* buf, unsigned len);
/* M28：按 pid 拷进程根目录（chroot）；返回字节数（不含 NUL），无任务返回 -1。 */
extern "C" long wenkernel_proc_task_root(unsigned pid, char* buf, unsigned len);
/* 按 pid 拷 argv blob（原样字节数，含结尾 0，可直接作为 cmdline 内容）；
 * 无任务返回 -1，未 execve 返回 0。 */
extern "C" long wenkernel_proc_task_argv(unsigned pid, char* buf, unsigned len);
/* 按 pid 枚举打开的 fd（升序）；越界返回 1，无任务返回 -1。 */
extern "C" long wenkernel_proc_task_fd_nth(unsigned pid, unsigned index, long* out_fd);
/* 按 pid 取 fd 链接目标（含结尾 0 的长度）；fd 未打开或无任务返回负 errno。 */
extern "C" long wenkernel_proc_task_fd_link(unsigned pid, long fd, char* buf,
                                            unsigned len);
/* M36：按 pid 取 fdinfo 文本（长度不含结尾 0；失败负 errno）。 */
extern "C" long wenkernel_proc_task_fdinfo(unsigned pid, long fd, char* buf,
                                           unsigned len);
/* 按 pid 取任务状态字符（Linux stat 的 R/S/D/Z/T 之一）；无任务返回 -1。 */
extern "C" int wenkernel_proc_task_state(unsigned pid, char* out);

} // namespace wenkernel::sched

#endif /* WENKERNEL_KERNEL_SCHED_TASK_H */


