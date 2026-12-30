/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_SCHED_SIGNAL_H
#define WENKERNEL_KERNEL_SCHED_SIGNAL_H

#include "kernel/sched/task.h"

/*
 * M8.8：信号子系统（面向 Linux x86_64 ABI 收敛）。
 *
 * 覆盖：rt_sigaction / rt_sigprocmask / rt_sigreturn / kill / tkill / tgkill /
 * sigaltstack / rt_sigpending / rt_sigtimedwait / rt_sigsuspend / pause，
 * 以及同步异常（#PF/#UD/#FPE 等）到信号的映射与可中断睡眠（-EINTR）。
 *
 * 递送时机（与 Linux 相同，返回用户态前统一检查）：
 *   1) syscall_dispatch 返回前（SyscallFrame 改写）；
 *   2) interrupt_dispatch 返回前（InterruptFrame；仅 cs 环 3 帧）。
 *
 * 信号帧为 Linux rt_sigframe（x86_64）布局：pretcode + ucontext(含 sigcontext
 * 256B) + siginfo(128B)，由用户提供的 restorer 执行 rt_sigreturn 恢复。
 */

namespace wenkernel::sched {

/* ---- Linux 信号号（x86_64 unistd/asm-generic） ---- */
constexpr int SIGHUP = 1;
constexpr int SIGINT = 2;
constexpr int SIGQUIT = 3;
constexpr int SIGILL = 4;
constexpr int SIGTRAP = 5;
constexpr int SIGABRT = 6;
constexpr int SIGBUS = 7;
constexpr int SIGFPE = 8;
constexpr int SIGKILL = 9;
constexpr int SIGUSR1 = 10;
constexpr int SIGSEGV = 11;
constexpr int SIGUSR2 = 12;
constexpr int SIGPIPE = 13;
constexpr int SIGALRM = 14;
constexpr int SIGTERM = 15;
constexpr int SIGSTKFLT = 16;
constexpr int SIGCHLD = 17;
constexpr int SIGCONT = 18;
constexpr int SIGSTOP = 19;
constexpr int SIGTSTP = 20;
constexpr int SIGTTIN = 21;
constexpr int SIGTTOU = 22;
constexpr int SIGURG = 23;
constexpr int SIGXCPU = 24;
constexpr int SIGXFSZ = 25;
constexpr int SIGVTALRM = 26;
constexpr int SIGPROF = 27;
constexpr int SIGWINCH = 28;
constexpr int SIGIO = 29;
constexpr int SIGPWR = 30;
constexpr int SIGSYS = 31;

/* ---- sigaction ---- */
constexpr u64 SIG_DFL = 0;
constexpr u64 SIG_IGN = 1;

constexpr u64 SA_NOCLDSTOP = 0x00000001;
constexpr u64 SA_NOCLDWAIT = 0x00000002;
constexpr u64 SA_SIGINFO = 0x00000004;
constexpr u64 SA_RESTORER = 0x04000000;
constexpr u64 SA_ONSTACK = 0x08000000;
constexpr u64 SA_RESTART = 0x10000000;
constexpr u64 SA_NODEFER = 0x40000000;
constexpr u64 SA_RESETHAND = 0x80000000;

/* ---- rt_sigprocmask how ---- */
constexpr int SIG_BLOCK = 0;
constexpr int SIG_UNBLOCK = 1;
constexpr int SIG_SETMASK = 2;

/* ---- sigaltstack ---- */
constexpr u32 SS_ONSTACK = 1;
constexpr u32 SS_DISABLE = 2;
constexpr u64 MINSIGSTKSZ = 2048;

/* 内核 rt_sigaction 的 32 字节结构（x86_64，musl/glibc 均按此布局传递）：
 * handler、flags、restorer、mask。 */
struct UserSigAction {
    u64 handler;
    u64 flags;
    u64 restorer;
    u64 mask;
};

/* 用户可见的 stack_t（24 字节）。 */
struct UserStack {
    u64 ss_sp;
    u32 ss_flags;
    u32 _pad;
    u64 ss_size;
};

/* 信号处置表（fork 复制 / CLONE_SIGHAND 共享）。 */
struct Sighand {
    bool used;
    int refs;
    UserSigAction actions[TASK_NSIG + 1]; /* 下标 1..64；[0] 未用 */
};

Sighand* sighand_alloc(void);
Sighand* sighand_ref(Sighand* sh);
void sighand_put(Sighand* sh);
/* fork：复制表（含 handler/mask/flags/restorer）；失败返回 nullptr。 */
Sighand* sighand_copy(Sighand* src);

/* 为任务初始化默认信号状态（task_create_kernel / create_child_common 调用）。 */
void signal_init_defaults(Task* t, Sighand* sh);

/* execve 成功后的处置表复位：被捕获信号 → SIG_DFL；被忽略保留。 */
void signal_execve_reset(Task* t);

/* ---- 面向 syscall 层（rust/wenkernel-sys/src/syscall.rs）的 C 桥 ----
 * act/oldact 指向内核缓冲（用户内存已由 Rust 侧拷贝/回写）。 */
extern "C" long long wenkernel_signal_action(long long sig, const void* act, void* oldact);
extern "C" long long wenkernel_signal_procmask(long long how, const unsigned long long* set,
                                               unsigned long long* oldset);
/* sigsuspend：暂存旧掩码并换上新掩码，返回旧掩码；end 恢复。 */
extern "C" unsigned long long wenkernel_signal_mask_set(unsigned long long mask);
extern "C" void wenkernel_signal_mask_restore(unsigned long long oldmask);
extern "C" long long wenkernel_signal_kill(long long pid, long long sig);
extern "C" long long wenkernel_signal_tkill(long long tid, long long sig);
extern "C" long long wenkernel_signal_tgkill(long long tgid, long long tid, long long sig);
/* 已阻塞的待决信号集（rt_sigpending 语义：pending & blocked）。 */
extern "C" unsigned long long wenkernel_signal_pending(void);
/* 取走 set 中最低的未屏蔽待决信号并清除；无则 -EAGAIN。 */
extern "C" long long wenkernel_signal_take(unsigned long long set);
extern "C" long long wenkernel_signal_altstack(const void* ss, void* old_ss);
/* 阻塞当前任务直到出现可递送信号（pause/sigsuspend）；返回 0。 */
extern "C" long long wenkernel_signal_wait_interruptible(void);
/* 当前任务是否存在可递送（未屏蔽且非忽略）信号。 */
extern "C" long long wenkernel_signal_deliverable(void);

/* ---- 返回用户态前的递送检查 ---- */
/* SyscallFrame*（条目见 syscall_entry.asm 注释）；ret 为本次 syscall 返回值。
 * 返回：发生递送时为 0（用户态 rax 置 0，原返回值存入 sigcontext），否则 ret。 */
extern "C" long long wenkernel_signal_check(void* frame, long long ret);
/* rt_sigreturn：从用户栈恢复全部寄存器，返回恢复后的 rax。失败返回 -EFAULT(-14)。 */
extern "C" long long wenkernel_signal_sigreturn(void* frame);
/* InterruptFrame*：中断返回前对用户帧递送。返回是否发生递送。 */
bool signal_check_interrupt_frame(void* interrupt_frame);

/* 向目标任务投递一个信号（内核内部使用；成功返回 true）。
 * code/from_pid 为 siginfo 的 si_code/si_pid（用户 kill 为 SI_USER=0 + 调用者 pid）；
 * 用户来源信号的发送者 uid 自动写入 si_uid。 */
bool signal_send(Task* target, int sig, u32 code, u32 from_pid);

/* ---- 可中断睡眠支持 ---- */
/* (pending|fault) & ~blocked 非空（含"默认忽略"信号也会返回 true；
 * 供 futex/wait4/nanosleep 判定 -EINTR）。 */
bool signal_deliverable(const Task* t);
/* 同步异常（#PF 等）：为当前任务置强制待决位（不受掩码过滤）。 */
void signal_fault(int sig);

/* 内核自测（sighand 池 / 掩码 / 队列与取走逻辑）。 */
bool signal_selftest(void);

} // namespace wenkernel::sched

#endif /* WENKERNEL_KERNEL_SCHED_SIGNAL_H */

