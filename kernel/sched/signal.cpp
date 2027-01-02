/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/sched/signal.h"

#include "arch/x86_64/fpu/fpu.h"
#include "arch/x86_64/irq/interrupt.h"
#include "arch/x86_64/mm/uspace.h"
#include "config/serial.h"
#include "kernel/sched/futex.h"
#include "kernel/sched/sched.h"

/*
 * M8.8：信号子系统实现（面向 Linux x86_64 ABI）。
 *
 * 要点：
 *  - 处置表（Sighand）可被 CLONE_SIGHAND 共享，fork 时复制；
 *  - 递送时机：返回用户态前（syscall 与中断两条路径）；
 *  - 用户栈上构造 Linux rt_sigframe（pretcode + ucontext + siginfo），
 *    由用户提供的 restorer 执行 rt_sigreturn 恢复；
 *  - 同步异常（#PF 等）经 signal_fault 转为强制待决位；
 *  - 阻塞在 futex/wait 等可中断睡眠的任务被 kill 唤醒后以 -EINTR 返回。
 */

extern "C" bool wenkernel_user_range_valid(unsigned long long addr, unsigned long long len,
                                       bool write);

using namespace wenkernel::sched;

namespace {

constexpr u64 TASK_SIZE_MAX = 0x0000800000000000ULL; /* 用户地址上限（canonical 低半区） */

constexpr int MAX_SIGHANDS = 48;

/* 用户可见段号（与 syscall_entry.asm / GDT 保持一致）。 */
constexpr u64 USER_CS = 0x23;
constexpr u64 USER_SS = 0x1B;

/* SyscallFrame（syscall_entry.asm 栈布局）镜像。 */
struct SyscallFrameMirror {
    u64 rax;
    u64 rdi;
    u64 rsi;
    u64 rdx;
    u64 r10;
    u64 r8;
    u64 r9;
    u64 rcx; /* 用户 RIP */
    u64 r11; /* 用户 RFLAGS */
    u64 rsp; /* 用户 RSP */
    u64 rbx;
    u64 rbp;
    u64 r12;
    u64 r13;
    u64 r14;
    u64 r15;
};

/* ---- rt_sigframe（x86_64 Linux）偏移 ---- */
constexpr u64 RF_PRETCODE = 0;                                    /* u64 */
constexpr u64 RF_UCONTEXT = 8;                                    /* ucontext_t */
constexpr u64 RF_UC_FLAGS = 8;                                    /* uc_flags */
constexpr u64 RF_UC_LINK = 16;                                    /* uc_link */
constexpr u64 RF_UC_STACK = 24;                                   /* stack_t 24B */
constexpr u64 RF_UC_MCONTEXT = 48;                                /* sigcontext 256B */
constexpr u64 RF_UC_SIGMASK = 304;                                /* u64 */
constexpr u64 RF_SIGINFO = 312;                                   /* siginfo 128B */
/* FXSAVE 区紧跟在 440 字节经典帧之后。帧基址满足 base%16==8，故 440 是
 * 使 base+RF_FPSTATE 16 字节对齐的最小偏移（FXSAVE64 要求 16 对齐）。 */
constexpr u64 RF_LEGACY_SIZE = 440;
constexpr u64 RF_FPSTATE = 440;
constexpr u64 FPSTATE_SIZE = 512;
constexpr u64 RF_SIZE = RF_LEGACY_SIZE + FPSTATE_SIZE;

/* sigcontext 字段偏移（相对 ucontext 内嵌起始）。 */
constexpr u64 SC_R8 = 0, SC_R9 = 8, SC_R10 = 16, SC_R11 = 24;
constexpr u64 SC_R12 = 32, SC_R13 = 40, SC_R14 = 48, SC_R15 = 56;
constexpr u64 SC_RDI = 64, SC_RSI = 72, SC_RBP = 80, SC_RBX = 88;
constexpr u64 SC_RDX = 96, SC_RAX = 104, SC_RCX = 112;
constexpr u64 SC_RSP = 120, SC_RIP = 128, SC_EFLAGS = 136;
constexpr u64 SC_CS = 144; /* u16 cs | u16 gs | u16 fs | u16 pad */
constexpr u64 SC_ERR = 152, SC_TRAPNO = 160, SC_OLDMASK = 168, SC_CR2 = 176;
constexpr u64 SC_FPSTATE = 184, SC_RESERVED = 192; /* u64[8] */

constexpr u32 SI_USER = 0;
constexpr u32 SI_KERNEL = 0x80;
constexpr u32 SI_TKILL = 0xFFFFFFFA; /* -6 */

constexpr u64 KILL_BIT = 1ULL << (SIGKILL - 1);
constexpr u64 STOP_BIT = 1ULL << (SIGSTOP - 1);

u64 sig_bit(int sig) { return 1ULL << (sig - 1); }

void irq_disable() { __asm__ volatile("cli" ::: "memory"); }
void irq_enable() { __asm__ volatile("sti" ::: "memory"); }

void uw64(u64 addr, u64 v) { *reinterpret_cast<volatile u64*>(addr) = v; }
void uw32(u64 addr, u32 v) { *reinterpret_cast<volatile u32*>(addr) = v; }
u64 ur64(u64 addr) { return *reinterpret_cast<volatile u64*>(addr); }

bool is_stop_signal(int sig) {
    return sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU;
}
bool is_ignored_by_default(int sig) {
    return sig == SIGCHLD || sig == SIGURG || sig == SIGWINCH || sig == SIGCONT;
}

/* ---- 处置表池 ---- */
Sighand g_sighands[MAX_SIGHANDS];

/* 单信号是否会产生递送（含 KILL 不可屏蔽语义；忽略默认动作的信号不计）。 */
bool signal_deliverable_for_sig(const Task* t, int sig) {
    if (!t || !t->sighand || sig < 1 || sig > TASK_NSIG) return false;
    u64 bit = sig_bit(sig);
    if (sig == SIGKILL || sig == SIGSTOP) return true;
    if (t->sig_blocked & bit) return false;
    const UserSigAction& a = t->sighand->actions[sig];
    if (a.handler == SIG_IGN) return false;
    if (a.handler == SIG_DFL && is_ignored_by_default(sig)) return false;
    return true;
}

/* ---- 寄存器视图 ---- */
struct RegView {
    u64 rax, rbx, rcx, rdx, rsi, rdi, rbp;
    u64 r8, r9, r10, r11, r12, r13, r14, r15;
    u64 rip, rsp, rflags, cs;
};

void load_from_syscall(const SyscallFrameMirror* f, RegView* v) {
    v->rax = f->rax;
    v->rbx = f->rbx;
    v->rcx = f->rcx; /* 用户 RIP 备份 */
    v->rdx = f->rdx;
    v->rsi = f->rsi;
    v->rdi = f->rdi;
    v->rbp = f->rbp;
    v->r8 = f->r8;
    v->r9 = f->r9;
    v->r10 = f->r10;
    v->r11 = f->r11; /* 用户 RFLAGS 备份 */
    v->r12 = f->r12;
    v->r13 = f->r13;
    v->r14 = f->r14;
    v->r15 = f->r15;
    v->rip = f->rcx;
    v->rsp = f->rsp;
    v->rflags = f->r11;
    v->cs = USER_CS;
}

void store_to_syscall(SyscallFrameMirror* f, const RegView* v) {
    /* M15 batch 10：ptrace 的 SETREGS 要能改到任意通用寄存器，所以这里整块
     * 写回（此前只写 rdi/rsi/rdx/rcx/r11/rsp）。rax 例外：它由 dispatch 的
     * 返回值决定，写回去也会被覆盖。 */
    f->rdi = v->rdi;
    f->rsi = v->rsi;
    f->rdx = v->rdx;
    f->rbx = v->rbx;
    f->rbp = v->rbp;
    f->r8 = v->r8;
    f->r9 = v->r9;
    f->r10 = v->r10;
    f->r12 = v->r12;
    f->r13 = v->r13;
    f->r14 = v->r14;
    f->r15 = v->r15;
    f->rcx = v->rip;
    f->r11 = v->rflags;
    f->rsp = v->rsp;
    /* rax 由 dispatch 返回值控制。 */
}

void load_from_interrupt(const InterruptFrame* f, RegView* v) {
    v->rax = f->rax;
    v->rbx = f->rbx;
    v->rcx = f->rcx;
    v->rdx = f->rdx;
    v->rsi = f->rsi;
    v->rdi = f->rdi;
    v->rbp = f->rbp;
    v->r8 = f->r8;
    v->r9 = f->r9;
    v->r10 = f->r10;
    v->r11 = f->r11;
    v->r12 = f->r12;
    v->r13 = f->r13;
    v->r14 = f->r14;
    v->r15 = f->r15;
    v->rip = f->rip;
    v->rsp = f->rsp;
    v->rflags = f->rflags;
    v->cs = f->cs;
}

void store_to_interrupt(InterruptFrame* f, const RegView* v) {
    /* M15 batch 10：同 store_to_syscall，为 ptrace SETREGS 写回全部通用寄存器。
     * cs/ss/vector/error 不动：改它们等于伪造返回路径。 */
    f->rax = v->rax;
    f->rbx = v->rbx;
    f->rcx = v->rcx;
    f->rdx = v->rdx;
    f->rbp = v->rbp;
    f->rsi = v->rsi;
    f->rdi = v->rdi;
    f->r8 = v->r8;
    f->r9 = v->r9;
    f->r10 = v->r10;
    f->r11 = v->r11;
    f->r12 = v->r12;
    f->r13 = v->r13;
    f->r14 = v->r14;
    f->r15 = v->r15;
    f->rip = v->rip;
    f->rsp = v->rsp;
    f->rflags = v->rflags;
}

/* 待递送信号选择：待决且（未屏蔽 或 强制/fault 或不可屏蔽）。返回 0 表示无。 */
int pick_signal(const Task* t) {
    u64 cand = (t->sig_pending & ~t->sig_blocked) |
               (t->sig_pending & (KILL_BIT | STOP_BIT)) |
               t->sig_fault_pending;
    if (!cand) return 0;
    return __builtin_ctzll(cand) + 1;
}

/* 取走 set 中最低的待决信号（rt_sigtimedwait/sigwait 语义）。 */
i64 take_from(Task* t, u64 set) {
    u64 cand = ((t->sig_pending & ~t->sig_blocked) | t->sig_fault_pending |
                (t->sig_pending & (KILL_BIT | STOP_BIT))) &
               set;
    if (!cand) return -11; /* -EAGAIN */
    int sig = __builtin_ctzll(cand) + 1;
    t->sig_pending &= ~sig_bit(sig);
    t->sig_fault_pending &= ~sig_bit(sig);
    return sig;
}

enum class ActResult { Delivered, Retry };

/* 递送单个信号（构造用户栈帧或执行默认动作）。 */
ActResult act_signal(Task* t, int sig, RegView* v, u64 orig_rax) {
    u64 bit = sig_bit(sig);
    bool is_fault = (t->sig_fault_pending & bit) != 0;
    t->sig_pending &= ~bit;
    t->sig_fault_pending &= ~bit;

    UserSigAction a = t->sighand->actions[sig];
    /* Linux 在信号帧里保存“进入 handler 前”的掩码；sigreturn 恢复它，
     * 而不是恢复运行 handler 时的临时掩码（后者会把该信号永久阻塞）。 */
    u64 oldmask = t->sig_blocked;

    if (a.handler == SIG_IGN && !is_fault) return ActResult::Retry;

    if (a.handler == SIG_DFL || (is_fault && a.handler == SIG_IGN)) {
        /* 默认动作。 */
        if (is_stop_signal(sig)) {
            t->sig_stopped = true;
            /* M10.34：进入停止态即通知父（SIGCHLD + wait4 的 WIFSTOPPED
             * 待报告）——shell 的 fg/bg/jobs 依赖这个报告面。 */
            task_notify_stop(t, sig);
            while (t->sig_stopped) task_block();
            return ActResult::Retry;
        }
        if (is_ignored_by_default(sig)) return ActResult::Retry;
        t->exit_signal = (u32)sig; /* wait4 状态：WIFSIGNALED/WTERMSIG */
        task_exit_group(128 + sig); /* noreturn */
    }

    /* 用户 handler：构造 rt_sigframe。 */
    u64 sp = v->rsp;
    bool use_alt = (a.flags & SA_ONSTACK) && t->altstack_sp != 0 &&
                   (t->altstack_flags & SS_DISABLE) == 0;
    if (use_alt) sp = t->altstack_sp + t->altstack_size;

    /* Linux ABI：handler 入口 rsp 必须 16 字节对齐后再模拟 call 压返回
     * 地址（即 rsp%16==8），否则 handler 内调用链的 movaps 全部错位
     * （M10.27：曾用 &~0xF 给出 %16==0，导致 ping 的 SIGALRM handler 里
     * musl alarm() 的 movaps 崩 #GP）。 */
    const bool fpu_ok = wenkernel::arch::fpu::available();
    u64 frame_size = fpu_ok ? RF_SIZE : RF_LEGACY_SIZE;
    u64 base = ((sp - frame_size) & ~0xFULL) - 8;
    /* 带 FXSAVE 区的帧比经典帧大 512 字节；用户栈刚好贴到页边界时宁可退回
     * 不带 FPU 状态的帧，也不要因为构造失败直接 SIGSEGV 掉进程。 */
    if (!(a.handler < TASK_SIZE_MAX && base < TASK_SIZE_MAX &&
          base >= wenkernel::arch::USER_BASE &&
          wenkernel_user_range_valid(base, frame_size, true))) {
        frame_size = RF_LEGACY_SIZE;
        base = ((sp - frame_size) & ~0xFULL) - 8;
        if (!(a.handler < TASK_SIZE_MAX && base < TASK_SIZE_MAX &&
              base >= wenkernel::arch::USER_BASE &&
              wenkernel_user_range_valid(base, frame_size, true))) {
            task_exit_group(128 + SIGSEGV); /* 无法构造信号帧：强制终止 */
        }
    }
    const bool with_fpu = (frame_size == RF_SIZE);

    u32 info_code = t->sig_info_code[sig - 1];
    u32 info_pid = t->sig_info_pid[sig - 1];
    u32 info_uid = t->sig_info_uid[sig - 1];

    /* ->pretcode = restorer */
    uw64(base + RF_PRETCODE, a.restorer);
    /* ucontext 头 */
    uw64(base + RF_UC_FLAGS, 0);
    uw64(base + RF_UC_LINK, 0);
    uw64(base + RF_UC_STACK, t->altstack_sp);
    uw64(base + RF_UC_STACK + 8,
         (t->altstack_sp != 0 && (t->altstack_flags & SS_DISABLE) == 0) ? 0 : SS_DISABLE);
    uw64(base + RF_UC_STACK + 16, t->altstack_size);

    /* sigcontext */
    u64 mc = base + RF_UC_MCONTEXT;
    uw64(mc + SC_R8, v->r8);
    uw64(mc + SC_R9, v->r9);
    uw64(mc + SC_R10, v->r10);
    uw64(mc + SC_R11, v->r11);
    uw64(mc + SC_R12, v->r12);
    uw64(mc + SC_R13, v->r13);
    uw64(mc + SC_R14, v->r14);
    uw64(mc + SC_R15, v->r15);
    uw64(mc + SC_RDI, v->rdi);
    uw64(mc + SC_RSI, v->rsi);
    uw64(mc + SC_RBP, v->rbp);
    uw64(mc + SC_RBX, v->rbx);
    uw64(mc + SC_RDX, v->rdx);
    uw64(mc + SC_RAX, orig_rax); /* 原 syscall 返回值（sigreturn 恢复） */
    uw64(mc + SC_RCX, v->rcx);
    uw64(mc + SC_RSP, v->rsp);
    uw64(mc + SC_RIP, v->rip);
    uw64(mc + SC_EFLAGS, v->rflags);
    uw64(mc + SC_CS, USER_CS);
    uw64(mc + SC_ERR, 0);
    uw64(mc + SC_TRAPNO, 0);
    uw64(mc + SC_OLDMASK, oldmask);
    uw64(mc + SC_CR2, 0);
    uw64(mc + SC_FPSTATE, 0);
    for (u64 i = 0; i < 8; ++i) uw64(mc + SC_RESERVED + i * 8, 0);

    /* x87/SSE 上下文：handler 里可以自由使用浮点，rt_sigreturn 前必须能把
     * 中断点的 FPU 状态原样恢复，否则被中断的计算会读到 handler 留下的
     * 寄存器内容。live 状态此刻仍属于本任务（内核不碰 FPU）。 */
    if (with_fpu) {
        alignas(16) unsigned char fp[FPSTATE_SIZE];
        if (wenkernel::arch::fpu::save_to(fp)) {
            const u64* src = reinterpret_cast<const u64*>(fp);
            for (u64 i = 0; i < FPSTATE_SIZE / 8; ++i) {
                uw64(base + RF_FPSTATE + i * 8, src[i]);
            }
            uw64(mc + SC_FPSTATE, base + RF_FPSTATE);
        }
    }

    /* siginfo */
    u64 si = base + RF_SIGINFO;
    uw32(si + 0, (u32)sig);       /* si_signo */
    uw32(si + 4, 0);              /* si_errno */
    uw32(si + 8, info_code);      /* si_code */
    uw32(si + 12, 0);             /* pad */
    uw32(si + 16, info_pid);      /* si_pid（kill 来源） */
    uw32(si + 20, info_uid);      /* si_uid（kill 来源） */
    for (u64 off = 24; off < 128; off += 8) uw64(si + off, 0);

    /* 运行 handler 时的临时掩码：旧掩码 | 自身（除 SA_NODEFER）| handler 掩码；
     * 帧内 uc_sigmask 仍保存旧掩码，供 rt_sigreturn 恢复。 */
    u64 newmask = oldmask | a.mask;
    if (!(a.flags & SA_NODEFER)) newmask |= bit;
    newmask &= ~(KILL_BIT | STOP_BIT);
    t->sig_blocked = newmask;
    uw64(base + RF_UC_SIGMASK, oldmask);

    if (a.flags & SA_RESETHAND) t->sighand->actions[sig].handler = SIG_DFL;

    /* 进入 handler：rdi=signo, rsi=&siginfo, rdx=&ucontext。 */
    v->rdi = (u64)sig;
    v->rsi = si;
    v->rdx = base + RF_UCONTEXT;
    v->rip = a.handler;
    v->rsp = base;
    return ActResult::Delivered;
}

/* M15 batch 10: ptrace signal stop.
 *
 * A traced task hands every would-be-delivered signal to its tracer first: the
 * task parks with its register snapshot published, the tracer inspects it and
 * resumes via PTRACE_CONT with an inject signal (0 suppresses the original).
 * SIGKILL is never intercepted -- Linux keeps mandatory kills unblockable. */
int ptrace_pre_stop(Task* t, int sig, RegView* v) {
    if ((t->ptrace_flags & TASK_PTRACE_TRACED) == 0 || sig == 9) {
        return sig;
    }
    t->ptrace_regs = static_cast<void*>(v);
    t->ptrace_stop_sig = static_cast<u32>(sig);
    t->stop_signal = static_cast<u32>(sig);
    t->stop_reported = false;
    t->sig_stopped = true;
    /* The report goes to the tracer: task_notify_stop queues the SIGCHLD /
     * wait4 WIFSTOPPED event, and wait4's scan only accepts the tracer's pid
     * while ptrace_tracer is set. */
    task_notify_stop(t, sig);
    /* task_notify_stop 只唤醒父进程；PTRACE_ATTACH 的 tracer 可能不是父，
     * 它若正阻塞在 wait4 里就永远等不到这次停止。 */
    if (t->ptrace_tracer != 0) {
        Task* tracer = task_find_pid(t->ptrace_tracer);
        if (tracer != nullptr && tracer->waiting) {
            tracer->waiting = false;
            task_wake(tracer);
        }
    }
    bool killed = false;
    while (t->sig_stopped) {
        /* SIGKILL 必须能打断 ptrace 停止：Linux 里没有人能拦住致命信号，
         * 否则被跟踪任务会永久卡在这个循环里等一个不存在的 CONT。 */
        if ((t->sig_pending & sig_bit(9)) != 0) {
            t->sig_stopped = false;
            t->stop_signal = 0;
            t->stop_reported = true;
            t->ptrace_flags &= ~TASK_PTRACE_TRACED;
            t->ptrace_tracer = 0;
            killed = true;
            break;
        }
        task_block();
    }
    t->ptrace_regs = nullptr;
    if (killed) {
        /* 继续按 SIGKILL 走默认动作；不能返回 0，否则 deliver_pending 会把
         * 致命信号当成"被 tracer 抑制"清掉。 */
        t->ptrace_inject_sig = 0;
        return 9;
    }
    int inject = static_cast<int>(t->ptrace_inject_sig);
    t->ptrace_inject_sig = 0;
    t->stop_signal = 0;
    t->stop_reported = true;
    return inject;
}

bool deliver_pending(Task* t, RegView* v, u64 orig_rax) {
    bool delivered = false;
    for (;;) {
        int sig = pick_signal(t);
        if (!sig) return delivered;
        int effective = ptrace_pre_stop(t, sig, v);
        if (effective == 0) {
            /* Suppressed by the tracer: drop the pending bit and look again. */
            u64 bit = sig_bit(sig);
            t->sig_pending &= ~bit;
            t->sig_fault_pending &= ~bit;
            continue;
        }
        if (act_signal(t, effective, v, orig_rax) == ActResult::Delivered) {
            delivered = true;
        }
    }
}

} // namespace

namespace wenkernel::sched {

/* ---- 处置表池 ---- */
Sighand* sighand_alloc(void) {
    for (int i = 0; i < MAX_SIGHANDS; ++i) {
        if (!g_sighands[i].used) {
            Sighand* sh = &g_sighands[i];
            sh->used = true;
            sh->refs = 1;
            for (int s = 0; s <= TASK_NSIG; ++s) {
                sh->actions[s].handler = SIG_DFL;
                sh->actions[s].flags = 0;
                sh->actions[s].restorer = 0;
                sh->actions[s].mask = 0;
            }
            return sh;
        }
    }
    return nullptr;
}

Sighand* sighand_ref(Sighand* sh) {
    if (sh) sh->refs++;
    return sh;
}

void sighand_put(Sighand* sh) {
    if (!sh) return;
    if (--sh->refs <= 0) {
        sh->used = false;
        sh->refs = 0;
    }
}

Sighand* sighand_copy(Sighand* src) {
    Sighand* dst = sighand_alloc();
    if (!dst) return nullptr;
    if (src) {
        for (int s = 0; s <= TASK_NSIG; ++s) dst->actions[s] = src->actions[s];
    }
    return dst;
}

void signal_init_defaults(Task* t, Sighand* sh) {
    t->sighand = sh;
    t->sig_pending = 0;
    t->sig_fault_pending = 0;
    t->sig_blocked = 0;
    t->sig_woken = false;
    t->sig_stopped = false;
    for (int s = 0; s < TASK_NSIG; ++s) {
        t->sig_info_code[s] = 0;
        t->sig_info_pid[s] = 0;
        t->sig_info_uid[s] = 0;
    }
    t->altstack_sp = 0;
    t->altstack_size = 0;
    t->altstack_flags = SS_DISABLE;
}

void signal_execve_reset(Task* t) {
    if (t && t->sighand) {
        for (int s = 1; s <= TASK_NSIG; ++s) {
            UserSigAction& a = t->sighand->actions[s];
            if (a.handler != SIG_DFL && a.handler != SIG_IGN) {
                a.handler = SIG_DFL;
                a.flags = 0;
                a.restorer = 0;
                a.mask = 0;
            }
        }
    }
    if (t) {
        t->sig_pending = 0;
        t->sig_fault_pending = 0;
        t->sig_stopped = false;
    }
}

bool signal_send(Task* target, int sig, u32 code, u32 from_pid) {
    if (!target || !target->sighand || sig < 1 || sig > TASK_NSIG) return false;
    if (target->state == TaskState::Dead) return false;

    /* M36 诊断：SIGKILL 极少见（pdeathsig/cgroup.kill/kill 系统调用/ns init
     * 退出），打一行定位「journald 莫名 code=137」的来源。 */
    if (sig == SIGKILL) {
        serial_write_str("[sig] SIGKILL -> pid=");
        serial_write_dec(static_cast<unsigned long long>(target->pid));
        serial_write_str(" name=");
        serial_write_str(target->name);
        serial_write_str(" from=");
        serial_write_dec(static_cast<unsigned long long>(from_pid));
        if (from_pid != 0) {
            Task* sender = task_find_pid(static_cast<u64>(from_pid));
            if (sender != nullptr) {
                serial_write_str(" from_name=");
                serial_write_str(sender->name);
                serial_write_str(" from_parent=");
                serial_write_dec(static_cast<unsigned long long>(sender->parent_pid));
            }
        }
        serial_write_str(" code=");
        serial_write_dec(static_cast<unsigned long long>(code));
        serial_write_str("\r\n");
    }

    target->sig_pending |= sig_bit(sig);
    target->sig_info_code[sig - 1] = code;
    target->sig_info_pid[sig - 1] = from_pid;
    {
        Task* me = current();
        const bool user_src = (code == SI_USER || code == SI_TKILL);
        target->sig_info_uid[sig - 1] =
            (me && from_pid != 0 && user_src) ? me->uid : 0;
    }

    if (sig == SIGCONT) {
        if (target->sig_stopped) {
            target->sig_stopped = false;
            /* M10.34：恢复即清停止报告状态（再次停止会重新通知父），
             * 并向父投 SIGCHLD(CLD_CONTINUED)。M10.35：同时置
             * cont_pending，wait4 传 WCONTINUED 时报告 WIFCONTINUED。 */
            target->stop_signal = 0;
            target->stop_reported = false;
            target->cont_pending = true;
            task_wake(target); /* 仅 Blocked 时生效 */
            Task* p = target->parent;
            if (p != nullptr) {
                (void)signal_send(p, SIGCHLD, 6 /* CLD_CONTINUED */,
                                  static_cast<u32>(target->pid));
                if (p->waiting) {
                    p->waiting = false;
                    task_wake(p);
                }
            }
        }
    } else if (sig == SIGKILL || signal_deliverable_for_sig(target, sig)) {
        target->sig_woken = true;
        if (target->state == TaskState::Blocked) {
            if (target->futex_waiting) futex_remove_task(target);
            task_wake(target);
        }
    }
    return true;
}

void signal_fault(int sig) {
    Task* t = current();
    if (!t || sig < 1 || sig > TASK_NSIG) return;
    t->sig_fault_pending |= sig_bit(sig);
    t->sig_info_code[sig - 1] = SI_KERNEL;
    t->sig_info_pid[sig - 1] = 0;
    t->sig_info_uid[sig - 1] = 0;
}

bool signal_deliverable(const Task* t) {
    if (!t || !t->sighand) return false;
    u64 cand = (t->sig_pending & ~t->sig_blocked) |
               (t->sig_pending & (KILL_BIT | STOP_BIT)) |
               t->sig_fault_pending;
    u64 fault = t->sig_fault_pending;
    while (cand) {
        int sig = __builtin_ctzll(cand) + 1;
        u64 bit = sig_bit(sig);
        cand &= ~bit;
        if (fault & bit) return true;
        if (sig == SIGKILL || sig == SIGSTOP) return true;
        const UserSigAction& a = t->sighand->actions[sig];
        if (a.handler == SIG_IGN) continue;
        if (a.handler == SIG_DFL && is_ignored_by_default(sig)) continue;
        return true;
    }
    return false;
}

/* ---- syscall 返回路径递送 ---- */
extern "C" long long wenkernel_signal_check(void* frame, long long ret) {
    Task* t = current();
    if (!t || !t->sighand || !t->is_user) return ret;
    if (!pick_signal(t)) return ret;
    SyscallFrameMirror* f = reinterpret_cast<SyscallFrameMirror*>(frame);
    RegView v;
    load_from_syscall(f, &v);
    if (!deliver_pending(t, &v, (u64)ret)) return ret;
    store_to_syscall(f, &v);
    return 0; /* 用户态 rax=0；原返回值已存入 sigcontext */
}

bool signal_check_interrupt_frame(void* frame) {
    Task* t = current();
    if (!t || !t->sighand || !t->is_user) return false;
    if (!pick_signal(t)) return false;
    auto* f = reinterpret_cast<InterruptFrame*>(frame);
    RegView v;
    load_from_interrupt(f, &v);
    if (!deliver_pending(t, &v, v.rax)) return false;
    store_to_interrupt(f, &v);
    return true;
}

extern "C" long long wenkernel_signal_sigreturn(void* frame) {
    Task* t = current();
    if (!t || !t->sighand) return -14;
    SyscallFrameMirror* f = reinterpret_cast<SyscallFrameMirror*>(frame);
    /* handler 的 ret 已弹出 pretcode（restorer）；进入 restorer 执行 rt_sigreturn 时
     * 用户 RSP = 信号帧基址 + 8，故帧基址 = RSP - 8（与 Linux 语义一致）。 */
    if (f->rsp <= 8) return -14;
    u64 base = f->rsp - 8;
    /* 帧可能是经典帧（无 FXSAVE 区），只要求最小帧可读；FPU 区单独校验。 */
    if (base >= TASK_SIZE_MAX || base < wenkernel::arch::USER_BASE ||
        !wenkernel_user_range_valid(base, RF_LEGACY_SIZE, false)) {
        return -14;
    }
    u64 mc = base + RF_UC_MCONTEXT;
    u64 rip = ur64(mc + SC_RIP);
    u64 rsp = ur64(mc + SC_RSP);
    if (rip < wenkernel::arch::USER_BASE || rip >= wenkernel::arch::USER_MMAP_LIMIT ||
        rsp < wenkernel::arch::USER_BASE || rsp >= wenkernel::arch::USER_MMAP_LIMIT) {
        return -14;
    }
    f->r8 = ur64(mc + SC_R8);
    f->r9 = ur64(mc + SC_R9);
    f->r10 = ur64(mc + SC_R10);
    f->r11 = ur64(mc + SC_EFLAGS);
    f->r12 = ur64(mc + SC_R12);
    f->r13 = ur64(mc + SC_R13);
    f->r14 = ur64(mc + SC_R14);
    f->r15 = ur64(mc + SC_R15);
    f->rdi = ur64(mc + SC_RDI);
    f->rsi = ur64(mc + SC_RSI);
    f->rbp = ur64(mc + SC_RBP);
    f->rbx = ur64(mc + SC_RBX);
    f->rdx = ur64(mc + SC_RDX);
    f->rax = ur64(mc + SC_RAX);
    f->rcx = rip;
    f->rsp = rsp;
    t->sig_blocked = ur64(base + RF_UC_SIGMASK) & ~(KILL_BIT | STOP_BIT);

    /* 恢复中断点的 FPU 状态。指针由内核在 setup_frame 里写入，但用户可改写，
     * 因此必须重新做 16 字节对齐 + 用户可读校验（与 Linux 的 access_ok 等价）。 */
    const u64 fpa = ur64(mc + SC_FPSTATE);
    if (fpa != 0 && (fpa & 15ULL) == 0 && fpa < TASK_SIZE_MAX &&
        fpa >= wenkernel::arch::USER_BASE &&
        wenkernel_user_range_valid(fpa, FPSTATE_SIZE, false)) {
        alignas(16) unsigned char fp[FPSTATE_SIZE];
        u64* dst = reinterpret_cast<u64*>(fp);
        for (u64 i = 0; i < FPSTATE_SIZE / 8; ++i) dst[i] = ur64(fpa + i * 8);
        (void)wenkernel::arch::fpu::restore_from(fp);
    }
    return (long long)f->rax;
}

/* ---- C 桥（rust/wenkernel-sys 调用） ---- */
extern "C" long long wenkernel_signal_action(long long sig, const void* act, void* oldact) {
    Task* t = current();
    if (!t || !t->sighand) return -3; /* -ESRCH */
    if (sig < 1 || sig > TASK_NSIG || sig == 32 || sig == 33) return -22;
    if (sig == SIGKILL || sig == SIGSTOP) return -22;

    UserSigAction* tab = &t->sighand->actions[sig];
    if (oldact) {
        u64* o = reinterpret_cast<u64*>(oldact);
        UserSigAction cur = *tab;
        if (cur.handler == SIG_DFL || cur.handler == SIG_IGN) {
            o[1] = 0; /* flags */
            o[2] = 0; /* restorer */
            o[3] = cur.mask;
        } else {
            o[1] = cur.flags;
            o[2] = cur.restorer;
            o[3] = cur.mask;
        }
        o[0] = cur.handler;
    }
    if (act) {
        const u64* a = reinterpret_cast<const u64*>(act);
        constexpr u64 KNOWN_FLAGS = SA_NOCLDSTOP | SA_NOCLDWAIT | SA_SIGINFO | SA_ONSTACK |
                                    SA_RESTART | SA_NODEFER | SA_RESETHAND | SA_RESTORER;
        UserSigAction na;
        na.handler = a[0];
        na.flags = a[1] & KNOWN_FLAGS;
        na.restorer = a[2];
        na.mask = a[3] & ~((u64)KILL_BIT | STOP_BIT);
        *tab = na;
    }
    return 0;
}

extern "C" long long wenkernel_signal_procmask(long long how, const unsigned long long* set,
                                           unsigned long long* oldset) {
    Task* t = current();
    if (!t || !t->sighand) return -3;
    if (oldset) *oldset = t->sig_blocked; /* set 指针由 Rust 侧预检；oldset 总是可写 */
    u64 newblocked = t->sig_blocked;
    if (set) {
        u64 m = *set;
        if (how == SIG_BLOCK) newblocked |= m;
        else if (how == SIG_UNBLOCK) newblocked &= ~m;
        else if (how == SIG_SETMASK) newblocked = m;
        else return -22;
        newblocked &= ~(KILL_BIT | STOP_BIT);
        t->sig_blocked = newblocked;
    }
    return 0;
}

extern "C" unsigned long long wenkernel_signal_mask_set(unsigned long long mask) {
    Task* t = current();
    if (!t || !t->sighand) return 0;
    u64 old = t->sig_blocked;
    t->sig_blocked = mask & ~(KILL_BIT | STOP_BIT);
    return old;
}

extern "C" void wenkernel_signal_mask_restore(unsigned long long oldmask) {
    Task* t = current();
    if (t && t->sighand) t->sig_blocked = oldmask & ~(KILL_BIT | STOP_BIT);
}

extern "C" long long wenkernel_signal_kill(long long pid, long long sig) {
    if (sig < 0 || sig > TASK_NSIG) return -22;
    Task* me = current();
    if (pid > 0) {
        Task* t = task_find_tgid((u64)pid);
        if (!t) return -3;
        /* Linux：发送者 euid/uid 必须与目标 uid/euid 匹配，或持有 CAP_KILL；
         * 否则 -EPERM。sig==0 也要做权限检查（只跳过投递）。 */
        if (!task_may_signal(t)) return -1;
        if (sig == 0) return 0; /* 存在性检查 */
        return signal_send(t, (int)sig, SI_USER, me ? (u32)me->pid : 0) ? 0 : -3;
    }
    /* M10.33：kill(0)（调用者进程组）、kill(-pgid)（指定进程组）、
     * kill(-1)（除 PID 1 外全部用户进程）。任务池迭代与投递在 task.cpp
     * 的 task_signal_pgrp/task_signal_all_user；命中 0 个返回 -ESRCH
     * （sig == 0 时仅做组存在性检查，同样按命中数判定）。 */
    if (!me) return -3;
    u64 hit = 0;
    u64 denied = 0;
    if (pid == 0) {
        hit = task_signal_pgrp(me->pgid, (int)sig, (u32)me->pid, &denied);
    } else if (pid == -1) {
        hit = task_signal_all_user((int)sig, (u32)me->pid, &denied);
    } else {
        hit = task_signal_pgrp((u64)(-pid), (int)sig, (u32)me->pid, &denied);
    }
    if (hit > 0) return 0;
    return denied > 0 ? -1 : -3;
}

extern "C" long long wenkernel_signal_tkill(long long tid, long long sig) {
    if (sig < 0 || sig > TASK_NSIG) return -22;
    if (tid <= 0) return -22;
    Task* t = task_find_pid((u64)tid);
    if (!t) return -3;
    if (!task_may_signal(t)) return -1;
    if (sig == 0) return 0;
    Task* me = current();
    return signal_send(t, (int)sig, SI_TKILL, me ? (u32)me->pid : 0) ? 0 : -3;
}

extern "C" long long wenkernel_signal_tgkill(long long tgid, long long tid, long long sig) {
    if (sig < 0 || sig > TASK_NSIG) return -22;
    if (tgid <= 0 || tid <= 0) return -22;
    Task* t = task_find_pid((u64)tid);
    if (!t) return -3;
    Task* leader = task_group_leader(t);
    if (!leader || (long long)leader->pid != tgid) return -3;
    if (!task_may_signal(t)) return -1;
    if (sig == 0) return 0;
    Task* me = current();
    return signal_send(t, (int)sig, SI_TKILL, me ? (u32)me->pid : 0) ? 0 : -3;
}

extern "C" unsigned long long wenkernel_signal_pending(void) {
    Task* t = current();
    if (!t) return 0;
    /* Linux rt_sigpending 返回“已产生但被阻塞、尚不能递送”的信号，
     * 即 pending & blocked；未屏蔽的信号会在返回用户态前递送。 */
    return (t->sig_pending | t->sig_fault_pending) & t->sig_blocked;
}

extern "C" long long wenkernel_signal_take(unsigned long long set) {
    Task* t = current();
    if (!t) return -3;
    return take_from(t, set);
}

extern "C" long long wenkernel_signal_altstack(const void* ss, void* old_ss) {
    Task* t = current();
    if (!t || !t->sighand) return -3;
    if (old_ss) {
        u64* o = reinterpret_cast<u64*>(old_ss);
        o[0] = t->altstack_sp;
        *reinterpret_cast<u32*>(&o[1]) = (t->altstack_sp != 0) ? 0 : SS_DISABLE;
        *reinterpret_cast<u32*>(reinterpret_cast<u8*>(&o[1]) + 4) = 0;
        o[2] = t->altstack_size;
    }
    if (ss) {
        const u64* s = reinterpret_cast<const u64*>(ss);
        u32 flags = *reinterpret_cast<const u32*>(reinterpret_cast<const u8*>(&s[1]));
        u64 size = s[2];
        if (flags & ~SS_DISABLE) return -22;
        if (flags & SS_DISABLE) {
            t->altstack_sp = 0;
            t->altstack_size = 0;
            t->altstack_flags = SS_DISABLE;
        } else {
            if (size < MINSIGSTKSZ) return -12; /* -ENOMEM */
            t->altstack_sp = s[0];
            t->altstack_size = size;
            t->altstack_flags = 0;
        }
    }
    return 0;
}

extern "C" long long wenkernel_signal_wait_interruptible(void) {
    Task* t = current();
    if (!t) return -3;
    irq_disable();
    while (!signal_deliverable(t)) {
        t->sig_woken = false;
        t->state = TaskState::Blocked;
        schedule();
        irq_disable();
    }
    t->sig_woken = false;
    irq_enable();
    return 0;
}

extern "C" long long wenkernel_signal_deliverable(void) {
    return signal_deliverable(current()) ? 1 : 0;
}

/* ---- M15 batch 10：ptrace 寄存器访问 ---- */

/* Linux x86_64 `struct user_regs_struct` 的 27 项顺序，GDB/strace 按字段索引
 * 读这块内存。我们填得出大部分通用寄存器；orig_rax 没有通路（置 0），
 * fs_base/gs_base 与 ds/es/fs/gs 也没有记账（置 0），这些是已记录的偏差。 */
constexpr unsigned long long kUserRegsCount = 27;

extern "C" long wenkernel_ptrace_get_regs(long long pid, unsigned long long* out,
                                      unsigned long long cap) {
    Task* t = task_find_pid((u64)pid);
    if (!t) return -3; /* -ESRCH */
    if ((t->ptrace_flags & TASK_PTRACE_TRACED) == 0 || t->ptrace_regs == nullptr) {
        return -3; /* 未停在某个 ptrace 停止点，没有可读快照 */
    }
    if (out == nullptr || cap < kUserRegsCount) return -22;
    const RegView* v = static_cast<const RegView*>(t->ptrace_regs);
    out[0] = v->r15;  out[1] = v->r14;  out[2] = v->r13;  out[3] = v->r12;
    out[4] = v->rbp;  out[5] = v->rbx;  out[6] = v->r11;  out[7] = v->r10;
    out[8] = v->r9;   out[9] = v->r8;   out[10] = v->rax; out[11] = v->rcx;
    out[12] = v->rdx; out[13] = v->rsi; out[14] = v->rdi;
    out[15] = 0; /* orig_rax */
    out[16] = v->rip; out[17] = v->cs;  out[18] = v->rflags; out[19] = v->rsp;
    out[20] = 0x2b; /* ss */
    out[21] = 0; out[22] = 0; /* fs_base, gs_base */
    out[23] = 0; out[24] = 0; out[25] = 0; out[26] = 0; /* ds, es, fs, gs */
    return 0;
}

extern "C" long wenkernel_ptrace_set_regs(long long pid, const unsigned long long* in,
                                      unsigned long long cap) {
    Task* t = task_find_pid((u64)pid);
    if (!t) return -3;
    if ((t->ptrace_flags & TASK_PTRACE_TRACED) == 0 || t->ptrace_regs == nullptr) {
        return -3;
    }
    if (in == nullptr || cap < kUserRegsCount) return -22;
    RegView* v = static_cast<RegView*>(t->ptrace_regs);
    v->r15 = in[0];  v->r14 = in[1];  v->r13 = in[2];  v->r12 = in[3];
    v->rbp = in[4];  v->rbx = in[5];  v->r11 = in[6];  v->r10 = in[7];
    v->r9 = in[8];   v->r8 = in[9];   v->rax = in[10]; v->rcx = in[11];
    v->rdx = in[12]; v->rsi = in[13]; v->rdi = in[14];
    v->rip = in[16]; v->cs = in[17] ? in[17] : v->cs;
    v->rflags = in[18]; v->rsp = in[19];
    return 0;
}

/* ---- 内核自测 ---- */
#if WENKERNEL_SELFTEST
bool signal_selftest(void) {
    /* 1) 处置表池：分配/引用/复制独立性/释放。 */
    Sighand* sh = sighand_alloc();
    if (!sh) {
        serial_write_str("[signal] selftest: sighand_alloc FAIL\r\n");
        return false;
    }
    Sighand* sh2 = sighand_copy(sh);
    if (!sh2) {
        serial_write_str("[signal] selftest: sighand_copy FAIL\r\n");
        return false;
    }
    sh2->actions[SIGUSR1].handler = 0xDEADBEEF;
    if (sh->actions[SIGUSR1].handler != SIG_DFL) {
        serial_write_str("[signal] selftest: copy independence FAIL\r\n");
        return false;
    }
    sighand_put(sh2);
    sighand_put(sh);

    /* 2) 掩码/待决/取走逻辑（用栈上假任务）。 */
    static Task t;
    for (u64 i = 0; i < sizeof(Task); ++i) reinterpret_cast<u8*>(&t)[i] = 0;
    t.sighand = sighand_alloc();
    if (!t.sighand) {
        serial_write_str("[signal] selftest: sighand_alloc(2) FAIL\r\n");
        return false;
    }
    signal_init_defaults(&t, t.sighand);

    if (signal_deliverable(&t)) {
        serial_write_str("[signal] selftest: empty not deliverable FAIL\r\n");
        sighand_put(t.sighand);
        return false;
    }
    signal_send(&t, SIGUSR1, SI_USER, 1);
    if (!signal_deliverable(&t)) {
        serial_write_str("[signal] selftest: USR1 deliverable FAIL\r\n");
        sighand_put(t.sighand);
        return false;
    }
    /* 掩码后不可递送 */
    t.sig_blocked = sig_bit(SIGUSR1);
    if (signal_deliverable(&t)) {
        serial_write_str("[signal] selftest: blocked not deliverable FAIL\r\n");
        sighand_put(t.sighand);
        return false;
    }
    /* SIGKILL 不受掩码影响、不可捕获 */
    t.sig_blocked = ~0ULL;
    signal_send(&t, SIGKILL, SI_USER, 1);
    if (!signal_deliverable(&t)) {
        serial_write_str("[signal] selftest: KILL unmaskable FAIL\r\n");
        sighand_put(t.sighand);
        return false;
    }
    if (take_from(&t, KILL_BIT) != SIGKILL) {
        serial_write_str("[signal] selftest: take KILL FAIL\r\n");
        sighand_put(t.sighand);
        return false;
    }
    if (take_from(&t, sig_bit(SIGUSR2)) != -11) {
        serial_write_str("[signal] selftest: take empty FAIL\r\n");
        sighand_put(t.sighand);
        return false;
    }
    /* 忽略信号不计入 deliverable */
    t.sig_blocked = 0;
    t.sig_pending = 0;
    t.sighand->actions[SIGWINCH].handler = SIG_IGN;
    signal_send(&t, SIGWINCH, SI_USER, 1);
    if (signal_deliverable(&t)) {
        serial_write_str("[signal] selftest: ignored deliverable FAIL\r\n");
        sighand_put(t.sighand);
        return false;
    }
    sighand_put(t.sighand);
    t.sighand = nullptr;
    return true;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::sched

/* 供内核 C 侧（kmain）直接调用的别名。 */
#if WENKERNEL_SELFTEST
extern "C" bool signal_selftest(void) { return wenkernel::sched::signal_selftest(); }
#endif /* WENKERNEL_SELFTEST */


