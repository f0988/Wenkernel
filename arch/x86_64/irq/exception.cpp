/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "arch/x86_64/apic/lapic.h"
#include "arch/x86_64/cpu/cpu.h"
#include "arch/x86_64/irq/interrupt.h"
#include "arch/x86_64/irq/msi.h"
#include "arch/x86_64/irq/irq.h"
#include "arch/x86_64/irq/pic.h"
#include "arch/x86_64/mm/pagetable.h"
#include "arch/x86_64/mm/uspace.h"
#include "kernel/lib/backtrace.h"
#include "kernel/mm/swap.h"
#include "kernel/mm/userfaultfd.h"
#include "kernel/lib/panic.h"
#include "kernel/sched/acct.h"
#include "kernel/sched/futex.h"
#include "kernel/sched/sched.h"
#include "kernel/sched/signal.h"
#include "kernel/time/postimer.h"
#include "kernel/time/timer.h"
#include <stdint.h>

extern "C" {
void serial_write_str(const char* s);
void serial_puts_line(const char* s);
void serial_write_hex(unsigned long long value);
void serial_write_dec(unsigned long long value);
void wenkernel_time_account_tick(int is_user, int is_idle);
/* M36 诊断（rust/wenkernel-sys/src/syscall.rs）：用户 syscall trace 开关与快照打印。 */
unsigned long long wenkernel_usys_trace_active(void);
void wenkernel_usys_diag_print(unsigned long long cs, unsigned long long rip,
                               unsigned long long rsp, unsigned long long rax);
extern unsigned long long pf_probe_fault;
extern unsigned long long pf_probe_resume;

/* Fault-fixup ranges for the two bounded user-copy assembly routines. */
extern unsigned char wenkernel_copy_from_user_fault_begin[];
extern unsigned char wenkernel_copy_from_user_fault_end[];
extern unsigned char wenkernel_copy_from_user_fault_fixup[];
extern unsigned char wenkernel_copy_to_user_fault_begin[];
extern unsigned char wenkernel_copy_to_user_fault_end[];
extern unsigned char wenkernel_copy_to_user_fault_fixup[];
}

namespace {

const char* const kExceptionNames[32] = {
    "divide error (#DE)",        "debug (#DB)",             "non-maskable interrupt (#NMI)", "breakpoint (#BP)",
    "overflow (#OF)",            "bound range (#BR)",       "invalid opcode (#UD)",          "device not available (#NM)",
    "double fault (#DF)",        "coprocessor segment overrun", "invalid TSS (#TS)",         "segment not present (#NP)",
    "stack-segment fault (#SS)", "general protection (#GP)", "page fault (#PF)",              "reserved",
    "x87 floating-point (#MF)",  "alignment check (#AC)",   "machine check (#MC)",           "SIMD floating-point (#XM)",
    "virtualization (#VE)",      "control protection (#CP)", "reserved",                     "reserved",
    "reserved",                  "reserved",                "reserved",                      "reserved",
    "hypervisor (#HV)",          "VMM communication (#VC)", "security (#SX)",                "reserved",
};

void dump_frame(InterruptFrame* f) {
    serial_write_str("  vector=");
    serial_write_dec(f->vector);
    serial_write_str(" error=");
    serial_write_hex(f->error);
    serial_write_str("\r\n  rip=");
    serial_write_hex(f->rip);
    serial_write_str(" cs=");
    serial_write_hex(f->cs);
    serial_write_str(" rflags=");
    serial_write_hex(f->rflags);
    serial_write_str(" rbp=");
    serial_write_hex(f->rbp);
    serial_write_str("\r\n");
}

/* M36 诊断：进入用户态后约每 2 秒打印一次被中断现场 + 最近一次 syscall，
 * 最多 30 次（覆盖 60 秒）。cs=0x23 表示 CPU 在用户态（rip 不变即用户态
 * 自旋）；内核段表示卡在内核路径；若完全没有 [diag] 输出则说明关中断卡死
 * 或时钟停了。 */
void diag_tick_watchdog(InterruptFrame* f) {
    static unsigned long long s_next_tick = 0;
    static unsigned s_printed = 0;
    /* 降低日志噪声：每 10 秒一次、最多 6 次（覆盖前 60 秒），避免长启动把
     * 串口日志刷爆。需要更密时改这两个常量。 */
    if (s_printed >= 6 || !wenkernel_usys_trace_active()) {
        return;
    }
    const unsigned long long hz = wenkernel::time::timer_frequency();
    if (hz == 0) {
        return;
    }
    const unsigned long long now = wenkernel::time::timer_ticks();
    const unsigned long long period = hz * 10;
    if (s_next_tick == 0) {
        s_next_tick = now + period;
    }
    if (now < s_next_tick) {
        return;
    }
    s_next_tick = now + period;
    ++s_printed;
    wenkernel_usys_diag_print(f->cs, f->rip, f->rsp, f->rax);
}

/* 用户程序自身致因的同步异常：转为信号（Linux 语义）递送；无 handler 时
 * 在递送路径按默认动作终止（退出码 128+signo），而不是拖垮整个内核。
 * #DF/#NMI/#MC/#VE/#VC 等表示内核或硬件状态损坏，不在其列，仍走 panic。 */
bool user_terminable(unsigned vector) {
    switch (vector) {
        case 0:  /* #DE 除零 */
        case 4:  /* #OF 溢出 */
        case 5:  /* #BR 越界 */
        case 6:  /* #UD 非法指令 */
        case 7:  /* #NM 设备不可用 */
        case 13: /* #GP 通用保护 */
        case 14: /* #PF 页错误 */
        case 16: /* #MF x87 浮点 */
        case 17: /* #AC 对齐检查 */
        case 19: /* #XM SIMD 浮点 */
        case 21: /* #CP 控制保护 */
            return true;
        default:
            return false;
    }
}

/* CPU 异常 -> Linux 信号映射（仅对 user_terminable 的向量调用）。 */
int exception_signal(unsigned vector) {
    switch (vector) {
        case 0:              /* #DE */
        case 16:             /* #MF */
        case 19:             /* #XM */
            return wenkernel::sched::SIGFPE;
        case 6:              /* #UD */
            return wenkernel::sched::SIGILL;
        case 17:             /* #AC */
            return wenkernel::sched::SIGBUS;
        case 4:              /* #OF */
        case 5:              /* #BR */
        case 7:              /* #NM */
        case 13:             /* #GP */
        case 14:             /* #PF */
        case 21:             /* #CP */
        default:
            return wenkernel::sched::SIGSEGV;
    }
}

/* 诊断（M16 补丁三）：把 CR2 命中地址的四级页表项原样打出来。
 * error=0x7（protection,write,user）只说明「页在但被拒写」——成因可能是
 * 叶子丢了 WRITE 位、叶子丢了 U/S 位，也可能是某个中间级 U/S=0；
 * 只有四级原值能区分，故一次性全打（本函数只在用户态致命缺页时调用）。 */
void dump_pte_chain(uint64_t va) {
    static const unsigned kShifts[4] = {39, 30, 21, 12};
    uint64_t entries[4] = {0, 0, 0, 0};
    uint64_t table = wenkernel::arch::pagetable_current_root();
    for (unsigned lvl = 0; lvl < 4 && table != 0; ++lvl) {
        const uint64_t* tbl =
            reinterpret_cast<const uint64_t*>(wenkernel::arch::direct_map(table));
        entries[lvl] = tbl[(va >> kShifts[lvl]) & 0x1FFULL];
        if ((entries[lvl] & wenkernel::arch::PTE_PRESENT) == 0) {
            break;
        }
        if (lvl < 3) {
            if ((entries[lvl] & wenkernel::arch::PTE_HUGE) != 0) {
                break; /* 大页叶子：不再下钻 */
            }
            table = entries[lvl] & 0x000FFFFFFFFFF000ULL;
        }
    }
    serial_write_str("[exc] cr2 tables: pml4=");
    serial_write_hex(entries[0]);
    serial_write_str(" pdpt=");
    serial_write_hex(entries[1]);
    serial_write_str(" pd=");
    serial_write_hex(entries[2]);
    serial_write_str(" leaf=");
    serial_write_hex(entries[3]);
    const uint64_t leaf = entries[3];
    serial_write_str((leaf & wenkernel::arch::PTE_PRESENT) ? " (present" : " (absent");
    if ((leaf & wenkernel::arch::PTE_WRITE) != 0) serial_write_str(",w");
    if ((leaf & wenkernel::arch::PTE_USER) != 0) serial_write_str(",user");
    if ((leaf & wenkernel::arch::PTE_COW) != 0) serial_write_str(",cow");
    if ((leaf & wenkernel::arch::PTE_LOCKED) != 0) serial_write_str(",locked");
    if ((leaf & wenkernel::arch::PTE_NX) != 0) serial_write_str(",nx");
    serial_write_str(")\r\n");
}

void handle_page_fault(InterruptFrame* f) {
    unsigned long long cr2;
    __asm__ volatile("mov %%cr2, %0" : "=r"(cr2));

    /* M19: account user page faults (minor by default; the swap-in path
     * below reclassifies the same fault as major). */
    if ((f->cs & 3) == 3) {
        wenkernel::sched::acct_note_fault(false);
    }

    /* M10.17：#PF 是常规事件（用户栈按需增长、copy fixup 恢复都从这里
     * 经过），诊断打印只保留在所有恢复路径失败后的兜底段，避免每次正常
     * 缺页都刷一行 [exc]。 */
    /*
     * A user-copy instruction may fault after preflight (e.g. a concurrent
     * munmap/mprotect). Recover only faults whose CR2 address is in the user
     * VA window and whose RIP is inside one of the dedicated REP MOVSB
     * instructions. The assembly fixup returns EFAULT to the syscall caller.
     */
    const uint64_t rip = f->rip;
    /* M18：用户态 userfaultfd 接管。必须排在 COW 之前——WP 注册的页同时可能
     * 是 COW 页，用户态要按「写保护缺页」看到它（Linux 同序）。只在 ring3
     * 故障时进入，因此 ring0 的 copy_to_user 不受影响。 */
    if ((f->cs & 3) == 3 && wenkernel::mm::userfaultfd_handle_fault(cr2, f->error)) {
        return;
    }
    /* M13.1：COW 破共享必须排在 copy-fixup 之前。fork 出来的父子共享页是
     * 只读的（去 WRITE + PTE_COW），ring0 的 copy_to_user（REP MOVSB）写它们
     * 也会 #PF：若先走下面的 fixup 匹配，一次合法的 COW 写就被错判成 EFAULT。
     * 这里不判 (cs & 3)——内核态写用户 COW 页同样必须能破共享。 */
    if ((f->error & 0x3) == 0x3 && (f->error & 0x8) == 0 && (f->error & 0x10) == 0 &&
        wenkernel::arch::uspace_cow_fault(cr2)) {
        return;
    }
    const uint64_t from_begin = reinterpret_cast<uint64_t>(wenkernel_copy_from_user_fault_begin);
    const uint64_t from_end = reinterpret_cast<uint64_t>(wenkernel_copy_from_user_fault_end);
    const uint64_t to_begin = reinterpret_cast<uint64_t>(wenkernel_copy_to_user_fault_begin);
    const uint64_t to_end = reinterpret_cast<uint64_t>(wenkernel_copy_to_user_fault_end);
    /*
     * REP MOVSB updates RSI/RDI to the exact byte being accessed before the
     * fault is delivered. Match CR2 to the user-side operand so a fault in a
     * trusted kernel buffer is not silently converted into EFAULT.
     */
    if (cr2 >= wenkernel::arch::USER_BASE && cr2 < wenkernel::arch::USER_MMAP_LIMIT) {
        /*
         * Match not only the instruction and user operand, but also the
         * hardware-reported access type. A copy-from-user fault must be a
         * read fault; a copy-to-user fault must be a write fault. Do not
         * turn unrelated faults (e.g. reserved-bit or instruction-fetch
         * faults) into a successful recovery path.
         */
        const bool reserved_bit_fault = (f->error & 0x8) != 0;
        const bool instruction_fetch_fault = (f->error & 0x10) != 0;
        if (!reserved_bit_fault && !instruction_fetch_fault &&
            rip >= from_begin && rip < from_end &&
            cr2 == f->rsi && (f->error & 0x2) == 0) {
            f->rip = reinterpret_cast<uint64_t>(wenkernel_copy_from_user_fault_fixup);
            return;
        }
        if (!reserved_bit_fault && !instruction_fetch_fault &&
            rip >= to_begin && rip < to_end &&
            cr2 == f->rdi && (f->error & 0x2) != 0) {
            f->rip = reinterpret_cast<uint64_t>(wenkernel_copy_to_user_fault_fixup);
            return;
        }
    }

    if (pf_probe_fault != 0 && f->rip == pf_probe_fault) {
        serial_puts_line("[exc] recoverable page fault: skipping faulty instruction");
        f->rip = pf_probe_resume;
        return;
    }

    /* M11.4：swap 项缺页。必须在栈增长之前尝试——map_pages 的
     * pagetable_get 预检对 present=0 一律返回 false，换出的栈页若先走
     * 栈增长会被静默零映射，数据直接丢失。 */
    if ((f->error & 0x1) == 0 && (f->error & 0x8) == 0 &&
        wenkernel::mm::swap_try_page_in(cr2)) {
        if ((f->cs & 3) == 3) {
            wenkernel::sched::acct_note_fault(true);
        }
        return;
    }

    /* M10.11：用户栈按需增长属于常规事件，必须在诊断打印之前尝试，
     * 否则每次正常栈扩展都会刷一段 [exc]（grow 成功后原本会静默返回）。 */
    if ((f->cs & 3) == 3 &&
        (f->error & 0x1) == 0 && wenkernel::arch::uspace_stack_grow(cr2, f->rsp)) {
        return;
    }

    dump_frame(f);
    serial_write_str("[exc] PAGE FAULT at ");
    serial_write_hex(cr2);
    serial_write_str("  error=");
    serial_write_hex(f->error);
    serial_write_str(" (");
    serial_write_str((f->error & 0x1) ? "protection" : "not-present");
    serial_write_str((f->error & 0x2) ? ",write" : ",read");
    serial_write_str((f->error & 0x4) ? ",user" : ",kernel");
    if (f->error & 0x8)  serial_write_str(",reserved");
    if (f->error & 0x10) serial_write_str(",instr");
    serial_write_str(")\r\n");
    if ((f->cs & 3) == 3) {
        dump_pte_chain(cr2);
        serial_puts_line("[exc] fault originated in user mode (ring3) -> SIGSEGV");
        wenkernel::sched::signal_fault(wenkernel::sched::SIGSEGV);
        return; /* 由中断返回路径统一递送（handler 或默认终止） */
    }
    /* panic 现场会使用中断帧里的精确寄存器，并打印完整回溯。 */
    panic_set_frame(f);
    kernel_panic_msg("unhandled page fault");
}

} // namespace

extern "C" void interrupt_dispatch(InterruptFrame* f) {
    bool deliver = true;

    if (f->vector == wenkernel::arch::LAPIC_TIMER_VECTOR) {
        /* M11.1：SMP——全局时间（滴答计数、futex 超时、itimer）只由 CPU0
         * 推进；每颗 CPU 的 LAPIC 定时器都驱动本 CPU 的 sched_tick。 */
        const bool bsp = (wenkernel::arch::cpu_index() == 0);
        const bool from_user = (f->cs & 3) == 3;
        const bool from_idle =
            wenkernel::arch::this_cpu()->current == wenkernel::arch::this_cpu()->idle;
        if (bsp) {
            wenkernel::time::timer_on_tick();
            diag_tick_watchdog(f);
            wenkernel_time_account_tick(from_user ? 1 : 0, from_idle ? 1 : 0);
        }
        wenkernel::arch::lapic_eoi();
        wenkernel::sched::sched_tick();
        bool woke = false;
        if (bsp) {
            /* M8.7：futex 超时唤醒也要求立即重调度（idle hlt 时尤其关键）。
             * M10.26：ITIMER_REAL 到期（SIGALRM）同样要求重调度。 */
            woke = wenkernel::sched::futex_timeout_tick();
            woke = wenkernel::sched::itimer_tick() || woke;
            /* M15 第六批：POSIX per-process 定时器到期也要立刻重调度。 */
            woke = wenkernel::time::posix_timer_tick() || woke;
        }
        /* M11.1 修正：idle 运行中（kmain 的 drain 循环在 hlt 里等自测线程
         * 退出）也必须每 tick 走一次 schedule()——sched_tick 对 idle 直接
         * return，从不置 need_resched；否则线程创建后入就绪队列却无人
         * 挑选，drain 循环永久 hlt（空队列时 pick_next 返 idle，next==prev
         * 短路返回，代价可忽略）。同理覆盖「ISR 唤醒任务后单核 idle 永不
         * 重调度」的同类死角（多核靠 resched IPI 分支）。 */
        const bool idle_now =
            wenkernel::arch::this_cpu()->current == wenkernel::arch::this_cpu()->idle;
        if (woke || wenkernel::sched::sched_need_resched() || idle_now) {
            wenkernel::sched::schedule();
        }
    } else if (f->vector == wenkernel::arch::LAPIC_RESCHED_VECTOR) {
        /* M11.1：跨 CPU 唤醒 IPI（其他 CPU 的 task_wake 投递）。只需 EOI
         * 并立即重调度：新就绪任务可能比当前任务更值得跑。 */
        wenkernel::arch::lapic_eoi();
        if (wenkernel::arch::this_cpu()->current ==
                wenkernel::arch::this_cpu()->idle) {
            /* idle 在 hlt 里睡着：置标志后 schedule() 会回到同一 idle
             * 但先经过 pick_next，把新任务挑起来。 */
            wenkernel::arch::this_cpu()->need_resched = 1;
        }
        wenkernel::sched::schedule();
    } else if (f->vector == wenkernel::arch::LAPIC_SPURIOUS_VECTOR) {
        deliver = false; /* LAPIC 伪中断：不发 EOI */
    } else if (f->vector >= 32 &&
               f->vector < 32 + wenkernel::arch::IRQ_MAX_GSI) {
        uint8_t irq = (uint8_t)(f->vector - 32);
        if (wenkernel::arch::irq_owns(irq)) {
            /* M9.2：已注册的 GSI 由 IRQ 核心统一 EOI。 */
            wenkernel::arch::irq_dispatch(irq);
        } else if (irq < 16) {
            if (wenkernel::arch::pic_is_spurious(irq)) {
                deliver = false; /* 伪中断：不发 EOI */
            } else {
                bool woke = false;
                if (irq == 0) {
                    wenkernel::time::timer_on_tick();
                    diag_tick_watchdog(f);
                    wenkernel::sched::sched_tick();
                    woke = wenkernel::sched::futex_timeout_tick();
                    woke = wenkernel::sched::itimer_tick() || woke;
                    /* M15 第六批：POSIX per-process 定时器到期也要立刻重调度。 */
                    woke = wenkernel::time::posix_timer_tick() || woke;
                }
                wenkernel::arch::pic_eoi(irq);
                /* M11.1 修正：与 LAPIC 定时器路径一致——idle 也每 tick
                 * 重查就绪队列（sched_tick 对 idle 不置 need_resched）。 */
                const bool idle_now =
                    wenkernel::arch::this_cpu()->current ==
                    wenkernel::arch::this_cpu()->idle;
                if (irq == 0 &&
                    (woke || wenkernel::sched::sched_need_resched() || idle_now)) {
                    wenkernel::sched::schedule();
                }
            }
        } else {
            /* GSI 16..23 没有对应 handler：记录并返回，不 panic。 */
            wenkernel::arch::irq_note_spurious(irq);
            wenkernel::arch::lapic_eoi();
            serial_write_str("[irq] spurious interrupt vector ");
            serial_write_dec(f->vector);
            serial_write_str("\r\n");
            deliver = false;
        }
    } else if (f->vector >= wenkernel::arch::MSI_VECTOR_BASE &&
               f->vector <
                   wenkernel::arch::MSI_VECTOR_BASE +
                   wenkernel::arch::MSI_VECTOR_COUNT) {
        /* M9.14：MSI/MSI-X 消息中断（边沿投递，只需 LAPIC EOI）。
         * 等待方是当前任务（irqwait 的 sti;hlt 被本次中断直接唤醒），
         * 与 GSI 路径一致不主动 schedule()。 */
        wenkernel::arch::msi_dispatch(f->vector);
        wenkernel::arch::lapic_eoi();
    } else {
        switch (f->vector) {
            case 3: /* #BP：可恢复，直接返回 */
                serial_puts_line("[exc] breakpoint (#BP) -> continuing");
                break;
            case 14: /* #PF */
                handle_page_fault(f);
                break;
            default:
                if (f->vector < 32) {
                    serial_write_str("[exc] UNHANDLED exception: ");
                    serial_write_str(kExceptionNames[f->vector]);
                    serial_write_str("\r\n");
                    dump_frame(f);
                    if ((f->cs & 3) == 3 && user_terminable(f->vector)) {
                        serial_puts_line("[exc] fatal user-mode exception -> signal");
                        wenkernel::sched::signal_fault(exception_signal(f->vector));
                        break; /* 由尾部统一递送（handler 或默认终止） */
                    }
                    panic_set_frame(f);
                    kernel_panic_msg("unhandled CPU exception");
                }
                serial_write_str("[irq] unexpected interrupt vector ");
                serial_write_dec(f->vector);
                serial_write_str("\r\n");
                break;
        }
    }

    /* M8.8：返回用户态前递送待决信号（仅 ring3 帧）。 */
    if (deliver && (f->cs & 3) == 3) {
        wenkernel::sched::signal_check_interrupt_frame(f);
    }
}

