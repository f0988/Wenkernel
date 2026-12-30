/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kernel/lib/panic.h"

#include "arch/x86_64/apic/lapic.h"
#include "arch/x86_64/irq/interrupt.h"
#include "kernel/lib/backtrace.h"
#include "kernel/lib/klog.h"
#include "kernel/sched/task.h"
#include "kernel/time/timer.h"

#include <stdarg.h>
#include <stdint.h>

extern "C" {
void serial_write_str(const char* s);
void serial_write_hex(unsigned long long value);
void serial_write_dec(unsigned long long value);
extern char kernel_start[];
extern char kernel_end[];
}

namespace {

struct SavedRegs {
    unsigned long long rax;
    unsigned long long rbx;
    unsigned long long rcx;
    unsigned long long rdx;
    unsigned long long rsi;
    unsigned long long rdi;
    unsigned long long rbp;
    unsigned long long rsp;
    unsigned long long r8;
    unsigned long long r9;
    unsigned long long r10;
    unsigned long long r11;
    unsigned long long r12;
    unsigned long long r13;
    unsigned long long r14;
    unsigned long long r15;
    unsigned long long rflags;
    unsigned long long cr0;
    unsigned long long cr2;
    unsigned long long cr3;
    unsigned long long cr4;
};

InterruptFrame* g_frame = nullptr;

__attribute__((noinline)) void capture_regs(SavedRegs* r) {
    __asm__ volatile("mov %%rax, %0" : "=m"(r->rax));
    __asm__ volatile("mov %%rbx, %0" : "=m"(r->rbx));
    __asm__ volatile("mov %%rcx, %0" : "=m"(r->rcx));
    __asm__ volatile("mov %%rdx, %0" : "=m"(r->rdx));
    __asm__ volatile("mov %%rsi, %0" : "=m"(r->rsi));
    __asm__ volatile("mov %%rdi, %0" : "=m"(r->rdi));
    __asm__ volatile("mov %%rbp, %0" : "=m"(r->rbp));
    __asm__ volatile("mov %%rsp, %0" : "=m"(r->rsp));
    __asm__ volatile("mov %%r8,  %0" : "=m"(r->r8));
    __asm__ volatile("mov %%r9,  %0" : "=m"(r->r9));
    __asm__ volatile("mov %%r10, %0" : "=m"(r->r10));
    __asm__ volatile("mov %%r11, %0" : "=m"(r->r11));
    __asm__ volatile("mov %%r12, %0" : "=m"(r->r12));
    __asm__ volatile("mov %%r13, %0" : "=m"(r->r13));
    __asm__ volatile("mov %%r14, %0" : "=m"(r->r14));
    __asm__ volatile("mov %%r15, %0" : "=m"(r->r15));
    __asm__ volatile("pushfq; popq %0" : "=r"(r->rflags));
    __asm__ volatile("mov %%cr0, %0" : "=r"(r->cr0));
    __asm__ volatile("mov %%cr2, %0" : "=r"(r->cr2));
    __asm__ volatile("mov %%cr3, %0" : "=r"(r->cr3));
    __asm__ volatile("mov %%cr4, %0" : "=r"(r->cr4));
}

void print_hex(const char* label, unsigned long long value) {
    serial_write_str(label);
    serial_write_hex(value);
}

void print_dec(const char* label, unsigned long long value) {
    serial_write_str(label);
    serial_write_dec(value);
}

void dump_gprs(const SavedRegs& r) {
    print_hex("  rax=", r.rax);
    print_hex(" rbx=", r.rbx);
    print_hex(" rcx=", r.rcx);
    print_hex(" rdx=", r.rdx);
    serial_write_str("\r\n");
    print_hex("  rsi=", r.rsi);
    print_hex(" rdi=", r.rdi);
    print_hex(" rbp=", r.rbp);
    print_hex(" rsp=", r.rsp);
    serial_write_str("\r\n");
    print_hex("  r8 =", r.r8);
    print_hex(" r9 =", r.r9);
    print_hex(" r10=", r.r10);
    print_hex(" r11=", r.r11);
    serial_write_str("\r\n");
    print_hex("  r12=", r.r12);
    print_hex(" r13=", r.r13);
    print_hex(" r14=", r.r14);
    print_hex(" r15=", r.r15);
    serial_write_str("\r\n");
    print_hex("  rflags=", r.rflags);
    print_hex(" cr0=", r.cr0);
    print_hex(" cr2=", r.cr2);
    serial_write_str("\r\n");
    print_hex("  cr3=", r.cr3);
    print_hex(" cr4=", r.cr4);
    serial_write_str("\r\n");
}

void dump_frame(const SavedRegs& r) {
    if (!g_frame) {
        return;
    }
    const InterruptFrame* f = g_frame;
    print_dec("  frame: vector=", f->vector);
    print_hex(" error=", f->error);
    print_hex(" rip=", f->rip);
    serial_write_str("\r\n");
    print_hex("  cs=", f->cs);
    print_hex(" rflags=", f->rflags);
    serial_write_str("\r\n");
    /* ring0 异常时 CPU 不压 rsp/ss，帧里的这两个字段是栈上残留，不能当寄存器用。 */
    if ((f->cs & 3ULL) == 3ULL) {
        print_hex("  rsp=", f->rsp);
        print_hex(" ss=", f->ss);
        serial_write_str("\r\n");
    }

    /* 异常帧里的通用寄存器比 capture_regs 更精确。 */
    print_hex("  rax=", f->rax);
    print_hex(" rbx=", f->rbx);
    print_hex(" rcx=", f->rcx);
    print_hex(" rdx=", f->rdx);
    serial_write_str("\r\n");
    print_hex("  rsi=", f->rsi);
    print_hex(" rdi=", f->rdi);
    print_hex(" rbp=", f->rbp);
    print_hex(" r8 =", f->r8);
    serial_write_str("\r\n");
    print_hex("  r9 =", f->r9);
    print_hex(" r10=", f->r10);
    print_hex(" r11=", f->r11);
    print_hex(" r12=", f->r12);
    serial_write_str("\r\n");
    print_hex("  r13=", f->r13);
    print_hex(" r14=", f->r14);
    print_hex(" r15=", f->r15);
    serial_write_str("\r\n");
    print_hex("  cr0=", r.cr0);
    print_hex(" cr2=", r.cr2);
    print_hex(" cr3=", r.cr3);
    print_hex(" cr4=", r.cr4);
    serial_write_str("\r\n");
}

void dump_task(void) {
    wenkernel::sched::Task* task = wenkernel::sched::current();
    print_dec("  task: pid=", task ? task->pid : 0);
    serial_write_str(" name=");
    char name[17];
    if (task) {
        unsigned long i = 0;
        for (; i < 16 && task->name[i]; ++i) {
            name[i] = task->name[i];
        }
        name[i] = '\0';
        if (name[0] == '\0') {
            name[0] = '?';
            name[1] = '\0';
        }
    } else {
        name[0] = 'b';
        name[1] = 'o';
        name[2] = 'o';
        name[3] = 't';
        name[4] = '\0';
    }
    serial_write_str(name);
    serial_write_str(" state=");
    serial_write_str(task ? wenkernel::sched::task_state_name(task->state) : "none");
    print_dec(" user=", task && task->is_user ? 1 : 0);
    print_dec(" cpu=", wenkernel::arch::lapic_id());
    serial_write_str("\r\n");
    if (task) {
        print_hex("  kstack_top=", task->kstack_top);
        print_hex(" kstack_rsp=", task->rsp);
        serial_write_str("\r\n");
    }
}

bool stack_readable(unsigned long long sp, unsigned long long top) {
    if (sp == 0 || (sp & 7ULL) != 0 || top == 0 || sp >= top) {
        return false;
    }
    wenkernel::sched::Task* task = wenkernel::sched::current();
    if (task && task->kstack_top) {
        unsigned long long base = task->kstack_top - 16384ULL;
        return sp >= base && sp < task->kstack_top;
    }
    unsigned long long lo = (unsigned long long)kernel_start;
    unsigned long long hi = (unsigned long long)kernel_end;
    return sp >= lo && sp < hi;
}

void dump_stack(unsigned long long sp, unsigned long long top) {
    if (!stack_readable(sp, top)) {
        serial_write_str("  stack dump skipped (rsp outside current kernel stack)\r\n");
        return;
    }
    print_hex("  stack @ ", sp);
    serial_write_str("\r\n");
    for (int row = 0; row < 8; ++row) {
        unsigned long long addr = sp + (unsigned long long)row * 16ULL;
        if (addr + 16ULL > top) {
            break;
        }
        serial_write_str("    ");
        serial_write_hex(addr);
        serial_write_str(": ");
        for (int col = 0; col < 16; col += 8) {
            unsigned long long value = *(const volatile unsigned long long*)(addr + (unsigned long long)col);
            serial_write_hex(value);
            serial_write_str(" ");
        }
        serial_write_str("\r\n");
    }
}

void panic_report(const char* msg, const char* file, int line,
                  unsigned long long rip, bool halt) {
    SavedRegs regs;
    capture_regs(&regs);

    /* panic 自身的输出不再写入环形缓冲，保留 panic 之前的最后一段历史。 */
    klog_ring_suspend(1);

    serial_write_str("\r\n=== KERNEL PANIC ===\r\n");
    if (file) {
        serial_write_str("[kernel] PANIC at ");
        serial_write_str(file);
        serial_write_str(":");
        serial_write_dec((unsigned long long)line);
        serial_write_str(": ");
        serial_write_str(msg ? msg : "(no message)");
        serial_write_str("\r\n");
    } else if (msg) {
        serial_write_str("[kernel] PANIC: ");
        serial_write_str(msg);
        serial_write_str("\r\n");
    } else {
        serial_write_str("[kernel] PANIC: message printed by caller\r\n");
    }

    dump_frame(regs);
    if (!g_frame) {
        dump_gprs(regs);
    }
    dump_task();

    /* ring0 异常帧没有 CPU 压入的 rsp/ss，g_frame->rsp 是栈上残留；
       用 panic_report 自己的 rsp 扫描同一内核栈，能覆盖异常帧与调用链。 */
    unsigned long long sp = regs.rsp;
    unsigned long long bp = g_frame ? g_frame->rbp : regs.rbp;
    unsigned long long pc = g_frame ? g_frame->rip : rip;
    unsigned long long top = (unsigned long long)kernel_end;
    wenkernel::sched::Task* task = wenkernel::sched::current();
    if (task && task->kstack_top) {
        top = task->kstack_top;
    }
    dump_stack(sp, top);
    wenkernel::lib::backtrace_scan(sp, bp, pc);

    /* 回放 panic 之前的历史；dump 内部会自行 suspend，避免递归写 ring。 */
    klog_ring_suspend(0);
    klog_ring_dump();

    if (halt) {
        serial_write_str("[kernel] halted.\r\n");
        for (;;) {
            __asm__ volatile("cli; hlt");
        }
    }
}

} // namespace

extern "C" void kernel_panic(void) {
    panic_report("unrecoverable error", nullptr, 0,
                 (unsigned long long)__builtin_return_address(0), true);
}

extern "C" void kernel_panic_msg(const char* msg) {
    panic_report(msg, nullptr, 0,
                 (unsigned long long)__builtin_return_address(0), true);
}

extern "C" void kernel_panic_at(const char* file, int line, const char* fmt, ...) {
    char msg[256];
    va_list ap;
    va_start(ap, fmt);
    klog_vformat(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    panic_report(msg, file, line,
                 (unsigned long long)__builtin_return_address(0), true);
}

extern "C" void kernel_panic_after_msg(void) {
    panic_report(nullptr, nullptr, 0,
                 (unsigned long long)__builtin_return_address(0), true);
}

extern "C" void panic_set_frame(struct InterruptFrame* frame) {
    g_frame = frame;
}

extern "C" void panic_dump_now(void) {
    panic_report("manual dump", nullptr, 0,
                 (unsigned long long)__builtin_return_address(0), false);
}

