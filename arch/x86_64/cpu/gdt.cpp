/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "arch/x86_64/cpu/gdt.h"

#include "arch/x86_64/cpu/msr.h"

#include <stdint.h>

namespace wenkernel::arch {

namespace {

/* M11.1：Tss 布局与单核版一致（rsp0 在偏移 4）。
 * syscall_entry.asm 已改从 [gs:0x00]（Cpu::kstack_top）取栈顶，
 * 但 TSS.rsp0 仍是 ring3 中断/异常进入内核的硬件栈指针，必须每次
 * 切换后同步。 */
struct __attribute__((packed)) Tss {
    uint32_t reserved0;
    uint64_t rsp0;
    uint64_t rsp1;
    uint64_t rsp2;
    uint64_t reserved1;
    uint64_t ist[7];
    uint64_t reserved2;
    uint16_t reserved3;
    uint16_t iomap_base;
};

void zero_mem(void* p, unsigned long long n) {
    unsigned char* b = static_cast<unsigned char*>(p);
    for (unsigned long long i = 0; i < n; ++i) {
        b[i] = 0;
    }
}

void reload_segments() {
    __asm__ volatile(
        "pushq $0x08\n"
        "leaq 1f(%%rip), %%rax\n"
        "pushq %%rax\n"
        "lretq\n"
        "1:\n"
        "movw $0x10, %%ax\n"
        "movw %%ax, %%ds\n"
        "movw %%ax, %%es\n"
        "movw %%ax, %%ss\n"
        "movw %%ax, %%fs\n"
        "movw %%ax, %%gs\n"
        :
        :
        : "rax", "memory");
}

} // namespace

/* M11.1：每个 CPU 一套 TSS + GDT + #DF IST 栈。 */
alignas(16) Tss g_tss[kMaxCpus];
alignas(16) unsigned long long g_gdt[kMaxCpus][7];
alignas(16) unsigned char g_kernel_stack[65536]; /* CPU0 idle 的内核栈 */
alignas(16) unsigned char g_df_stacks[kMaxCpus][8192];

static void set_tss_desc(unsigned long long* slot, unsigned long long base,
                         unsigned long long limit) {
    unsigned long long lo = (limit & 0xFFFFULL) |
                            ((base & 0xFFFFFFULL) << 16) |
                            (0x89ULL << 40) | /* present | TSS64 available */
                            (((limit >> 16) & 0xFULL) << 48) |
                            (((base >> 24) & 0xFFULL) << 56);
    slot[0] = lo;
    slot[1] = base >> 32;
}

/* 填充第 idx 个 CPU 的 GDT/TSS；kstack_top 为该 CPU idle 的内核栈顶。 */
static void fill_cpu(unsigned idx, unsigned long long kstack_top) {
    if (idx >= kMaxCpus) {
        return;
    }
    zero_mem(&g_tss[idx], sizeof(Tss));
    g_tss[idx].rsp0 = kstack_top;
    g_tss[idx].ist[0] =
        (unsigned long long)(uintptr_t)&g_df_stacks[idx][sizeof(g_df_stacks[idx])];
    g_tss[idx].iomap_base = (uint16_t)sizeof(Tss);

    unsigned long long* gdt = g_gdt[idx];
    for (int i = 0; i < 7; ++i) {
        gdt[i] = 0;
    }
    gdt[1] = 0x00AF9A000000FFFFULL; /* 内核 64 位代码 */
    gdt[2] = 0x00CF92000000FFFFULL; /* 内核数据 */
    gdt[3] = 0x00CFF2000000FFFFULL; /* 用户数据（sel 0x1B） */
    gdt[4] = 0x00AFFA000000FFFFULL; /* 用户 64 位代码（sel 0x23） */
    set_tss_desc(&gdt[5], (unsigned long long)(uintptr_t)&g_tss[idx],
                 sizeof(Tss) - 1);
    /* gdt[6] 的高半在 set_tss_desc 内写入 */

    g_cpus[idx].tss = &g_tss[idx];
    g_cpus[idx].kstack_top = kstack_top;
}

unsigned long long gdt_table_addr(unsigned idx) {
    if (idx >= kMaxCpus) {
        return 0;
    }
    return (unsigned long long)(uintptr_t)&g_gdt[idx][0];
}

unsigned gdt_table_limit() {
    return (unsigned)(sizeof(g_gdt[0]) - 1);
}

void gdt_init() {
    fill_cpu(0, (unsigned long long)(uintptr_t)&g_kernel_stack[sizeof(g_kernel_stack)]);
    g_cpus[0].index = 0;
    g_cpus[0].self = &g_cpus[0];

    struct __attribute__((packed)) Gdtr {
        uint16_t limit;
        uint64_t base;
    };
    Gdtr ptr;
    ptr.limit = (uint16_t)(sizeof(g_gdt[0]) - 1);
    ptr.base = (unsigned long long)(uintptr_t)&g_gdt[0];
    __asm__ volatile("lgdt %0" :: "m"(ptr) : "memory");
    reload_segments();
    __asm__ volatile(
        "movw $0x28, %%ax\n"
        "ltr %%ax\n"
        :
        :
        : "ax", "memory");
    /* M11.1 fix: reload_segments() 里的 "mov gs, ax" 会从 GDT 描述符
     * 重载 GS 隐藏基址（base=0），清掉 cpu_early_init() 先写的
     * IA32_GS_BASE —— BSP 此后 gs:8 读到线性地址 8（IVT）的垃圾，
     * this_cpu() 返回非规范地址 → current() #GP。必须在段重载之后
     * 重写 MSR（AP 侧 smp_trampoline.nasm 同样是先 mov gs 再 wrmsr）。 */
    write_msr(0xC0000101, (unsigned long long)(uintptr_t)&g_cpus[0]);
}

void gdt_init_cpu(unsigned idx, unsigned long long kstack_top) {
    fill_cpu(idx, kstack_top);
}

void tss_set_rsp0(unsigned long long top) {
    const unsigned idx = cpu_index();
    g_tss[idx].rsp0 = top;
    g_cpus[idx].kstack_top = top;
}

unsigned long long boot_kernel_stack_top() {
    return (unsigned long long)(uintptr_t)&g_kernel_stack[sizeof(g_kernel_stack)];
}

} // namespace wenkernel::arch

