/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "arch/x86_64/syscall/syscall.h"
#include "arch/x86_64/cpu/msr.h"
#include <stdint.h>

namespace wenkernel::arch {

/* asm 入口（arch/x86_64/syscall/syscall_entry.asm）。 */
extern "C" void syscall_entry(void);

namespace {

constexpr uint32_t MSR_EFER  = 0xC0000080;
constexpr uint32_t MSR_STAR  = 0xC0000081;
constexpr uint32_t MSR_LSTAR = 0xC0000082;
constexpr uint32_t MSR_FMASK = 0xC0000084;

/* GDT 选择子（见 arch/x86_64/cpu/gdt.cpp）。 */
constexpr uint64_t KERNEL_CS = 0x08;
/* SYSRET：CS = STAR[63:48]+16，SS = STAR[63:48]+8（RPL 强制为 3）。
 * 用户数据 = 0x18(->0x1B)，用户代码 = 0x20(->0x23)，故基值 = 0x13。 */
constexpr uint64_t SYSRET_BASE = 0x13;

/* SYSCALL 进入时用 FMASK 清除的标志：TF DF IF IOPL NT AC。 */
constexpr uint64_t SYSCALL_FMASK = 0x47700ULL;

} // namespace

void syscall_init() {
    uint64_t efer = read_msr(MSR_EFER);
    efer |= (1ULL << 0); /* SCE：使能 SYSCALL/SYSRET */
    write_msr(MSR_EFER, efer);

    uint64_t star = (SYSRET_BASE << 48) | (KERNEL_CS << 32);
    write_msr(MSR_STAR, star);

    write_msr(MSR_LSTAR, (uint64_t)(uintptr_t)&syscall_entry);
    write_msr(MSR_FMASK, SYSCALL_FMASK);
}

unsigned long long syscall_entry_address() {
    return read_msr(MSR_LSTAR);
}

} // namespace wenkernel::arch

