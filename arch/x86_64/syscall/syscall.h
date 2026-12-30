/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_SYSCALL_SYSCALL_H
#define WENKERNEL_ARCH_X86_64_SYSCALL_SYSCALL_H

namespace wenkernel::arch {

/* 安装 SYSCALL/SYSRET 相关 MSR（EFER.SCE、STAR、LSTAR、FMASK）。 */
void syscall_init();

/* 返回已安装的 syscall 入口地址（MSR_LSTAR），用于自检。 */
unsigned long long syscall_entry_address();

}

#endif /* WENKERNEL_ARCH_X86_64_SYSCALL_SYSCALL_H */

