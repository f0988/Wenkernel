/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_LIB_BACKTRACE_H
#define WENKERNEL_KERNEL_LIB_BACKTRACE_H

namespace wenkernel::lib {

/* 从给定 rbp/rip 沿帧指针链打印回溯（仅内核地址范围）。 */
void backtrace_from(unsigned long long rbp, unsigned long long rip);

/*
 * 更完整的 panic 回溯：
 *  - 打印 rip；
 *  - 沿 rbp 链走最多 16 层；
 *  - 再从 rsp 到当前任务内核栈顶扫描返回地址（最多 16 KiB），去重后
 *    打印落在 kernel_start..kernel_end 内的值。
 * 仅用于内核态现场；用户态故障走信号路径，不调用这里。
 */
void backtrace_scan(unsigned long long rsp, unsigned long long rbp,
                    unsigned long long rip);

}

#endif /* WENKERNEL_KERNEL_LIB_BACKTRACE_H */

