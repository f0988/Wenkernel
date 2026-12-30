/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_LIB_PANIC_H
#define WENKERNEL_KERNEL_LIB_PANIC_H

/*
 * 内核致命错误入口。
 *
 * 旧实现只有一句固定 PANIC 文本，寄存器、任务、栈和最近日志全部丢失。
 * 新入口统一打印：异常帧/寄存器、CR0/2/3/4、当前任务、栈顶字节、栈扫描
 * 回溯和 klog 环形缓冲，然后 cli/hlt。
 *
 * 所有函数保持 C 链接，C/C++/Rust 均可调用。
 */

struct InterruptFrame;

#ifdef __cplusplus
extern "C" {
#endif

/* 兼容旧入口：无消息 panic。 */
void kernel_panic(void) __attribute__((noreturn));

/* 带一条消息；消息由调用方保证是 C 字符串。 */
void kernel_panic_msg(const char* msg) __attribute__((noreturn));

/* 带源文件/行号/格式化消息（PANIC 宏使用）。 */
void kernel_panic_at(const char* file, int line, const char* fmt, ...)
    __attribute__((noreturn, format(printf, 3, 4)));

/* Rust panic handler 已经打印过消息，只做现场 dump 并停机。 */
void kernel_panic_after_msg(void) __attribute__((noreturn));

/* 异常分发器在 panic 前登记当前中断帧，panic dump 会使用其中的精确寄存器。 */
void panic_set_frame(struct InterruptFrame* frame);

/* 只打印现场，不停机（调试器/手动诊断用）。 */
void panic_dump_now(void);

#ifdef __cplusplus
}
#endif

#define PANIC(...) kernel_panic_at(__FILE__, __LINE__, __VA_ARGS__)

#endif /* WENKERNEL_KERNEL_LIB_PANIC_H */
