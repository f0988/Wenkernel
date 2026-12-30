/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_LIB_KLOG_H
#define WENKERNEL_KERNEL_LIB_KLOG_H

#include <stdarg.h>

/*
 * 内核日志分级前端。
 *
 * 旧代码直接调用 serial_write_str()，日志没有级别、时间、CPU/任务上下文，
 * 也无法按模块过滤；排查问题时只能全量抓串口。klog 在串口前端之前加一层
 * 轻量格式化和过滤，并把所有输出同时写入 64 KiB 环形缓冲，panic 时回放
 * 最近一段现场。
 *
 * 约束：
 *  - 头文件保持 C 兼容，serial.c 等 C 文件可以直接包含。
 *  - 单核实现，不加锁；不分配内存，不使用 libc/STL。
 *  - 只支持整数/字符串格式化，不支持浮点。
 */

enum {
    KLOG_ERROR = 0,
    KLOG_WARN = 1,
    KLOG_INFO = 2,
    KLOG_DEBUG = 3,
    KLOG_TRACE = 4,
};

#ifdef __cplusplus
extern "C" {
#endif

/* 从 cmdline 的 wenkernel_loglevel= / wenkernel_debug= 初始化；NULL 表示不修改。 */
void klog_init_from_cmdline(const char* level, const char* modules);
void klog_set_level(int level);
int klog_get_level(void);
void klog_set_modules(const char* modules);
int klog_module_enabled(const char* module);

/* 自研格式化：支持 %s %c %d %i %u %x %X %p %% 与宽度/0 填充/- 左对齐。 */
unsigned long klog_vformat(char* out, unsigned long cap, const char* fmt, va_list ap);
unsigned long klog_format(char* out, unsigned long cap, const char* fmt, ...)
    __attribute__((format(printf, 3, 4)));

/* 带级别/时间/CPU/任务/模块前缀的一行日志（自动追加 \r\n）。 */
void klog_printf(int level, const char* module, const char* fmt, ...)
    __attribute__((format(printf, 3, 4)));

/* 串口环形缓冲：serial_putchar 每输出一个字符就写入一份。 */
void klog_ring_putc(char c);
void klog_ring_suspend(int suspend);
void klog_ring_dump(void);
/* M15: for syslog(2) read path. read copies oldest segment (clear != 0 clears after copy),
 * returns bytes copied; count is valid bytes, capacity is buffer capacity.
 * These three faces are only called by Rust (rust/wenkernel-sys/src/syscall.rs sys_syslog),
 * so per cross-language symbol convention they carry wenkernel_ prefix; above putc/suspend/dump
 * are only called by kernel C/C++ (serial.c, panic.cpp), keep wenkernel_ names. */
unsigned long wenkernel_klog_ring_read(char* out, unsigned long cap, int clear);
unsigned long wenkernel_klog_ring_count(void);
unsigned long wenkernel_klog_ring_capacity(void);
/* M24：/dev/kmsg 写入（原始字节，不加内核日志前缀）。 */
void wenkernel_klog_write_bytes(const char* buf, unsigned long len);

#ifdef __cplusplus
}
#endif

#define KERR(mod, ...)    klog_printf(KLOG_ERROR, mod, __VA_ARGS__)
#define KWARN(mod, ...)   klog_printf(KLOG_WARN, mod, __VA_ARGS__)
#define KINFO(mod, ...)   klog_printf(KLOG_INFO, mod, __VA_ARGS__)
#define KDBG(mod, ...)    klog_printf(KLOG_DEBUG, mod, __VA_ARGS__)
#define KTRACE(mod, ...)  klog_printf(KLOG_TRACE, mod, __VA_ARGS__)

#endif /* WENKERNEL_KERNEL_LIB_KLOG_H */
