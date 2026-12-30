/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_LIB_KMALLOC_H
#define WENKERNEL_KERNEL_LIB_KMALLOC_H

#include <stddef.h>

/* M15：内核堆分配（C++ 侧入口）。
 *
 * 内核堆的所有权在 Rust：`rust/wenkernel-sys/src/heap.rs` 提供 `#[global_allocator]`
 * 与这三个 `extern "C"` 导出。C++ 侧没有自己的分配器，也不应该有第二份——
 * 两份分配器会互相把对方的页当成空闲页回收。
 *
 * 注意：
 *  - 返回的内存 16 字节对齐，`wenkernel_kmalloc` 不清零（要清零用 `wenkernel_kcalloc`）。
 *  - 失败返回空指针，不 panic；调用方必须检查。
 *  - `wenkernel_kfree` 只接受这三个函数返回的指针（空指针是空操作）。
 *  - 可在任意上下文调用；内部有自旋锁，但对分配器锁的持有时间很短。
 */
extern "C" unsigned char* wenkernel_kmalloc(unsigned long long size);
extern "C" unsigned char* wenkernel_kcalloc(unsigned long long count, unsigned long long size);
extern "C" void wenkernel_kfree(void* ptr);

#endif
