/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_LIB_MEMORY_H
#define WENKERNEL_KERNEL_LIB_MEMORY_H

/* 内核 freestanding 环境的最小内存操作实现。
 * 编译器在结构体拷贝/清零时也可能生成 memcpy/memset 调用，因此必须提供。 */

#ifdef __cplusplus
extern "C" {
#endif

void* memcpy(void* dst, const void* src, unsigned long size);
void* memmove(void* dst, const void* src, unsigned long size);
void* memset(void* dst, int value, unsigned long size);
int memcmp(const void* a, const void* b, unsigned long size);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_KERNEL_LIB_MEMORY_H */
