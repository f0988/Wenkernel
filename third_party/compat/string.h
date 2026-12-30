/*
 * Minimal freestanding <string.h> for the vendored codec libraries.
 *
 * The kernel builds with -ffreestanding and links no libc.  These symbols are
 * provided by kernel/lib/memory.cpp (memcpy/memset/memmove/memcmp); this
 * header only supplies the declarations so third-party C code can compile
 * with GCC's hosted headers kept out of the build.
 *
 * This file is original glue (not vendored); it is licensed under the same
 * terms as the rest of WenKernel.
 */
#ifndef WENKERNEL_COMPAT_STRING_H
#define WENKERNEL_COMPAT_STRING_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_COMPAT_STRING_H */
