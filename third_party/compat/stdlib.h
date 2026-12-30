/*
 * Minimal freestanding <stdlib.h> for the vendored codec libraries.
 *
 * malloc/calloc/free are implemented in third_party/compat/codec_alloc.c on
 * top of the Rust kernel heap (wenkernel_kmalloc/wenkernel_kcalloc/
 * wenkernel_kfree).  Nothing here touches the host C library.
 *
 * This file is original glue (not vendored); it is licensed under the same
 * terms as the rest of WenKernel.
 */
#ifndef WENKERNEL_COMPAT_STDLIB_H
#define WENKERNEL_COMPAT_STDLIB_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void *malloc(size_t size);
void *calloc(size_t count, size_t size);
void *realloc(void *ptr, size_t size);
void free(void *ptr);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_COMPAT_STDLIB_H */
