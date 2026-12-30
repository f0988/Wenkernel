/*
 * libc memory shims for the vendored codec libraries.
 *
 * The kernel has no libc.  zstd wants malloc/calloc/free (through
 * zstd_deps.h), xz-embedded wants kmalloc/vmalloc macros that this tree maps
 * to malloc/free (see third_party/xz/xz_config.h).  All three are forwarded
 * to the Rust kernel heap, which stores its own allocation header; no host
 * allocator is involved.
 *
 * realloc is intentionally unsupported: none of the decoder-only code paths
 * in zstd 1.5.7 / xz-embedded / LZ4 1.10 use it, and the Rust heap does not
 * expose the requested size needed for a correct in-place shrink/grow.
 *
 * This file is original glue (not vendored); it is licensed under the same
 * terms as the rest of WenKernel.
 */
#include <stddef.h>

extern void *wenkernel_kmalloc(size_t size);
extern void *wenkernel_kcalloc(size_t count, size_t size);
extern void wenkernel_kfree(void *ptr);

void *malloc(size_t size) {
    return wenkernel_kmalloc(size);
}

void *calloc(size_t count, size_t size) {
    return wenkernel_kcalloc(count, size);
}

void *realloc(void *ptr, size_t size) {
    (void)ptr;
    (void)size;
    return NULL;
}

void free(void *ptr) {
    wenkernel_kfree(ptr);
}
