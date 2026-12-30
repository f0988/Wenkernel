/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Rust 内核组件与 C++ 内存子系统之间的 C ABI 桥。
 * Rust 侧（wenkernel-sys 内核堆分配器）经此按页申请物理内存并取得直接映射地址。 */

#include "config/serial.h"
#include "kernel/mm/pmm.h"
#include "arch/x86_64/mm/pagetable.h"

#include <stdint.h>

extern "C" uint64_t wenkernel_pmm_alloc_pages(unsigned order) {
    return wenkernel::mm::pmm_alloc_pages(order);
}

extern "C" void wenkernel_pmm_release_pages(uint64_t phys, unsigned order) {
    wenkernel::mm::pmm_release_pages(phys, order);
}

extern "C" uint64_t wenkernel_direct_map(uint64_t phys) {
    return wenkernel::arch::direct_map(phys);
}

extern "C" uint64_t wenkernel_pmm_total_bytes() {
    return wenkernel::mm::pmm_total_bytes();
}

extern "C" uint64_t wenkernel_pmm_free_bytes() {
    return wenkernel::mm::pmm_free_bytes();
}

