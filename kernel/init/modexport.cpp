/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * 模块导出桥（M9.13）。
 *
 * 可加载 .ko 模块只能引用经 kallsyms 注册的符号；内核 C++ 函数的
 * mangled 符号不适合跨边界，统一导出为 extern "C" 的 wenkernel_mod_*
 * 桥。模块侧（modules/ 下的 .cpp）的 namespace shim 把主体调用转发到这
 * 些桥，桥内部调用核心 C++ 实现。
 *
 * wenkernel_module_exports_init() 由 kmain 在模块加载之前调用（晚于
 * wenkernel_kallsyms_init()）。公共 C 符号（memcpy/memset/serial_*）与
 * 三个子系统 trampoline 提供的 modops_install 符号一并注册。
 */

#include "arch/x86_64/irq/irq.h"
#include "config/serial.h"
#include "kernel/blk/blkdev.h"
#include "kernel/driver/guardian_mod.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/dma.h"
#include "kernel/mm/pmm.h"
#include "kernel/res/wrc_mod.h"
#include "kernel/sched/sched.h"
#include "kernel/sched/task.h"
#include "kernel/security/caps.h"
#include "kernel/time/timer.h"
#include "net/accel_mod.h"
#include "net/link.h"

extern "C" int wenkernel_kallsyms_add(const unsigned char* name,
                                      unsigned long long addr);

/* M29：Linux .ko 兼容符号（printk/kmalloc/字符串/thunk）。
 * 定义在 kernel/init/linux_modexport.cpp，与原生模块导出共用同一张 kallsyms。 */
extern "C" void wenkernel_linux_exports_init(void);

/* ---------- Guardian 模块桥（modules/guardian_mod.cpp 使用） ---------- */

extern "C" unsigned long long wenkernel_mod_timer_ticks(void) {
    return wenkernel::time::timer_ticks();
}

extern "C" bool wenkernel_mod_dma_alloc(unsigned long long bytes,
                                        wenkernel::mm::DmaBuffer* out) {
    return wenkernel::mm::dma_alloc(bytes, out);
}

extern "C" bool wenkernel_mod_dma_free(wenkernel::mm::DmaBuffer* buffer) {
    return wenkernel::mm::dma_free(buffer);
}

/* wrc 模块同样引用本符号（其 shim 的 dma_total_bytes 转发到此）。 */
extern "C" unsigned long long wenkernel_mod_dma_total_bytes(void) {
    return wenkernel::mm::dma_total_bytes();
}

/* ---------- accel 模块桥（modules/accel_mod.cpp 使用） ---------- */

extern "C" void* wenkernel_mod_if_at(unsigned index) {
    return wenkernel::net::if_at(index);
}

/* accel 模块的自检按名找 loopback（`if_find("lo")`），必须走这座桥。
 * 早先 accel_mod.cpp 直接引用 wenkernel::net::if_find 的 C++ mangled 符号，
 * kallsyms 里没有它，加载就在符号解析阶段返 -ENOENT。 */
extern "C" int wenkernel_mod_if_find(const char* name) {
    return wenkernel::net::if_find(name);
}

extern "C" void wenkernel_mod_receive_staged(unsigned index, const void* frame,
                                             unsigned length) {
    wenkernel::net::receive_staged(index, frame, length);
}

extern "C" void* wenkernel_mod_rx_handler(void) {
    return reinterpret_cast<void*>(wenkernel::net::rx_handler());
}

extern "C" void* wenkernel_mod_rx_handler_ctx(void) {
    return wenkernel::net::rx_handler_ctx();
}

extern "C" void wenkernel_mod_set_rx_handler(void* handler, void* ctx) {
    wenkernel::net::set_rx_handler(
        reinterpret_cast<wenkernel::net::RxHandler>(handler), ctx);
}

/* ---------- WRC 模块桥（modules/wrc_mod.cpp 使用） ---------- */

extern "C" void wenkernel_mod_sched_yield(void) {
    wenkernel::sched::sched_yield();
}

extern "C" void wenkernel_mod_sched_start(void) {
    wenkernel::sched::sched_start();
}

extern "C" void* wenkernel_mod_task_create_kernel(void (*entry)(void*), void* arg,
                                                  const char* name, int nice) {
    return wenkernel::sched::task_create_kernel(entry, arg, name, nice);
}

extern "C" unsigned long long wenkernel_mod_pmm_total_bytes(void) {
    return wenkernel::mm::pmm_total_bytes();
}

extern "C" unsigned long long wenkernel_mod_pmm_free_bytes(void) {
    return wenkernel::mm::pmm_free_bytes();
}

extern "C" unsigned long long wenkernel_mod_pmm_alloc_pages(unsigned order) {
    return wenkernel::mm::pmm_alloc_pages(order);
}

/* M29：Linux .ko 加载器要求模块内存落在恒等映射低地址区，
 * 才能用 -mcmodel=kernel 生成的 32 位 PC 相对重定位引用内核符号。 */
extern "C" unsigned long long wenkernel_mod_pmm_alloc_pages_below(
    unsigned long long limit, unsigned order) {
    return wenkernel::mm::pmm_alloc_pages_below(limit, order);
}

/* M29：init_module/finit_module/delete_module 的权限门（CAP_SYS_MODULE）。
 * 内核上下文（无当前任务）按 caps.h 约定视为 root，启动自测不受影响。 */
extern "C" bool wenkernel_mod_cap_sys_module(void) {
    return wenkernel::security::current_has_cap(
        wenkernel::security::CAP_SYS_MODULE);
}

extern "C" void wenkernel_mod_pmm_release_pages(unsigned long long phys,
                                                unsigned order) {
    wenkernel::mm::pmm_release_pages(phys, order);
}

extern "C" bool wenkernel_mod_dma_alloc_owned(unsigned long long bytes,
                                              unsigned long long owner,
                                              unsigned long long device,
                                              wenkernel::mm::DmaBuffer* out) {
    return wenkernel::mm::dma_alloc_owned(bytes, owner, device, out);
}

extern "C" bool wenkernel_mod_dma_acquire(wenkernel::mm::DmaBuffer* buffer) {
    return wenkernel::mm::dma_acquire(buffer);
}

extern "C" void wenkernel_mod_dma_release(wenkernel::mm::DmaBuffer* buffer) {
    wenkernel::mm::dma_release(buffer);
}

extern "C" unsigned long long wenkernel_mod_irq_owner(unsigned gsi) {
    return wenkernel::arch::irq_owner(gsi);
}

extern "C" bool wenkernel_mod_irq_request_owned(
    unsigned gsi, unsigned short flags,
    bool (*handler)(unsigned gsi, void* ctx), void* ctx, const char* name,
    unsigned long long owner) {
    return wenkernel::arch::irq_request_owned(gsi, flags, handler, ctx, name,
                                          owner);
}

extern "C" bool wenkernel_mod_irq_free(unsigned gsi) {
    return wenkernel::arch::irq_free(gsi);
}

extern "C" unsigned wenkernel_mod_blk_count(void) {
    return wenkernel::blk::blk_count();
}

extern "C" int wenkernel_mod_blk_register(
    const char* name, uint64_t sector_count, unsigned sector_size,
    wenkernel::blk::BlkIoFn io, void* ctx) {
    return wenkernel::blk::blk_register(name, sector_count, sector_size, io, ctx);
}

extern "C" void wenkernel_mod_blk_unregister(unsigned index) {
    wenkernel::blk::blk_unregister(index);
}

extern "C" unsigned wenkernel_mod_if_count(void) {
    return wenkernel::net::if_count();
}

extern "C" int wenkernel_mod_if_register(const char* name,
                                         const wenkernel::net::MacAddress* mac,
                                         unsigned mtu, bool loopback,
                                         const wenkernel::net::LinkOps* ops,
                                         void* ctx) {
    return wenkernel::net::if_register(name, *mac, mtu, loopback, ops, ctx);
}

extern "C" void wenkernel_mod_if_unregister(unsigned index) {
    wenkernel::net::if_unregister(index);
}

/* ---------- 注册表 ---------- */

namespace {

void add_symbol(const char* name, void* addr) {
    (void)wenkernel_kallsyms_add(reinterpret_cast<const unsigned char*>(name),
                                 reinterpret_cast<unsigned long long>(addr));
}

} // namespace

extern "C" void wenkernel_module_exports_init(void) {
    /* 公共 C 符号（模块直接引用）。 */
    add_symbol("memcpy", reinterpret_cast<void*>(memcpy));
    add_symbol("memset", reinterpret_cast<void*>(memset));
    add_symbol("serial_write_str", reinterpret_cast<void*>(serial_write_str));
    add_symbol("serial_puts_line", reinterpret_cast<void*>(serial_puts_line));
    add_symbol("serial_write_hex", reinterpret_cast<void*>(serial_write_hex));
    add_symbol("serial_write_dec", reinterpret_cast<void*>(serial_write_dec));

    /* Guardian 模块桥。 */
    add_symbol("wenkernel_mod_timer_ticks",
               reinterpret_cast<void*>(wenkernel_mod_timer_ticks));
    add_symbol("wenkernel_mod_dma_alloc",
               reinterpret_cast<void*>(wenkernel_mod_dma_alloc));
    add_symbol("wenkernel_mod_dma_free",
               reinterpret_cast<void*>(wenkernel_mod_dma_free));
    add_symbol("wenkernel_mod_dma_total_bytes",
               reinterpret_cast<void*>(wenkernel_mod_dma_total_bytes));

    /* accel 模块桥。 */
    add_symbol("wenkernel_mod_if_at", reinterpret_cast<void*>(wenkernel_mod_if_at));
    add_symbol("wenkernel_mod_if_find", reinterpret_cast<void*>(wenkernel_mod_if_find));
    add_symbol("wenkernel_mod_receive_staged",
               reinterpret_cast<void*>(wenkernel_mod_receive_staged));
    add_symbol("wenkernel_mod_rx_handler",
               reinterpret_cast<void*>(wenkernel_mod_rx_handler));
    add_symbol("wenkernel_mod_rx_handler_ctx",
               reinterpret_cast<void*>(wenkernel_mod_rx_handler_ctx));
    add_symbol("wenkernel_mod_set_rx_handler",
               reinterpret_cast<void*>(wenkernel_mod_set_rx_handler));

    /* WRC 模块桥。 */
    add_symbol("wenkernel_mod_sched_yield",
               reinterpret_cast<void*>(wenkernel_mod_sched_yield));
    add_symbol("wenkernel_mod_sched_start",
               reinterpret_cast<void*>(wenkernel_mod_sched_start));
    add_symbol("wenkernel_mod_task_create_kernel",
               reinterpret_cast<void*>(wenkernel_mod_task_create_kernel));
    add_symbol("wenkernel_mod_pmm_total_bytes",
               reinterpret_cast<void*>(wenkernel_mod_pmm_total_bytes));
    add_symbol("wenkernel_mod_pmm_free_bytes",
               reinterpret_cast<void*>(wenkernel_mod_pmm_free_bytes));
    add_symbol("wenkernel_mod_pmm_alloc_pages",
               reinterpret_cast<void*>(wenkernel_mod_pmm_alloc_pages));
    add_symbol("wenkernel_mod_pmm_release_pages",
               reinterpret_cast<void*>(wenkernel_mod_pmm_release_pages));
    add_symbol("wenkernel_mod_dma_alloc_owned",
               reinterpret_cast<void*>(wenkernel_mod_dma_alloc_owned));
    add_symbol("wenkernel_mod_dma_acquire",
               reinterpret_cast<void*>(wenkernel_mod_dma_acquire));
    add_symbol("wenkernel_mod_dma_release",
               reinterpret_cast<void*>(wenkernel_mod_dma_release));
    add_symbol("wenkernel_mod_irq_owner",
               reinterpret_cast<void*>(wenkernel_mod_irq_owner));
    add_symbol("wenkernel_mod_irq_request_owned",
               reinterpret_cast<void*>(wenkernel_mod_irq_request_owned));
    add_symbol("wenkernel_mod_irq_free",
               reinterpret_cast<void*>(wenkernel_mod_irq_free));
    add_symbol("wenkernel_mod_blk_count",
               reinterpret_cast<void*>(wenkernel_mod_blk_count));
    add_symbol("wenkernel_mod_blk_register",
               reinterpret_cast<void*>(wenkernel_mod_blk_register));
    add_symbol("wenkernel_mod_blk_unregister",
               reinterpret_cast<void*>(wenkernel_mod_blk_unregister));
    add_symbol("wenkernel_mod_if_count",
               reinterpret_cast<void*>(wenkernel_mod_if_count));
    add_symbol("wenkernel_mod_if_register",
               reinterpret_cast<void*>(wenkernel_mod_if_register));
    add_symbol("wenkernel_mod_if_unregister",
               reinterpret_cast<void*>(wenkernel_mod_if_unregister));

    /* 模块 ops 安装符号（定义在各核心 trampoline，模块 init/exit 调）。 */
    add_symbol("wenkernel_guardian_modops_install",
               reinterpret_cast<void*>(wenkernel_guardian_modops_install));
    add_symbol("wenkernel_accel_modops_install",
               reinterpret_cast<void*>(wenkernel_accel_modops_install));
    add_symbol("wenkernel_wrc_modops_install",
               reinterpret_cast<void*>(wenkernel_wrc_modops_install));

    /* M29：Linux .ko 兼容导出（printk/kmalloc/__fentry__/retpoline 等）。 */
    wenkernel_linux_exports_init();
}

