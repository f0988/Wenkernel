/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Linux .ko 兼容导出层（M29）。
 *
 * 真实 Linux 内核模块（kbuild 产出的 ELF64 ET_REL）不认 WenKernel 的
 * `wenkernel_module_meta`，它按 Linux 约定引用 `printk`/`kmalloc`/`kfree`、
 * `__fentry__`、`__x86_return_thunk` 等符号。本文件把这些符号以
 * extern "C" 形式实现并注册进 kallsyms，供 `module.rs` 的 Linux 分支解析。
 *
 * 边界（与 docs/modules.md 的“Linux .ko 兼容”一节一致）：
 *  - 只覆盖“能加载并跑 init/exit”的最小内核 API 面；设备模型、锁、
 *    RCU、per-cpu、tracepoint 等不在内，缺符号会在加载期报名字。
 *  - `kmalloc` 系列在 Rust 堆指针前加 16 字节头（size/magic），
 *    这样 `ksize`/`krealloc` 才有旧尺寸可用；`kfree` 只接受本层指针。
 *  - `printk` 用内核现有 `klog_vformat`（%s/%c/%d/%u/%x/%X/%p/宽度），
 *    不实现浮点；输出同时进串口、fbcon 与 klog 环形缓冲。
 */

#include "config/serial.h"
#include "include/linux_abi/linux_abi.h"
#include "kernel/lib/klog.h"
#include "kernel/lib/kmalloc.h"
#include "kernel/lib/memory.h"
#include "kernel/lib/panic.h"
#include "kernel/mm/pmm.h"

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

extern "C" int wenkernel_kallsyms_add(const unsigned char* name,
                                      unsigned long long addr);

/* timer_setup 在 linux_abi.h 里是给模块侧用的宏；本文件要的是同名
 * extern "C" 函数的地址（kernel/linux/timers.cpp 提供）。 */
#undef timer_setup
extern "C" void timer_setup(struct timer_list* timer,
                            void (*func)(struct timer_list*),
                            unsigned int flags);

/* ------------------------------------------------------------------ */
/* 内核入口替换：__fentry__ / __x86_return_thunk / retpoline thunks   */
/* ------------------------------------------------------------------ */

extern "C" void __fentry__(void);
extern "C" void __x86_return_thunk(void);
extern "C" void __x86_indirect_thunk_rax(void);
extern "C" void __x86_indirect_thunk_rbx(void);
extern "C" void __x86_indirect_thunk_rcx(void);
extern "C" void __x86_indirect_thunk_rdx(void);
extern "C" void __x86_indirect_thunk_rsi(void);
extern "C" void __x86_indirect_thunk_rdi(void);
extern "C" void __x86_indirect_thunk_rbp(void);
extern "C" void __x86_indirect_thunk_rsp(void);
extern "C" void __x86_indirect_thunk_r8(void);
extern "C" void __x86_indirect_thunk_r9(void);
extern "C" void __x86_indirect_thunk_r10(void);
extern "C" void __x86_indirect_thunk_r11(void);
extern "C" void __x86_indirect_thunk_r12(void);
extern "C" void __x86_indirect_thunk_r13(void);
extern "C" void __x86_indirect_thunk_r14(void);
extern "C" void __x86_indirect_thunk_r15(void);

/* 基础 asm 里 % 不参与操作数替换，直接写 %rax。 */
#define WENKOS_INDIRECT_THUNK(reg)                              \
    ".globl __x86_indirect_thunk_" #reg "\n"                    \
    ".type __x86_indirect_thunk_" #reg ", @function\n"          \
    "__x86_indirect_thunk_" #reg ":\n"                          \
    "jmp *%" #reg "\n"                                          \
    ".size __x86_indirect_thunk_" #reg \
        ", .-__x86_indirect_thunk_" #reg "\n"

asm(".pushsection .text\n"
    ".globl __fentry__\n"
    ".type __fentry__, @function\n"
    "__fentry__:\n"
    "ret\n"
    ".size __fentry__, .-__fentry__\n"
    ".globl __x86_return_thunk\n"
    ".type __x86_return_thunk, @function\n"
    "__x86_return_thunk:\n"
    "ret\n"
    ".size __x86_return_thunk, .-__x86_return_thunk\n"
    WENKOS_INDIRECT_THUNK(rax)
    WENKOS_INDIRECT_THUNK(rbx)
    WENKOS_INDIRECT_THUNK(rcx)
    WENKOS_INDIRECT_THUNK(rdx)
    WENKOS_INDIRECT_THUNK(rsi)
    WENKOS_INDIRECT_THUNK(rdi)
    WENKOS_INDIRECT_THUNK(rbp)
    WENKOS_INDIRECT_THUNK(rsp)
    WENKOS_INDIRECT_THUNK(r8)
    WENKOS_INDIRECT_THUNK(r9)
    WENKOS_INDIRECT_THUNK(r10)
    WENKOS_INDIRECT_THUNK(r11)
    WENKOS_INDIRECT_THUNK(r12)
    WENKOS_INDIRECT_THUNK(r13)
    WENKOS_INDIRECT_THUNK(r14)
    WENKOS_INDIRECT_THUNK(r15)
    ".popsection\n");

/* ------------------------------------------------------------------ */
/* printk / panic                                                     */
/* ------------------------------------------------------------------ */

namespace {

/* Linux printk 允许 "<6>" 或 "\0016" 这类日志级别前缀；本内核没有级别字段，剥掉。 */
const char* skip_loglevel(const char* fmt) {
    if (fmt == nullptr) {
        return fmt;
    }
    if (fmt[0] == '<' && fmt[1] >= '0' && fmt[1] <= '7' && fmt[2] == '>') {
        return fmt + 3;
    }
    if (fmt[0] == '\001' && fmt[1] >= '0' && fmt[1] <= '7') {
        return fmt + 2;
    }
    return fmt;
}

/* 串口终端要 CRLF；模块通常只写 '\n'。同时避免 "\r\n" 变成 "\r\r\n"。 */
void emit_printk_text(const char* text, unsigned long len) {
    char out[600];
    unsigned long n = 0;
    for (unsigned long i = 0; i < len && n + 2 < sizeof(out); ++i) {
        const char c = text[i];
        if (c == '\n' && (n == 0 || out[n - 1] != '\r')) {
            out[n++] = '\r';
        }
        out[n++] = c;
    }
    if (n != 0) {
        serial_write(out, n);
    }
}

int vprintk_impl(const char* fmt, va_list ap) {
    char buf[512];
    const unsigned long n =
        klog_vformat(buf, sizeof(buf), fmt != nullptr ? fmt : "", ap);
    const unsigned long used = n < sizeof(buf) ? n : sizeof(buf) - 1;
    const char* text = skip_loglevel(buf);
    emit_printk_text(text, used - static_cast<unsigned long>(text - buf));
    return static_cast<int>(used);
}

} // namespace

extern "C" int printk(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    const int r = vprintk_impl(fmt, ap);
    va_end(ap);
    return r;
}

/* Linux 5.x+ 的 printk 宏实际调用 _printk；两个名字都导出。 */
extern "C" int _printk(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    const int r = vprintk_impl(fmt, ap);
    va_end(ap);
    return r;
}

extern "C" __attribute__((noreturn)) void panic(const char* fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    klog_vformat(buf, sizeof(buf), fmt != nullptr ? fmt : "", ap);
    va_end(ap);
    kernel_panic_msg(buf);
}

extern "C" void __warn_printk(const char* fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    klog_vformat(buf, sizeof(buf), fmt != nullptr ? fmt : "", ap);
    va_end(ap);
    printk("<4>WARNING: %s\n", buf);
}

extern "C" void dump_stack(void) {
    printk("<4>dump_stack: not implemented in WenKernel Linux compat layer\n");
}

/* CONFIG_MODVERSIONS 的 .ko 可能在符号表里留一个未定义的 module_layout
 * （只用于 CRC 校验，不参与重定位）。给它一个永不调用的地址，避免
 * 加载器把它当成缺符号。 */
extern "C" {
unsigned long module_layout_stub = 0;
}

/* static_call 的默认目标（模块未打补丁时可能引用）。 */
extern "C" long __static_call_return0(void) {
    return 0;
}

/* 栈保护：模块若用 -fstack-protector-strong 会引用这两个符号。
 * 守卫值保持 0：函数入口/出口读到同一个值，正常路径不会触发。 */
extern "C" {
unsigned long __stack_chk_guard = 0;
}

extern "C" __attribute__((noreturn)) void __stack_chk_fail(void) {
    kernel_panic_msg("Linux .ko: stack protector canary mismatch");
}

/* ------------------------------------------------------------------ */
/* jiffies                                                            */
/* ------------------------------------------------------------------ */

/* kernel/time/timer.cpp 每个 tick 调 wenkernel_linux_jiffies_tick()。
 * 模块用 jiffies 做超时；HZ 与模块编译期常量可能不同，只保证单调。 */
extern "C" {
volatile unsigned long jiffies = 0;
}

/* kernel/linux/timers.cpp：同一滴答里推进模块的 timer_list。 */
extern "C" void wenkernel_linux_timer_tick(void);

extern "C" void wenkernel_linux_jiffies_tick(void) {
    __atomic_add_fetch(&jiffies, 1UL, __ATOMIC_RELAXED);
    wenkernel_linux_timer_tick();
}

/* ------------------------------------------------------------------ */
/* kmalloc / kfree / vmalloc                                          */
/* ------------------------------------------------------------------ */

namespace {

/* 16 字节头：Rust 堆保证 16 字节对齐，返回给模块的指针仍 16 字节对齐。 */
struct AllocHdr {
    unsigned long long size;
    unsigned long long magic;
};

constexpr unsigned long long kAllocMagic = 0x57454E4B45524E4DULL; /* "WENKERNM" */

inline AllocHdr* header_of(const void* ptr) {
    return reinterpret_cast<AllocHdr*>(
        reinterpret_cast<unsigned char*>(const_cast<void*>(ptr)) -
        sizeof(AllocHdr));
}

} // namespace

extern "C" void* kmalloc(size_t size, unsigned int flags) {
    (void)flags;
    if (size == 0) {
        size = 1;
    }
    if (size > static_cast<size_t>(-1) - sizeof(AllocHdr)) {
        return nullptr;
    }
    unsigned char* raw = wenkernel_kmalloc(size + sizeof(AllocHdr));
    if (raw == nullptr) {
        return nullptr;
    }
    AllocHdr* hdr = reinterpret_cast<AllocHdr*>(raw);
    hdr->size = size;
    hdr->magic = kAllocMagic;
    return raw + sizeof(AllocHdr);
}

extern "C" void kfree(const void* ptr) {
    if (ptr == nullptr) {
        return;
    }
    AllocHdr* hdr = header_of(ptr);
    if (hdr->magic != kAllocMagic) {
        printk("<3>kfree: pointer %p was not returned by kmalloc\n", ptr);
        return;
    }
    hdr->magic = 0;
    wenkernel_kfree(hdr);
}

extern "C" size_t ksize(const void* ptr) {
    if (ptr == nullptr) {
        return 0;
    }
    const AllocHdr* hdr = header_of(ptr);
    return hdr->magic == kAllocMagic ? static_cast<size_t>(hdr->size) : 0;
}

extern "C" void* kzalloc(size_t size, unsigned int flags) {
    void* p = kmalloc(size, flags);
    if (p != nullptr) {
        memset(p, 0, size);
    }
    return p;
}

extern "C" void* kcalloc(size_t count, size_t size, unsigned int flags) {
    if (size != 0 && count > static_cast<size_t>(-1) / size) {
        return nullptr;
    }
    return kzalloc(count * size, flags);
}

extern "C" void* kmalloc_array(size_t count, size_t size, unsigned int flags) {
    if (size != 0 && count > static_cast<size_t>(-1) / size) {
        return nullptr;
    }
    return kmalloc(count * size, flags);
}

extern "C" void* krealloc(const void* ptr, size_t new_size, unsigned int flags) {
    if (ptr == nullptr) {
        return kmalloc(new_size, flags);
    }
    if (new_size == 0) {
        kfree(ptr);
        return nullptr;
    }
    const size_t old_size = ksize(ptr);
    void* fresh = kmalloc(new_size, flags);
    if (fresh == nullptr) {
        return nullptr;
    }
    memcpy(fresh, ptr, old_size < new_size ? old_size : new_size);
    kfree(ptr);
    return fresh;
}

/* 新内核 kmalloc 常内联成 __kmalloc / kmalloc_trace / kmalloc_node。 */
extern "C" void* __kmalloc(size_t size, unsigned int flags) {
    return kmalloc(size, flags);
}

extern "C" void* __kmalloc_node(size_t size, unsigned int flags, int node) {
    (void)node;
    return kmalloc(size, flags);
}

extern "C" void* kmalloc_node(size_t size, unsigned int flags, int node) {
    (void)node;
    return kmalloc(size, flags);
}

extern "C" void* kmalloc_trace(void* cache, unsigned int flags, size_t size) {
    (void)cache;
    return kmalloc(size, flags);
}

extern "C" void kfree_sensitive(const void* ptr) {
    if (ptr != nullptr) {
        const size_t n = ksize(ptr);
        memset(const_cast<void*>(ptr), 0, n);
    }
    kfree(ptr);
}

extern "C" void* vmalloc(unsigned long size) {
    return kmalloc(size, 0);
}

extern "C" void* vzalloc(unsigned long size) {
    return kzalloc(size, 0);
}

extern "C" void vfree(const void* ptr) {
    kfree(ptr);
}

/* __get_free_pages 返回恒等映射低地址，模块可直接当指针用。
 * 上限 1 GiB 与恒等映射范围一致；超过即失败（QEMU 256 MiB 足够）。 */
extern "C" unsigned long __get_free_pages(unsigned int gfp, unsigned int order) {
    (void)gfp;
    return wenkernel::mm::pmm_alloc_pages_below(0x40000000ULL, order);
}

extern "C" unsigned long get_zeroed_page(unsigned int gfp) {
    const unsigned long p = __get_free_pages(gfp, 0);
    if (p != 0) {
        memset(reinterpret_cast<void*>(p), 0, 4096);
    }
    return p;
}

extern "C" void free_pages(unsigned long addr, unsigned int order) {
    if (addr != 0) {
        wenkernel::mm::pmm_release_pages(addr, order);
    }
}

/* ------------------------------------------------------------------ */
/* C 字符串 / 格式化                                                  */
/* ------------------------------------------------------------------ */

extern "C" size_t strlen(const char* s) {
    size_t n = 0;
    if (s != nullptr) {
        while (s[n] != '\0') {
            ++n;
        }
    }
    return n;
}

extern "C" size_t strnlen(const char* s, size_t max) {
    size_t n = 0;
    if (s != nullptr) {
        while (n < max && s[n] != '\0') {
            ++n;
        }
    }
    return n;
}

extern "C" int strcmp(const char* a, const char* b) {
    if (a == b) {
        return 0;
    }
    if (a == nullptr) {
        return -1;
    }
    if (b == nullptr) {
        return 1;
    }
    while (*a != '\0' && *a == *b) {
        ++a;
        ++b;
    }
    return static_cast<unsigned char>(*a) - static_cast<unsigned char>(*b);
}

extern "C" int strncmp(const char* a, const char* b, size_t n) {
    while (n != 0 && *a != '\0' && *a == *b) {
        ++a;
        ++b;
        --n;
    }
    if (n == 0) {
        return 0;
    }
    return static_cast<unsigned char>(*a) - static_cast<unsigned char>(*b);
}

extern "C" int strcasecmp(const char* a, const char* b) {
    auto lower = [](unsigned char c) -> unsigned char {
        return (c >= 'A' && c <= 'Z') ? static_cast<unsigned char>(c + 32) : c;
    };
    while (*a != '\0' && lower(static_cast<unsigned char>(*a)) ==
                              lower(static_cast<unsigned char>(*b))) {
        ++a;
        ++b;
    }
    return static_cast<int>(lower(static_cast<unsigned char>(*a))) -
           static_cast<int>(lower(static_cast<unsigned char>(*b)));
}

extern "C" char* strcpy(char* dst, const char* src) {
    char* out = dst;
    while ((*dst++ = *src++) != '\0') {
    }
    return out;
}

extern "C" char* strncpy(char* dst, const char* src, size_t n) {
    char* out = dst;
    while (n != 0 && *src != '\0') {
        *dst++ = *src++;
        --n;
    }
    while (n != 0) {
        *dst++ = '\0';
        --n;
    }
    return out;
}

extern "C" size_t strlcpy(char* dst, const char* src, size_t size) {
    const size_t len = strlen(src);
    if (size != 0) {
        const size_t copy = len < size - 1 ? len : size - 1;
        memcpy(dst, src, copy);
        dst[copy] = '\0';
    }
    return len;
}

/* Linux 的 strscpy 返回拷贝长度或 -E2BIG。 */
extern "C" long strscpy(char* dst, const char* src, size_t size) {
    const size_t len = strlen(src);
    if (size == 0) {
        return -7; /* -E2BIG */
    }
    if (len >= size) {
        const size_t copy = size - 1;
        memcpy(dst, src, copy);
        dst[copy] = '\0';
        return -7;
    }
    memcpy(dst, src, len + 1);
    return static_cast<long>(len);
}

extern "C" char* strchr(const char* s, int c) {
    if (s == nullptr) {
        return nullptr;
    }
    const char ch = static_cast<char>(c);
    while (*s != '\0') {
        if (*s == ch) {
            return const_cast<char*>(s);
        }
        ++s;
    }
    return ch == '\0' ? const_cast<char*>(s) : nullptr;
}

extern "C" char* strrchr(const char* s, int c) {
    if (s == nullptr) {
        return nullptr;
    }
    const char ch = static_cast<char>(c);
    const char* last = nullptr;
    while (*s != '\0') {
        if (*s == ch) {
            last = s;
        }
        ++s;
    }
    if (ch == '\0') {
        return const_cast<char*>(s);
    }
    return const_cast<char*>(last);
}

extern "C" char* strstr(const char* haystack, const char* needle) {
    if (haystack == nullptr || needle == nullptr) {
        return nullptr;
    }
    if (*needle == '\0') {
        return const_cast<char*>(haystack);
    }
    for (; *haystack != '\0'; ++haystack) {
        const char* h = haystack;
        const char* n = needle;
        while (*h != '\0' && *n != '\0' && *h == *n) {
            ++h;
            ++n;
        }
        if (*n == '\0') {
            return const_cast<char*>(haystack);
        }
    }
    return nullptr;
}

extern "C" void* memchr(const void* s, int c, size_t n) {
    const unsigned char* p = static_cast<const unsigned char*>(s);
    const unsigned char ch = static_cast<unsigned char>(c);
    for (size_t i = 0; i < n; ++i) {
        if (p[i] == ch) {
            return const_cast<unsigned char*>(p + i);
        }
    }
    return nullptr;
}

extern "C" int vsnprintf(char* buf, size_t size, const char* fmt, va_list ap) {
    return static_cast<int>(
        klog_vformat(buf, size, fmt != nullptr ? fmt : "", ap));
}

extern "C" int snprintf(char* buf, size_t size, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    const int r = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return r;
}

/* scnprintf 返回实际写入长度（vsnprintf 的“应写长度”语义在这里不区分）。 */
extern "C" int scnprintf(char* buf, size_t size, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    const int r = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return r;
}

/* sprintf 无界；模块里通常只拼短串。用 1 KiB 临时缓冲兜底。 */
extern "C" int sprintf(char* buf, const char* fmt, ...) {
    char tmp[1024];
    va_list ap;
    va_start(ap, fmt);
    const unsigned long n = klog_vformat(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    const unsigned long copy = n < sizeof(tmp) ? n : sizeof(tmp) - 1;
    memcpy(buf, tmp, copy);
    buf[copy] = '\0';
    return static_cast<int>(copy);
}

/* ------------------------------------------------------------------ */
/* 模块引用计数（本内核由加载器统一管理，模块侧只做空操作）           */
/* ------------------------------------------------------------------ */

extern "C" bool try_module_get(void* module) {
    (void)module;
    return true;
}

extern "C" void module_put(void* module) {
    (void)module;
}

extern "C" void __module_get(void* module) {
    (void)module;
}

/* 模块引用计数 / 模块参数（M29 阶段 B：参数 ops 现在是真实现，
 * 见 kernel/linux/params.cpp）。锁/定时器/工作队列的实现在 kernel/linux/，
 * 这里只做「符号名 → 内核地址」的登记，统一在本函数末尾调用。 */
namespace {
void add_symbol(const char* name, const void* addr);
} // namespace

static void register_stage_b_symbols(void) {
    add_symbol("try_module_get", reinterpret_cast<const void*>(try_module_get));
    add_symbol("module_put", reinterpret_cast<const void*>(module_put));
    add_symbol("__module_get", reinterpret_cast<const void*>(__module_get));
    add_symbol("param_ops_byte",
               reinterpret_cast<const void*>(&param_ops_byte));
    add_symbol("param_ops_short",
               reinterpret_cast<const void*>(&param_ops_short));
    add_symbol("param_ops_ushort",
               reinterpret_cast<const void*>(&param_ops_ushort));
    add_symbol("param_ops_int", reinterpret_cast<const void*>(&param_ops_int));
    add_symbol("param_ops_uint", reinterpret_cast<const void*>(&param_ops_uint));
    add_symbol("param_ops_long", reinterpret_cast<const void*>(&param_ops_long));
    add_symbol("param_ops_ulong",
               reinterpret_cast<const void*>(&param_ops_ulong));
    add_symbol("param_ops_charp",
               reinterpret_cast<const void*>(&param_ops_charp));
    add_symbol("param_ops_bool", reinterpret_cast<const void*>(&param_ops_bool));
    add_symbol("param_ops_bool_enable_only",
               reinterpret_cast<const void*>(&param_ops_bool_enable_only));
    add_symbol("param_ops_invbool",
               reinterpret_cast<const void*>(&param_ops_invbool));
    add_symbol("param_ops_string",
               reinterpret_cast<const void*>(&param_ops_string));
    add_symbol("param_array_ops",
               reinterpret_cast<const void*>(&param_array_ops));

    /* 参数解析辅助 */
    add_symbol("kstrtoull", reinterpret_cast<const void*>(kstrtoull));
    add_symbol("kstrtoll", reinterpret_cast<const void*>(kstrtoll));
    add_symbol("kstrtoul", reinterpret_cast<const void*>(kstrtoul));
    add_symbol("kstrtol", reinterpret_cast<const void*>(kstrtol));
    add_symbol("kstrtouint", reinterpret_cast<const void*>(kstrtouint));
    add_symbol("kstrtoint", reinterpret_cast<const void*>(kstrtoint));
    add_symbol("kstrtobool", reinterpret_cast<const void*>(kstrtobool));
    add_symbol("kstrtou8", reinterpret_cast<const void*>(kstrtou8));
    add_symbol("kstrtos8", reinterpret_cast<const void*>(kstrtos8));
    add_symbol("kstrtou16", reinterpret_cast<const void*>(kstrtou16));
    add_symbol("kstrtos16", reinterpret_cast<const void*>(kstrtos16));
    add_symbol("kstrtou32", reinterpret_cast<const void*>(kstrtou32));
    add_symbol("kstrtos32", reinterpret_cast<const void*>(kstrtos32));

    /* mutex / rwsem / semaphore / completion（kernel/linux/locks.cpp） */
    add_symbol("mutex_init", reinterpret_cast<const void*>(mutex_init));
    add_symbol("__mutex_init", reinterpret_cast<const void*>(__mutex_init));
    add_symbol("mutex_lock", reinterpret_cast<const void*>(mutex_lock));
    add_symbol("mutex_lock_nested",
               reinterpret_cast<const void*>(mutex_lock_nested));
    add_symbol("mutex_lock_io", reinterpret_cast<const void*>(mutex_lock_io));
    add_symbol("mutex_lock_io_nested",
               reinterpret_cast<const void*>(mutex_lock_io_nested));
    add_symbol("mutex_lock_interruptible",
               reinterpret_cast<const void*>(mutex_lock_interruptible));
    add_symbol("mutex_lock_interruptible_nested",
               reinterpret_cast<const void*>(mutex_lock_interruptible_nested));
    add_symbol("mutex_lock_killable",
               reinterpret_cast<const void*>(mutex_lock_killable));
    add_symbol("mutex_lock_killable_nested",
               reinterpret_cast<const void*>(mutex_lock_killable_nested));
    add_symbol("mutex_unlock", reinterpret_cast<const void*>(mutex_unlock));
    add_symbol("mutex_trylock", reinterpret_cast<const void*>(mutex_trylock));
    add_symbol("mutex_is_locked",
               reinterpret_cast<const void*>(mutex_is_locked));
    add_symbol("mutex_destroy", reinterpret_cast<const void*>(mutex_destroy));

    add_symbol("__init_rwsem", reinterpret_cast<const void*>(__init_rwsem));
    add_symbol("down_read", reinterpret_cast<const void*>(down_read));
    add_symbol("down_write", reinterpret_cast<const void*>(down_write));
    add_symbol("up_read", reinterpret_cast<const void*>(up_read));
    add_symbol("up_write", reinterpret_cast<const void*>(up_write));
    add_symbol("downgrade_write",
               reinterpret_cast<const void*>(downgrade_write));
    add_symbol("__down_read", reinterpret_cast<const void*>(__down_read));
    add_symbol("__down_write", reinterpret_cast<const void*>(__down_write));
    add_symbol("__down_read_trylock",
               reinterpret_cast<const void*>(__down_read_trylock));
    add_symbol("__down_write_trylock",
               reinterpret_cast<const void*>(__down_write_trylock));

    add_symbol("sema_init", reinterpret_cast<const void*>(sema_init));
    add_symbol("down", reinterpret_cast<const void*>(down));
    add_symbol("down_interruptible",
               reinterpret_cast<const void*>(down_interruptible));
    add_symbol("down_killable", reinterpret_cast<const void*>(down_killable));
    add_symbol("down_timeout", reinterpret_cast<const void*>(down_timeout));
    add_symbol("down_trylock", reinterpret_cast<const void*>(down_trylock));
    add_symbol("up", reinterpret_cast<const void*>(up));

    add_symbol("init_completion", reinterpret_cast<const void*>(init_completion));
    add_symbol("__init_completion",
               reinterpret_cast<const void*>(__init_completion));
    add_symbol("reinit_completion",
               reinterpret_cast<const void*>(reinit_completion));
    add_symbol("complete", reinterpret_cast<const void*>(complete));
    add_symbol("complete_all", reinterpret_cast<const void*>(complete_all));
    add_symbol("wait_for_completion",
               reinterpret_cast<const void*>(wait_for_completion));
    add_symbol("wait_for_completion_timeout",
               reinterpret_cast<const void*>(wait_for_completion_timeout));
    add_symbol("wait_for_completion_io_timeout",
               reinterpret_cast<const void*>(wait_for_completion_io_timeout));
    add_symbol("wait_for_completion_io",
               reinterpret_cast<const void*>(wait_for_completion_io));
    add_symbol("wait_for_completion_interruptible",
               reinterpret_cast<const void*>(wait_for_completion_interruptible));
    add_symbol(
        "wait_for_completion_interruptible_timeout",
        reinterpret_cast<const void*>(wait_for_completion_interruptible_timeout));
    add_symbol("wait_for_completion_killable",
               reinterpret_cast<const void*>(wait_for_completion_killable));
    add_symbol("try_wait_for_completion",
               reinterpret_cast<const void*>(try_wait_for_completion));
    add_symbol("completion_done",
               reinterpret_cast<const void*>(completion_done));

    /* spinlock / rwlock（共享的 cli 实现，见 kernel/linux/locks.cpp） */
    add_symbol("__raw_spin_lock_init",
               reinterpret_cast<const void*>(__raw_spin_lock_init));
    add_symbol("_raw_spin_lock", reinterpret_cast<const void*>(_raw_spin_lock));
    add_symbol("_raw_spin_lock_irq",
               reinterpret_cast<const void*>(_raw_spin_lock_irq));
    add_symbol("_raw_spin_lock_irqsave",
               reinterpret_cast<const void*>(_raw_spin_lock_irqsave));
    add_symbol("_raw_spin_lock_bh",
               reinterpret_cast<const void*>(_raw_spin_lock_bh));
    add_symbol("_raw_spin_trylock",
               reinterpret_cast<const void*>(_raw_spin_trylock));
    add_symbol("_raw_spin_unlock",
               reinterpret_cast<const void*>(_raw_spin_unlock));
    add_symbol("_raw_spin_unlock_irq",
               reinterpret_cast<const void*>(_raw_spin_unlock_irq));
    add_symbol("_raw_spin_unlock_irqrestore",
               reinterpret_cast<const void*>(_raw_spin_unlock_irqrestore));
    add_symbol("_raw_spin_unlock_bh",
               reinterpret_cast<const void*>(_raw_spin_unlock_bh));
    add_symbol("native_queued_spin_lock_slowpath",
               reinterpret_cast<const void*>(native_queued_spin_lock_slowpath));
    add_symbol("queued_spin_lock_slowpath",
               reinterpret_cast<const void*>(queued_spin_lock_slowpath));
    add_symbol("__rwlock_init", reinterpret_cast<const void*>(__rwlock_init));
    add_symbol("_raw_read_lock", reinterpret_cast<const void*>(_raw_read_lock));
    add_symbol("_raw_read_unlock",
               reinterpret_cast<const void*>(_raw_read_unlock));
    add_symbol("_raw_write_lock", reinterpret_cast<const void*>(_raw_write_lock));
    add_symbol("_raw_write_unlock",
               reinterpret_cast<const void*>(_raw_write_unlock));
    add_symbol("_raw_read_lock_irqsave",
               reinterpret_cast<const void*>(_raw_read_lock_irqsave));
    add_symbol("_raw_read_unlock_irqrestore",
               reinterpret_cast<const void*>(_raw_read_unlock_irqrestore));
    add_symbol("_raw_write_lock_irqsave",
               reinterpret_cast<const void*>(_raw_write_lock_irqsave));
    add_symbol("_raw_write_unlock_irqrestore",
               reinterpret_cast<const void*>(_raw_write_unlock_irqrestore));

    /* 定时器（kernel/linux/timers.cpp），7.x 正名在前、6.x 别名在后 */
    add_symbol("timer_init_key", reinterpret_cast<const void*>(timer_init_key));
    add_symbol("timer_delete", reinterpret_cast<const void*>(timer_delete));
    add_symbol("timer_delete_sync",
               reinterpret_cast<const void*>(timer_delete_sync));
    add_symbol("timer_delete_sync_try",
               reinterpret_cast<const void*>(timer_delete_sync_try));
    add_symbol("timer_shutdown_sync",
               reinterpret_cast<const void*>(timer_shutdown_sync));
    add_symbol("timer_shutdown", reinterpret_cast<const void*>(timer_shutdown));
    add_symbol("mod_timer_pending",
               reinterpret_cast<const void*>(mod_timer_pending));
    add_symbol("timer_reduce", reinterpret_cast<const void*>(timer_reduce));
    add_symbol("add_timer_local", reinterpret_cast<const void*>(add_timer_local));
    add_symbol("add_timer_global",
               reinterpret_cast<const void*>(add_timer_global));
    add_symbol("__init_timer", reinterpret_cast<const void*>(__init_timer));
    add_symbol("__init_timer_key",
               reinterpret_cast<const void*>(__init_timer_key));
    add_symbol("init_timer_key", reinterpret_cast<const void*>(init_timer_key));
    add_symbol("timer_setup", reinterpret_cast<const void*>(timer_setup));
    add_symbol("mod_timer", reinterpret_cast<const void*>(mod_timer));
    add_symbol("add_timer", reinterpret_cast<const void*>(add_timer));
    add_symbol("add_timer_on", reinterpret_cast<const void*>(add_timer_on));
    add_symbol("timer_pending", reinterpret_cast<const void*>(timer_pending));
    add_symbol("del_timer", reinterpret_cast<const void*>(del_timer));
    add_symbol("del_timer_sync", reinterpret_cast<const void*>(del_timer_sync));
    add_symbol("get_jiffies_64", reinterpret_cast<const void*>(get_jiffies_64));
    add_symbol("msecs_to_jiffies",
               reinterpret_cast<const void*>(msecs_to_jiffies));
    add_symbol("round_jiffies", reinterpret_cast<const void*>(round_jiffies));
    add_symbol("round_jiffies_relative",
               reinterpret_cast<const void*>(round_jiffies_relative));
    add_symbol("round_jiffies_up", reinterpret_cast<const void*>(round_jiffies_up));
    add_symbol("round_jiffies_up_relative",
               reinterpret_cast<const void*>(round_jiffies_up_relative));

    /* 工作队列 / delayed_work（kernel/linux/workqueue.cpp） */
    add_symbol("queue_work", reinterpret_cast<const void*>(queue_work));
    add_symbol("schedule_work", reinterpret_cast<const void*>(schedule_work));
    add_symbol("mod_delayed_work",
               reinterpret_cast<const void*>(mod_delayed_work));
    add_symbol("schedule_delayed_work",
               reinterpret_cast<const void*>(schedule_delayed_work));
    add_symbol("cancel_work_sync",
               reinterpret_cast<const void*>(cancel_work_sync));
    add_symbol("cancel_delayed_work",
               reinterpret_cast<const void*>(cancel_delayed_work));
    add_symbol("cancel_delayed_work_sync",
               reinterpret_cast<const void*>(cancel_delayed_work_sync));
    add_symbol("flush_work", reinterpret_cast<const void*>(flush_work));
    add_symbol("flush_workqueue", reinterpret_cast<const void*>(flush_workqueue));
    add_symbol("destroy_workqueue",
               reinterpret_cast<const void*>(destroy_workqueue));
    add_symbol("alloc_workqueue", reinterpret_cast<const void*>(alloc_workqueue));
    add_symbol("system_wq",
               reinterpret_cast<void*>(const_cast<struct workqueue_struct**>(
                   &system_wq)));
    add_symbol("system_highpri_wq",
               reinterpret_cast<void*>(&system_highpri_wq));
    add_symbol("system_long_wq", reinterpret_cast<void*>(&system_long_wq));
    add_symbol("system_unbound_wq",
               reinterpret_cast<void*>(&system_unbound_wq));
    add_symbol("system_freezable_wq",
               reinterpret_cast<void*>(&system_freezable_wq));
    add_symbol("system_power_efficient_wq",
               reinterpret_cast<void*>(&system_power_efficient_wq));

    /* 时间 / 调度（kernel/linux/sched_bridge.cpp） */
    add_symbol("msleep", reinterpret_cast<const void*>(msleep));
    add_symbol("msleep_interruptible",
               reinterpret_cast<const void*>(msleep_interruptible));
    add_symbol("ssleep", reinterpret_cast<const void*>(ssleep));
    add_symbol("usleep_range", reinterpret_cast<const void*>(usleep_range));
    add_symbol("schedule", reinterpret_cast<const void*>(::schedule));
    add_symbol("cond_resched", reinterpret_cast<const void*>(cond_resched));
    add_symbol("yield", reinterpret_cast<const void*>(::yield));
}

/* ------------------------------------------------------------------ */
/* 注册                                                               */
/* ------------------------------------------------------------------ */

namespace {

void add_symbol(const char* name, const void* addr) {
    (void)wenkernel_kallsyms_add(
        reinterpret_cast<const unsigned char*>(name),
        reinterpret_cast<unsigned long long>(addr));
}

} // namespace

extern "C" void wenkernel_linux_exports_init(void) {
    /* printk / 诊断 */
    add_symbol("printk", reinterpret_cast<const void*>(printk));
    add_symbol("_printk", reinterpret_cast<const void*>(_printk));
    add_symbol("panic", reinterpret_cast<const void*>(panic));
    add_symbol("__warn_printk", reinterpret_cast<const void*>(__warn_printk));
    add_symbol("dump_stack", reinterpret_cast<const void*>(dump_stack));
    add_symbol("module_layout",
               reinterpret_cast<void*>(&module_layout_stub));
    add_symbol("__static_call_return0",
               reinterpret_cast<const void*>(__static_call_return0));

    /* 内存 */
    add_symbol("kmalloc", reinterpret_cast<const void*>(kmalloc));
    add_symbol("__kmalloc", reinterpret_cast<const void*>(__kmalloc));
    add_symbol("__kmalloc_node", reinterpret_cast<const void*>(__kmalloc_node));
    add_symbol("kmalloc_node", reinterpret_cast<const void*>(kmalloc_node));
    add_symbol("kmalloc_trace", reinterpret_cast<const void*>(kmalloc_trace));
    add_symbol("kmalloc_array", reinterpret_cast<const void*>(kmalloc_array));
    add_symbol("kzalloc", reinterpret_cast<const void*>(kzalloc));
    add_symbol("kcalloc", reinterpret_cast<const void*>(kcalloc));
    add_symbol("kfree", reinterpret_cast<const void*>(kfree));
    add_symbol("kfree_sensitive", reinterpret_cast<const void*>(kfree_sensitive));
    add_symbol("krealloc", reinterpret_cast<const void*>(krealloc));
    add_symbol("ksize", reinterpret_cast<const void*>(ksize));
    add_symbol("vmalloc", reinterpret_cast<const void*>(vmalloc));
    add_symbol("vzalloc", reinterpret_cast<const void*>(vzalloc));
    add_symbol("vfree", reinterpret_cast<const void*>(vfree));
    add_symbol("__get_free_pages", reinterpret_cast<const void*>(__get_free_pages));
    add_symbol("get_zeroed_page", reinterpret_cast<const void*>(get_zeroed_page));
    add_symbol("free_pages", reinterpret_cast<const void*>(free_pages));

    /* 字符串 / 格式化 */
    add_symbol("memcpy", reinterpret_cast<const void*>(memcpy));
    add_symbol("memmove", reinterpret_cast<const void*>(memmove));
    add_symbol("memset", reinterpret_cast<const void*>(memset));
    add_symbol("memcmp", reinterpret_cast<const void*>(memcmp));
    add_symbol("memchr", reinterpret_cast<const void*>(memchr));
    add_symbol("strlen", reinterpret_cast<const void*>(strlen));
    add_symbol("strnlen", reinterpret_cast<const void*>(strnlen));
    add_symbol("strcmp", reinterpret_cast<const void*>(strcmp));
    add_symbol("strncmp", reinterpret_cast<const void*>(strncmp));
    add_symbol("strcasecmp", reinterpret_cast<const void*>(strcasecmp));
    add_symbol("strcpy", reinterpret_cast<const void*>(strcpy));
    add_symbol("strncpy", reinterpret_cast<const void*>(strncpy));
    add_symbol("strlcpy", reinterpret_cast<const void*>(strlcpy));
    add_symbol("strscpy", reinterpret_cast<const void*>(strscpy));
    add_symbol("strchr", reinterpret_cast<const void*>(strchr));
    add_symbol("strrchr", reinterpret_cast<const void*>(strrchr));
    add_symbol("strstr", reinterpret_cast<const void*>(strstr));
    add_symbol("snprintf", reinterpret_cast<const void*>(snprintf));
    add_symbol("vsnprintf", reinterpret_cast<const void*>(vsnprintf));
    add_symbol("scnprintf", reinterpret_cast<const void*>(scnprintf));
    add_symbol("sprintf", reinterpret_cast<const void*>(sprintf));

    /* 时间 / 栈保护 */
    add_symbol("jiffies",
               reinterpret_cast<void*>(const_cast<unsigned long*>(&jiffies)));
    add_symbol("__stack_chk_guard", reinterpret_cast<void*>(&__stack_chk_guard));
    add_symbol("__stack_chk_fail",
               reinterpret_cast<const void*>(__stack_chk_fail));

    /* 编译器 thunk */
    add_symbol("__fentry__", reinterpret_cast<const void*>(__fentry__));
    add_symbol("__x86_return_thunk",
               reinterpret_cast<const void*>(__x86_return_thunk));
    /* AMD SRSO 缓解的别名；对普通模块等价于 ret。 */
    add_symbol("srso_alias_return_thunk",
               reinterpret_cast<const void*>(__x86_return_thunk));
    add_symbol("srso_safe_ret",
               reinterpret_cast<const void*>(__x86_return_thunk));
    add_symbol("__x86_indirect_thunk_rax",
               reinterpret_cast<const void*>(__x86_indirect_thunk_rax));
    add_symbol("__x86_indirect_thunk_rbx",
               reinterpret_cast<const void*>(__x86_indirect_thunk_rbx));
    add_symbol("__x86_indirect_thunk_rcx",
               reinterpret_cast<const void*>(__x86_indirect_thunk_rcx));
    add_symbol("__x86_indirect_thunk_rdx",
               reinterpret_cast<const void*>(__x86_indirect_thunk_rdx));
    add_symbol("__x86_indirect_thunk_rsi",
               reinterpret_cast<const void*>(__x86_indirect_thunk_rsi));
    add_symbol("__x86_indirect_thunk_rdi",
               reinterpret_cast<const void*>(__x86_indirect_thunk_rdi));
    add_symbol("__x86_indirect_thunk_rbp",
               reinterpret_cast<const void*>(__x86_indirect_thunk_rbp));
    add_symbol("__x86_indirect_thunk_rsp",
               reinterpret_cast<const void*>(__x86_indirect_thunk_rsp));
    add_symbol("__x86_indirect_thunk_r8",
               reinterpret_cast<const void*>(__x86_indirect_thunk_r8));
    add_symbol("__x86_indirect_thunk_r9",
               reinterpret_cast<const void*>(__x86_indirect_thunk_r9));
    add_symbol("__x86_indirect_thunk_r10",
               reinterpret_cast<const void*>(__x86_indirect_thunk_r10));
    add_symbol("__x86_indirect_thunk_r11",
               reinterpret_cast<const void*>(__x86_indirect_thunk_r11));
    add_symbol("__x86_indirect_thunk_r12",
               reinterpret_cast<const void*>(__x86_indirect_thunk_r12));
    add_symbol("__x86_indirect_thunk_r13",
               reinterpret_cast<const void*>(__x86_indirect_thunk_r13));
    add_symbol("__x86_indirect_thunk_r14",
               reinterpret_cast<const void*>(__x86_indirect_thunk_r14));
    add_symbol("__x86_indirect_thunk_r15",
               reinterpret_cast<const void*>(__x86_indirect_thunk_r15));

    /* 模块引用计数 / 模块参数：见文件上方 register_stage_b_symbols()。 */
    register_stage_b_symbols();
}
