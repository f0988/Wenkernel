/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kernel/lib/klog.h"

#include "arch/x86_64/apic/lapic.h"
#include "kernel/lib/memory.h"
#include "kernel/sched/task.h"
#include "kernel/time/timer.h"

#include <stddef.h>
#include <stdint.h>

extern "C" {
void serial_write_str(const char* s);
void serial_write(const char* s, unsigned long len);
void serial_write_dec(unsigned long long value);
void serial_putchar(char c);
}

namespace {

constexpr unsigned long kRingSize = 64UL * 1024UL;
constexpr unsigned long kRingDumpMax = 8UL * 1024UL;
static_assert((kRingSize & (kRingSize - 1)) == 0, "klog ring size must be a power of two");
constexpr unsigned long kRingMask = kRingSize - 1;

char g_ring[kRingSize];
unsigned long g_ring_head = 0;  /* 最旧字节的位置 */
unsigned long g_ring_count = 0; /* 有效字节数 */
int g_ring_suspend = 0;

int g_level = KLOG_INFO;
char g_modules[128] = {0};

/* ---- 小型字符串工具（内核无 libc） ---- */

unsigned long k_strlen(const char* s) {
    unsigned long n = 0;
    if (!s) {
        return 0;
    }
    while (s[n]) {
        ++n;
    }
    return n;
}

int k_streq(const char* a, const char* b) {
    if (!a || !b) {
        return a == b;
    }
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return *a == *b;
}

int k_strncmp(const char* a, const char* b, unsigned long n) {
    for (unsigned long i = 0; i < n; ++i) {
        if (a[i] != b[i]) {
            return (unsigned char)a[i] - (unsigned char)b[i];
        }
        if (a[i] == '\0') {
            return 0;
        }
    }
    return 0;
}

void k_strlcpy(char* dst, const char* src, unsigned long cap) {
    if (!dst || cap == 0) {
        return;
    }
    unsigned long i = 0;
    if (src) {
        for (; i + 1 < cap && src[i]; ++i) {
            dst[i] = src[i];
        }
    }
    dst[i] = '\0';
}

/* ---- 格式化 ---- */

char* put_char(char* p, char* end, char c) {
    if (p < end) {
        *p++ = c;
    }
    return p;
}

char* put_fill(char* p, char* end, char c, unsigned long count) {
    const unsigned long avail = (unsigned long)(end - p);
    const unsigned long n = count < avail ? count : avail;
    if (n != 0) {
        memset(p, c, n);
        p += n;
    }
    return p;
}

char* put_str(char* p, char* end, const char* s, unsigned long len) {
    const unsigned long avail = (unsigned long)(end - p);
    const unsigned long n = len < avail ? len : avail;
    if (n != 0) {
        memcpy(p, s, n);
        p += n;
    }
    return p;
}

unsigned long format_impl(char* out, unsigned long cap, const char* fmt, va_list ap) {
    if (!out || cap == 0) {
        return 0;
    }
    if (!fmt) {
        out[0] = '\0';
        return 0;
    }

    const char digits_lower[] = "0123456789abcdef";
    const char digits_upper[] = "0123456789ABCDEF";

    char* p = out;
    char* end = out + cap - 1;

    while (*fmt) {
        if (*fmt != '%') {
            const char* start = fmt;
            while (*fmt && *fmt != '%') {
                ++fmt;
            }
            p = put_str(p, end, start, (unsigned long)(fmt - start));
            continue;
        }

        ++fmt;
        if (*fmt == '\0') {
            p = put_char(p, end, '%');
            break;
        }

        int left = 0;
        int zero = 0;
        if (*fmt == '-') {
            left = 1;
            ++fmt;
        }
        if (*fmt == '0') {
            zero = 1;
            ++fmt;
        }

        int width = 0;
        while (*fmt >= '0' && *fmt <= '9') {
            if (width < 64) {
                width = width * 10 + (*fmt - '0');
            }
            ++fmt;
        }

        int longs = 0;
        if (*fmt == 'l') {
            ++longs;
            ++fmt;
            if (*fmt == 'l') {
                ++longs;
                ++fmt;
            }
        } else if (*fmt == 'z' || *fmt == 't') {
            longs = 1;
            ++fmt;
        }

        char conv = *fmt;
        if (conv == '\0') {
            p = put_char(p, end, '%');
            break;
        }
        ++fmt;

        char tmp[96];
        const char* str = nullptr;
        unsigned long str_len = 0;

        if (conv == '%') {
            tmp[0] = '%';
            tmp[1] = '\0';
            str = tmp;
            str_len = 1;
        } else if (conv == 's') {
            str = va_arg(ap, const char*);
            if (!str) {
                str = "(null)";
            }
            str_len = k_strlen(str);
        } else if (conv == 'c') {
            tmp[0] = (char)va_arg(ap, int);
            tmp[1] = '\0';
            str = tmp;
            str_len = 1;
        } else if (conv == 'd' || conv == 'i' || conv == 'u' || conv == 'x' ||
                   conv == 'X' || conv == 'p') {
            unsigned long long value = 0;
            int negative = 0;
            unsigned base = 10;
            const char* prefix = nullptr;
            unsigned prefix_len = 0;

            if (conv == 'p') {
                value = (unsigned long long)(uintptr_t)va_arg(ap, void*);
                base = 16;
                prefix = "0x";
                prefix_len = 2;
                zero = 1;
                if (width < 18) {
                    width = 18;
                }
            } else {
                if (conv == 'd' || conv == 'i') {
                    long long signed_value;
                    if (longs >= 2) {
                        signed_value = va_arg(ap, long long);
                    } else if (longs == 1) {
                        signed_value = va_arg(ap, long);
                    } else {
                        signed_value = va_arg(ap, int);
                    }
                    if (signed_value < 0) {
                        negative = 1;
                        /* 避免 -LLONG_MIN 溢出 */
                        value = (unsigned long long)(-(signed_value + 1)) + 1ULL;
                    } else {
                        value = (unsigned long long)signed_value;
                    }
                } else {
                    if (longs >= 2) {
                        value = va_arg(ap, unsigned long long);
                    } else if (longs == 1) {
                        value = va_arg(ap, unsigned long);
                    } else {
                        value = va_arg(ap, unsigned int);
                    }
                    base = (conv == 'x' || conv == 'X') ? 16 : 10;
                }
            }

            const char* digits = (conv == 'X') ? digits_upper : digits_lower;
            char reversed[24];
            int n = 0;
            if (value == 0) {
                reversed[n++] = '0';
            } else {
                while (value != 0 && n < (int)sizeof(reversed)) {
                    reversed[n++] = digits[value % base];
                    value /= base;
                }
            }

            char* q = tmp;
            char sign = negative ? '-' : '\0';
            unsigned long total = (unsigned long)n + prefix_len + (negative ? 1UL : 0UL);
            unsigned long pad = (width > 0 && (unsigned long)width > total)
                                    ? (unsigned long)width - total
                                    : 0;

            if (!left && !zero) {
                memset(q, ' ', pad);
                q += pad;
            }
            if (negative) {
                *q++ = sign;
            }
            for (unsigned int i = 0; i < prefix_len; ++i) {
                *q++ = prefix[i];
            }
            if (!left && zero) {
                memset(q, '0', pad);
                q += pad;
            }
            while (n > 0) {
                *q++ = reversed[--n];
            }
            if (left) {
                memset(q, ' ', pad);
                q += pad;
            }
            *q = '\0';
            str = tmp;
            str_len = (unsigned long)(q - tmp);
        } else {
            tmp[0] = '%';
            tmp[1] = conv;
            tmp[2] = '\0';
            str = tmp;
            str_len = 2;
        }

        if (str_len < (unsigned long)width) {
            unsigned long pad = (unsigned long)width - str_len;
            if (!left) {
                p = put_fill(p, end, ' ', pad);
            }
            p = put_str(p, end, str, str_len);
            if (left) {
                p = put_fill(p, end, ' ', pad);
            }
        } else {
            p = put_str(p, end, str, str_len);
        }
    }

    *p = '\0';
    return (unsigned long)(p - out);
}

char level_char(int level) {
    switch (level) {
        case KLOG_ERROR: return 'E';
        case KLOG_WARN: return 'W';
        case KLOG_INFO: return 'I';
        case KLOG_DEBUG: return 'D';
        case KLOG_TRACE: return 'T';
        default: return '?';
    }
}

int parse_level(const char* text) {
    if (!text || !*text) {
        return KLOG_INFO;
    }
    if (k_streq(text, "error") || k_streq(text, "err")) {
        return KLOG_ERROR;
    }
    if (k_streq(text, "warn") || k_streq(text, "warning")) {
        return KLOG_WARN;
    }
    if (k_streq(text, "info")) {
        return KLOG_INFO;
    }
    if (k_streq(text, "debug")) {
        return KLOG_DEBUG;
    }
    if (k_streq(text, "trace")) {
        return KLOG_TRACE;
    }

    int value = 0;
    int numeric = 1;
    for (const char* p = text; *p; ++p) {
        if (*p < '0' || *p > '9') {
            numeric = 0;
            break;
        }
        value = value * 10 + (*p - '0');
        if (value > 99) {
            value = 99;
        }
    }
    if (!numeric) {
        return KLOG_INFO;
    }
    /* 兼容 Linux 风格 0..7：0-3 error，4 warn，5-6 info，7 debug。 */
    if (value <= 3) {
        return KLOG_ERROR;
    }
    if (value == 4) {
        return KLOG_WARN;
    }
    if (value <= 6) {
        return KLOG_INFO;
    }
    return KLOG_DEBUG;
}

} // namespace

extern "C" void klog_init_from_cmdline(const char* level, const char* modules) {
    if (level && *level) {
        g_level = parse_level(level);
    }
    if (modules) {
        klog_set_modules(modules);
    }
}

extern "C" void klog_set_level(int level) {
    if (level < KLOG_ERROR) {
        level = KLOG_ERROR;
    }
    if (level > KLOG_TRACE) {
        level = KLOG_TRACE;
    }
    g_level = level;
}

extern "C" int klog_get_level(void) {
    return g_level;
}

extern "C" void klog_set_modules(const char* modules) {
    k_strlcpy(g_modules, modules, sizeof(g_modules));
}

extern "C" int klog_module_enabled(const char* module) {
    if (g_modules[0] == '\0') {
        return 1;
    }
    if (!module) {
        module = "kernel";
    }

    const unsigned long module_len = k_strlen(module);
    const char* p = g_modules;
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\t') {
            ++p;
        }
        const char* start = p;
        while (*p && *p != ',') {
            ++p;
        }
        const char* finish = p;
        while (finish > start && (finish[-1] == ' ' || finish[-1] == '\t')) {
            --finish;
        }
        unsigned long len = (unsigned long)(finish - start);
        if (len == module_len && k_strncmp(start, module, len) == 0) {
            return 1;
        }
    }
    return 0;
}

extern "C" unsigned long klog_vformat(char* out, unsigned long cap, const char* fmt, va_list ap) {
    return format_impl(out, cap, fmt, ap);
}

extern "C" unsigned long klog_format(char* out, unsigned long cap, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    unsigned long n = format_impl(out, cap, fmt, ap);
    va_end(ap);
    return n;
}

extern "C" void klog_printf(int level, const char* module, const char* fmt, ...) {
    if (level > g_level) {
        return;
    }
    if (!klog_module_enabled(module)) {
        return;
    }

    char message[384];
    va_list ap;
    va_start(ap, fmt);
    klog_vformat(message, sizeof(message), fmt, ap);
    va_end(ap);

    unsigned long long hz = wenkernel::time::timer_frequency();
    unsigned long long ticks = wenkernel::time::timer_ticks();
    unsigned long long millis = hz ? (ticks * 1000ULL) / hz : 0;
    unsigned long seconds = (unsigned long)(millis / 1000ULL);
    unsigned long fraction = (unsigned long)(millis % 1000ULL);

    char task_name[17];
    wenkernel::sched::Task* task = wenkernel::sched::current();
    unsigned long pid = 0;
    if (task) {
        pid = (unsigned long)task->pid;
        k_strlcpy(task_name, task->name, sizeof(task_name));
    } else {
        k_strlcpy(task_name, "boot", sizeof(task_name));
    }

    char line[512];
    klog_format(line, sizeof(line), "[%5lu.%03lu] [cpu%u] [pid %lu:%s] %c/%s: %s\r\n",
                seconds, fraction, (unsigned)wenkernel::arch::lapic_id(), pid, task_name,
                level_char(level), module ? module : "kernel", message);
    serial_write_str(line);
}

/* 串口输出会同时出现在任务与中断上下文；单核下用 cli/sti 保护 ring 的两个游标。 */
static inline unsigned long long ring_irq_save(void) {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0; cli" : "=r"(flags) : : "memory");
    return flags;
}

static inline void ring_irq_restore(unsigned long long flags) {
    __asm__ volatile("pushq %0; popfq" : : "r"(flags) : "memory");
}

extern "C" void klog_ring_putc(char c) {
    unsigned long long flags = ring_irq_save();
    if (!g_ring_suspend) {
        if (g_ring_count == kRingSize) {
            g_ring_head = (g_ring_head + 1) & kRingMask;
            --g_ring_count;
        }
        g_ring[(g_ring_head + g_ring_count) & kRingMask] = c;
        ++g_ring_count;
    }
    ring_irq_restore(flags);
}

extern "C" void klog_ring_suspend(int suspend) {
    unsigned long long flags = ring_irq_save();
    if (suspend) {
        ++g_ring_suspend;
    } else if (g_ring_suspend > 0) {
        --g_ring_suspend;
    }
    ring_irq_restore(flags);
}

extern "C" void klog_ring_dump(void) {
    if (g_ring_suspend) {
        return;
    }
    klog_ring_suspend(1);

    unsigned long count = g_ring_count;
    if (count > kRingDumpMax) {
        count = kRingDumpMax;
    }

    serial_write_str("\r\n--- klog ring (last ");
    serial_write_dec(count);
    serial_write_str(" bytes) ---\r\n");
    for (unsigned long i = g_ring_count - count; i < g_ring_count; ++i) {
        serial_putchar(g_ring[(g_ring_head + i) & kRingMask]);
    }
    if (count == 0 || g_ring[(g_ring_head + g_ring_count - 1) & kRingMask] != '\n') {
        serial_write_str("\r\n");
    }
    serial_write_str("--- end klog ring ---\r\n");

    klog_ring_suspend(0);
}

/* M15 第五批：把环形缓冲最旧的 min(cap, 有效字节数) 拷到 out。
 * 供 Linux syslog(2) 的 SYSLOG_ACTION_READ/READ_ALL 使用；clear != 0 时
 * 拷贝后清空（READ_CLEAR）。返回实际拷贝的字节数。 */
extern "C" unsigned long wenkernel_klog_ring_read(char* out, unsigned long cap, int clear) {
    if (out == nullptr || cap == 0) {
        return 0;
    }
    unsigned long long flags = ring_irq_save();
    unsigned long n = g_ring_count < cap ? g_ring_count : cap;
    for (unsigned long i = 0; i < n; ++i) {
        out[i] = g_ring[(g_ring_head + i) & kRingMask];
    }
    if (clear) {
        g_ring_head = 0;
        g_ring_count = 0;
    }
    ring_irq_restore(flags);
    return n;
}

/* 有效字节数（SYSLOG_ACTION_SIZE_UNREAD 用）。 */
extern "C" unsigned long wenkernel_klog_ring_count(void) {
    unsigned long long flags = ring_irq_save();
    unsigned long n = g_ring_count;
    ring_irq_restore(flags);
    return n;
}

/* 缓冲总容量（SYSLOG_ACTION_SIZE_BUFFER 用）。 */
extern "C" unsigned long wenkernel_klog_ring_capacity(void) {
    return kRingSize;
}

/* M24：/dev/kmsg 的用户写入口。按原始字节进环形缓冲并镜像到控制台，
 * 不额外加时间戳/级别前缀（dmesg -n 一类控制写由调用方格式化）。 */
extern "C" void wenkernel_klog_write_bytes(const char* buf, unsigned long len) {
    if (buf != nullptr && len != 0) {
        serial_write(buf, len);
    }
}

