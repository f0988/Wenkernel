/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/serial.h"
#include "drivers/serial/uart.h"
#include "kernel/lib/klog.h"

/* fbcon 镜像入口，见 drivers/fb/fb.h；未启用时是空操作，且不回调 serial。 */
extern void wenkernel_fb_putchar(char c);

/*
 * M9.3：串口日志前端。
 *
 * 本文件只保留“内核日志输出”语义：轮询发送、绝不开启 RX 中断。
 * 控制台输入/行规程由 kernel/tty 负责；TTY 初始化会在此之后接管 IER。
 * 发送路径使用 uart 驱动的有界超时，UART 缺失时丢字符但不阻塞启动。
 *
 * M11.1：SMP——多 CPU 同时打日志时，逐字符交错的行会不可读且 klog
 * 环形缓冲写入互相撕扯。改为“字符串级”自旋锁：公共入口按整串持锁，
 * 内部逐字符路径（putchar_unlocked）不再各自加锁。锁期间关本 CPU 中断
 * （cli），因此同 CPU 的中断嵌套不会自旋死锁；panic 回放只读 klog
 * 环形缓冲、不经本锁。
 *
 * M25：同一份日志要喂两个消费者，格式却不一样——
 *   - 屏幕（fbcon）要“像 Linux 启动日志”：时间戳/CPU/PID 暗灰、子系统
 *     标签亮青、级别字母按 E/W/I 上色、PASS/FAIL/SKIP 用绿/红/黄；
 *   - 串口（out/serial.log、dmesg 环形缓冲）必须是纯文本，否则 grep、
 *     less、脚本比对全被转义序列污染。
 * 所以这里在**字符串入口**做一次着色，彩色版只写 fbcon，纯文本版写
 * UART 与环形缓冲；串口侧另有一层 ANSI 剥离，防止调用方自带颜色漏进日志。
 */

static int serial_ready = 0;
/* 单次 TX 超时不能判死串口：QEMU 的 16550 在宿主侧写盘拥塞（serial.log 在
 * WSL 的 /mnt/c drvfs 上）时会持续清 THRE，一次突发就可能触发超时。
 * 此前「连续失败到阈值就把 serial_ready 清 0」会让日志在几百字节处**永久**
 * 腰斩——M36 实测：内核还在跑、屏幕（fbcon）照常输出，serial.log 却停在
 * `[mm] ... size=0x00`。现在超时只丢当前字符，后续字符照常重试；
 * 真正没有 COM1 时 uart_init 已返回 0（LSR=0xFF），不会走到这里。 */
static volatile char serial_lock = 0;
static unsigned long long serial_saved_flags = 0;

static void serial_lock_acquire(void) {
    unsigned long long flags;
    __asm__ volatile("pushfq; cli; popq %0" : "=r"(flags) : : "memory");
    while (__atomic_test_and_set(&serial_lock, __ATOMIC_ACQUIRE)) {
        __asm__ volatile("pause" ::: "memory");
    }
    serial_saved_flags = flags;
}

static void serial_lock_release(void) {
    __atomic_clear(&serial_lock, __ATOMIC_RELEASE);
    if (serial_saved_flags & (1ULL << 9)) {
        __asm__ volatile("sti" ::: "memory");
    }
}

/* 串口侧的 ANSI 剥离状态：0=普通 1=已见 ESC 2=CSI 参数体。 */
static int serial_ansi_state = 0;

/* UART + 环形缓冲（纯文本）。所有公共入口经此。 */
static void uart_byte_unlocked(char c) {
    if (serial_ansi_state == 0) {
        if (c == 0x1B) {
            serial_ansi_state = 1;
            return;
        }
    } else if (serial_ansi_state == 1) {
        serial_ansi_state = 0;
        if (c == '[') {
            serial_ansi_state = 2;
        }
        return; /* ESC c 之类的两字节序列整体丢弃 */
    } else {
        if (c >= 0x40 && c <= 0x7E) {
            serial_ansi_state = 0;
        }
        return;
    }

    /* 所有串口输出（含 panic 前的历史日志）都进入环形缓冲，panic 时回放。 */
    klog_ring_putc(c);
    /* 注意：fbcon 镜像不在这里做。屏幕要的是着色版本，由调用方分别送
     * fb_byte_unlocked / uart_byte_unlocked；在本函数里再镜像一次会导致
     * 每个字符被画两遍。 */
    if (!serial_ready) {
        return;
    }
    /* 发送失败只丢这一个字符，不关闭串口（见 serial_ready 上方注释）。 */
    (void)uart_write_byte(SERIAL_COM1, (unsigned char)c);
}

/* 只写 fbcon（彩色版日志）；不开 UART、不进环形缓冲。 */
static void fb_byte_unlocked(char c) { wenkernel_fb_putchar(c); }

void serial_init(void) {
    serial_ready = uart_init(SERIAL_COM1);
    /* 内核日志通道绝不注册 RX 中断；只有 tty_init 显式启用。 */
    uart_disable_irq(SERIAL_COM1);
}

/* ---- 日志着色 ---- */

#define ANSI_RESET "\x1b[0m"
#define ANSI_TAG "\x1b[1;36m"  /* 亮青：子系统标签 */
#define ANSI_META "\x1b[90m"   /* 暗灰：时间戳 / cpu / pid */
#define ANSI_OK "\x1b[1;32m"   /* 亮绿 */
#define ANSI_ERR "\x1b[1;31m"  /* 亮红 */
#define ANSI_WARN "\x1b[1;33m" /* 亮黄 */
#define ANSI_MOD "\x1b[36m"    /* 青：klog 的模块名 */

struct ColorSink {
    char* out;
    unsigned cap;
    unsigned len;
};

static void sink_put(struct ColorSink* k, char c) {
    if (k->len + 1 < k->cap) {
        k->out[k->len++] = c;
    }
}

static void sink_str(struct ColorSink* k, const char* s) {
    while (*s) {
        sink_put(k, *s++);
    }
}

static unsigned str_len(const char* s) {
    unsigned n = 0;
    while (s[n]) {
        ++n;
    }
    return n;
}

static int word_at(const char* s, const char* word) {
    unsigned i = 0;
    while (word[i]) {
        if (s[i] != word[i]) {
            return 0;
        }
        ++i;
    }
    return 1;
}

static int is_word_char(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

/* 行首标签是不是"元信息"（klog 的 [ 0.123] / [cpu0] / [pid 1:init]）：
 * 这类用暗灰，真正的子系统标签用亮青，扫读时层次才出来。 */
static int tag_is_meta(const char* t, unsigned n) {
    unsigned i = 0;
    while (i < n && (t[i] == ' ' || t[i] == '\t')) {
        ++i;
    }
    if (i >= n) {
        return 0;
    }
    if (t[i] >= '0' && t[i] <= '9') {
        /* 纯数字 + '.' → 时间戳；[cpu0] 也走这里（以数字结尾）。 */
        return 1;
    }
    if (n - i >= 3 && t[i] == 'c' && t[i + 1] == 'p' && t[i + 2] == 'u') {
        return 1;
    }
    if (n - i >= 3 && t[i] == 'p' && t[i + 1] == 'i' && t[i + 2] == 'd') {
        return 1;
    }
    return 0;
}

struct ColorWord {
    const char* word;
    const char* color;
    unsigned len;
};

#define COLOR_WORD(text, col) {text, col, (unsigned)(sizeof(text) - 1)}

/* 自测/初始化行里的判定词。顺序重要：长词在前，避免 "FAIL" 抢先匹配
 * "FAILED" 的前缀（虽然边界检查也能兜住，但保持显式更稳）。 */
static const struct ColorWord kColorWords[] = {
    COLOR_WORD("FAILED", ANSI_ERR), COLOR_WORD("PASS", ANSI_OK),
    COLOR_WORD("FAIL", ANSI_ERR),   COLOR_WORD("SKIP", ANSI_WARN),
    COLOR_WORD("ready", ANSI_OK),   COLOR_WORD("error", ANSI_ERR),
    COLOR_WORD("failed", ANSI_ERR), COLOR_WORD("warning", ANSI_WARN),
    COLOR_WORD("warn", ANSI_WARN),  COLOR_WORD("OK", ANSI_OK),
};

/* 把一行纯文本改写成带 ANSI 颜色的版本。只处理行首标签、klog 级别标记
 * 和判定词——够了，日志的主体仍是正文色，整行上色反而看不清。 */
static void colorize_line(const char* in, char* out, unsigned cap) {
    struct ColorSink k;
    k.out = out;
    k.cap = cap;
    k.len = 0;

    unsigned i = 0;
    if (in[0] == '[') {
        unsigned j = 1;
        while (in[j] != '\0' && in[j] != ']' && j < 31) {
            ++j;
        }
        if (in[j] == ']') {
            sink_str(&k, tag_is_meta(in + 1, j - 1) ? ANSI_META : ANSI_TAG);
            for (unsigned t = 0; t <= j; ++t) {
                sink_put(&k, in[t]);
            }
            sink_str(&k, ANSI_RESET);
            i = j + 1;
        }
    }

    while (in[i] != '\0') {
        const char prev = i == 0 ? ' ' : in[i - 1];
        /* klog 级别标记：E/err、W/warn、I/info、D/debug、T/trace。
         * 形如 "... ] I/fb: msg"，颜色只覆盖 "I/fb"，正文回默认色。 */
        if ((in[i] == 'E' || in[i] == 'W' || in[i] == 'I' || in[i] == 'D' ||
             in[i] == 'T') &&
            in[i + 1] == '/' && !is_word_char(prev)) {
            const char* col = in[i] == 'E' ? ANSI_ERR
                              : in[i] == 'W' ? ANSI_WARN
                                             : ANSI_MOD;
            sink_str(&k, col);
            sink_put(&k, in[i]);
            sink_put(&k, '/');
            unsigned m = i + 2;
            while (in[m] != '\0' && in[m] != ':' && in[m] != ' ' &&
                   in[m] != '\r' && in[m] != '\n') {
                sink_put(&k, in[m]);
                ++m;
            }
            sink_str(&k, ANSI_RESET);
            i = m;
            continue;
        }

        if (!is_word_char(prev)) {
            int matched = 0;
            for (unsigned w = 0; w < sizeof(kColorWords) / sizeof(kColorWords[0]); ++w) {
                const char* word = kColorWords[w].word;
                const unsigned n = kColorWords[w].len;
                if (word_at(in + i, word) && !is_word_char(in[i + n])) {
                    sink_str(&k, kColorWords[w].color);
                    for (unsigned t = 0; t < n; ++t) {
                        sink_put(&k, in[i + t]);
                    }
                    sink_str(&k, ANSI_RESET);
                    i += n;
                    matched = 1;
                    break;
                }
            }
            if (matched) {
                continue;
            }
            /* klog 行里的后续元信息标签：[cpu0] [pid 1:init]。只有"元信息
             * 形状"（数字开头 / cpu / pid）才上灰，避免把正文里的方括号
             * 误判成标签。 */
            if (in[i] == '[') {
                unsigned j = i + 1;
                while (in[j] != '\0' && in[j] != ']' && j - i < 32) {
                    ++j;
                }
                if (in[j] == ']' && tag_is_meta(in + i + 1, j - i - 1)) {
                    sink_str(&k, ANSI_META);
                    for (unsigned t = i; t <= j; ++t) {
                        sink_put(&k, in[t]);
                    }
                    sink_str(&k, ANSI_RESET);
                    i = j + 1;
                    continue;
                }
            }
        }
        sink_put(&k, in[i]);
        ++i;
    }

    if (k.len < k.cap) {
        k.out[k.len] = '\0';
    } else {
        k.out[k.cap - 1] = '\0';
    }
}

/* 彩色写屏幕、纯文本写串口/环形缓冲。 */
static void write_str_both(const char* s) {
    /* 着色版比原文多出的只有 SGR 序列（每个着色片段 7~9 字节）。klog 单行
     * 上限 512 字节，1.5 KiB 足够；超长串走原样上屏分支。 */
    char colored[1536];
    const unsigned len = str_len(s);
    if (len + 64 < sizeof(colored)) {
        colorize_line(s, colored, sizeof(colored));
        for (const char* p = colored; *p; ++p) {
            fb_byte_unlocked(*p);
        }
    } else {
        /* 超长串（例如 /dev/kmsg 的批量写）不做逐词扫描，原样上屏。 */
        for (const char* p = s; *p; ++p) {
            fb_byte_unlocked(*p);
        }
    }
    for (const char* p = s; *p; ++p) {
        uart_byte_unlocked(*p);
    }
}

void serial_putchar(char c) {
    serial_lock_acquire();
    uart_byte_unlocked(c);
    fb_byte_unlocked(c);
    serial_lock_release();
}

void serial_write(const char* data, unsigned long len) {
    if (data == 0) {
        return;
    }
    serial_lock_acquire();
    for (unsigned long i = 0; i < len; i++) {
        uart_byte_unlocked(data[i]);
        fb_byte_unlocked(data[i]);
    }
    serial_lock_release();
}

void serial_write_str(const char* s) {
    if (s == 0) {
        return;
    }
    serial_lock_acquire();
    write_str_both(s);
    serial_lock_release();
}

void serial_puts_line(const char* s) {
    if (s == 0) {
        return;
    }
    serial_lock_acquire();
    write_str_both(s);
    fb_byte_unlocked('\r');
    fb_byte_unlocked('\n');
    uart_byte_unlocked('\r');
    uart_byte_unlocked('\n');
    serial_lock_release();
}

void serial_write_hex(unsigned long long value) {
    static const char digits[] = "0123456789abcdef";
    char buf[19];
    unsigned n = 0;
    buf[n++] = '0';
    buf[n++] = 'x';
    for (int shift = 60; shift >= 0; shift -= 4) {
        buf[n++] = digits[(value >> shift) & 0xF];
    }
    serial_lock_acquire();
    for (unsigned i = 0; i < n; ++i) {
        fb_byte_unlocked(buf[i]);
        uart_byte_unlocked(buf[i]);
    }
    serial_lock_release();
}

void serial_write_dec(unsigned long long value) {
    char buf[21];
    int i = 0;
    if (value == 0) {
        buf[i++] = '0';
    }
    while (value != 0) {
        buf[i++] = (char)('0' + (value % 10));
        value /= 10;
    }
    serial_lock_acquire();
    while (i > 0) {
        const char c = buf[--i];
        fb_byte_unlocked(c);
        uart_byte_unlocked(c);
    }
    serial_lock_release();
}
