/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/tty/tty.h"

#include "arch/x86_64/boot/bootparam.h"
#include "arch/x86_64/irq/irq.h"
#include "config/serial.h"
#include "drivers/fb/fb.h"
#include "drivers/serial/uart.h"
#include "kernel/fs/vfs.h"
#include "kernel/fs/poll_wq.h"
#include "kernel/lib/io.h"
#include "kernel/sched/signal.h"
#include "kernel/sched/sched.h"
#include "kernel/sched/task.h"
#include "kernel/sched/wait_queue.h"

/*
 * M9.3：16550 控制台行规程。
 *
 * 并发模型：单 CPU、IRQ 上下文与任务上下文共享状态，全部用 cli/sti
 * 临界区保护。RX 中断处理在 IF=0 下运行；wait_queue_wake_all 内部
 * 保存/恢复调用前的中断状态，因此不会意外开中断。
 */

namespace wenkernel::tty {

namespace {

constexpr unsigned LINE_CAP = 256;
constexpr unsigned READY_CAP = 512;
constexpr unsigned IRQ_DRAIN_BYTES = 64;
constexpr unsigned IRQ_LOOP_LIMIT = 16;
constexpr unsigned INPUT_SOURCE_NAME = 16;

/* M10.32：termios 关键位（与 Linux asm-generic/termbits.h 一致）。
 * 只做行规程实际消费的位；其余位原样存取、不影响行为。 */
constexpr unsigned T_OPOST = 0x1;   /* oflag：输出后处理总开关 */
constexpr unsigned T_ONLCR = 0x4;   /* oflag：NL -> CRLF */
constexpr unsigned T_ISIG = 0x1;    /* lflag：INTR/QUIT 字符生成信号 */
constexpr unsigned T_ICANON = 0x2;  /* lflag：规范（行编辑）模式 */
constexpr unsigned T_ECHO = 0x8;    /* lflag：回显输入 */
constexpr unsigned T_ICRNL = 0x100; /* iflag：CR -> NL */
constexpr unsigned T_TOSTOP = 0x100; /* lflag：后台写 tty 生成 SIGTTOU */

struct TtyState {
    unsigned short base;
    bool output_ok;
    bool input_ok;
    bool echo_muted;
    /* M10.10：转义序列吞咽状态机（见 input_byte_locked 顶部注释）。
     * 0=空闲，1=已吞 ESC，2=参数/尾段中。 */
    unsigned cpr_state;

    /* M10.32：termios 活动设置。布局语义与 Linux 内核 termios 一致：
     * 4 个 u32 标志字 + c_cc 控制字符表（VINTR=0..，32 槽，导出时截 19）。 */
    unsigned t_iflag;
    unsigned t_oflag;
    unsigned t_cflag;
    unsigned t_lflag;
    unsigned t_line;
    unsigned char t_cc[32];

    /* M10.33：前台进程组与控制会话。fg_pgrp 是 ISIG（VINTR/VQUIT）的
     * 投递目标，0 = 尚无前台组；ctty_sid 由 TIOCSCTTY 登记，用于校验
     * TIOCSPGRP 的会话归属。zero_state() 清零后两者为 0（无控制终端）。 */
    unsigned long long fg_pgrp;
    unsigned long long ctty_sid;

    unsigned char line[LINE_CAP];
    unsigned line_len;
    bool line_overflow;

    unsigned char ready[READY_CAP];
    unsigned ready_head;
    unsigned ready_tail;
    unsigned ready_count;
    bool eof_pending;
    bool overrun;

    unsigned long long bytes_in;
    unsigned long long bytes_out;
    unsigned long long rx_errors;
    unsigned long long line_overflows;
    unsigned long long intr_count;
    unsigned long long tx_errors;
    unsigned long long echo_bytes;
    unsigned long long injected_bytes;

    char input_source[INPUT_SOURCE_NAME];

    sched::WaitQueue readers;
};

/* M24：tty1..tty6 各有一份独立行规程状态。文件描述对应的 VT 通过
 * Task.console_ctx 绑定（见 task.h 的 wenkernel_task_*_console_ctx），
 * 因而阻塞在 read 的 getty 醒来后仍回到自己的 VT；键盘/串口中断注入则
 * 显式指向当前显示的 VT。 */
TtyState g_vt[wenkernel::fb::kVtCount];
unsigned g_active_vt = 0;
TtyState* g_override_state = nullptr; /* 仅中断注入的短临界区使用 */

TtyState* current_state() {
    if (g_override_state != nullptr) {
        return g_override_state;
    }
    sched::Task* t = sched::current();
    if (t != nullptr && t->console_ctx != nullptr) {
        return static_cast<TtyState*>(t->console_ctx);
    }
    /* 未绑定（内核线程、init 之前）：跟随当前显示的 VT，而不是硬编码
     * tty1——否则在 tty3 上按 Ctrl+Alt+F3 之后的内核日志仍画到 tty1。 */
    return &g_vt[g_active_vt];
}

#define s (*current_state())

/* 逐字符输出路径上每字节都要问一次"这是第几个 VT"，原来 6 次比较的循环
 * 在 -O0 下就是十几个指令；指针差一步到位（st 恒指向 g_vt[] 内）。 */
unsigned vt_index_of(TtyState* st) {
    const auto idx = static_cast<unsigned long long>(st - &g_vt[0]);
    return idx < wenkernel::fb::kVtCount ? static_cast<unsigned>(idx) : 0;
}

/* tty::init() 里的 zero_state() 会清掉整个 TtyState，而驱动在 device_init()
 * 阶段就可能探测到键盘（kmain 里 device_init 早于 tty::init）。挂起状态因此
 * 放在 TtyState 之外，由 init() 结尾统一套用，两种先后顺序都成立。 */
bool s_pending_input_ok = false;
char s_pending_source[INPUT_SOURCE_NAME];

void copy_source_name(char* dst, const char* src) {
    unsigned i = 0;
    for (; i + 1 < INPUT_SOURCE_NAME && src != nullptr && src[i] != '\0'; ++i) {
        dst[i] = src[i];
    }
    dst[i] = '\0';
}

inline void irq_off() { __asm__ volatile("cli" ::: "memory"); }
inline void irq_on() { __asm__ volatile("sti" ::: "memory"); }
inline unsigned long long irq_save() {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags));
    return flags;
}
inline void irq_restore(unsigned long long flags) {
    if (flags & (1ULL << 9)) {
        __asm__ volatile("sti" ::: "memory");
    } else {
        __asm__ volatile("cli" ::: "memory");
    }
}

/* cooked 默认：ICRNL / OPOST+ONLCR / CREAD+CS8 / ISIG+ICANON+ECHO，
 * 控制字符与 sys_ioctl TCGETS 历史静态视图一致。 */
void termios_default_in(TtyState& st) {
    st.t_iflag = T_ICRNL;
    st.t_oflag = T_OPOST | T_ONLCR;
    st.t_cflag = 0xB0; /* CREAD | CS8 */
    st.t_lflag = T_ISIG | T_ICANON | T_ECHO;
    st.t_line = 0;
    for (unsigned i = 0; i < 32; ++i) {
        st.t_cc[i] = 0;
    }
    st.t_cc[0] = 3;   /* VINTR */
    st.t_cc[1] = 28;  /* VQUIT */
    st.t_cc[2] = 127; /* VERASE */
    st.t_cc[3] = 21;  /* VKILL */
    st.t_cc[4] = 4;   /* VEOF */
    st.t_cc[5] = 0;   /* VTIME */
    st.t_cc[6] = 1;   /* VMIN */
    st.t_cc[10] = 26;  /* VSUSP（^Z）→ SIGTSTP，M10.34 */
}

void termios_default_locked() { termios_default_in(s); }

void zero_state_in(TtyState& st) {
    unsigned char* p = reinterpret_cast<unsigned char*>(&st);
    for (unsigned i = 0; i < sizeof(TtyState); ++i) {
        p[i] = 0;
    }
    termios_default_in(st);
}

void zero_state() { zero_state_in(s); }

/* fbcon 镜像入口，见 drivers/fb/fb.h；与 serial.c 的日志前端各走各的路径，
 * 因为 tty 输出在 output_ok 时直接写 UART，不经过 serial_putchar。 */
void write_byte(unsigned char c) {
    if (s.output_ok) {
        /* 直写 UART 不经过 serial_putchar，fbcon 镜像必须补在该 VT 上。 */
        wenkernel_fb_vt_putchar(vt_index_of(&s), static_cast<char>(c));
        if (uart_write_byte(s.base, c) != 0) {
            s.tx_errors++;
        }
    } else {
        /* M24：无可用 UART 时也必须把字符画到本 VT。旧代码走 serial_putchar，
         * 而它受日志镜像开关（s_log_mirror）控制——发行版模式在交 init 前会
         * 关掉镜像，于是 getty/login 的输出被整个吞掉，屏幕只剩欢迎标题。
         * 串口是否存在不该决定图形控制台可不可见。 */
        wenkernel_fb_vt_putchar(vt_index_of(&s), static_cast<char>(c));
    }
    s.bytes_out++;
}

void echo_bytes(const char* p, unsigned n) {
    /* M10.32：回显受 termios ECHO 位控制；echo_muted 是全局静音
     * （无输出路径/自测），两者任一成立即不回显。 */
    if (s.echo_muted || (s.t_lflag & T_ECHO) == 0) {
        return;
    }
    for (unsigned i = 0; i < n; ++i) {
        write_byte(static_cast<unsigned char>(p[i]));
        s.echo_bytes++;
    }
}

void reset_line_locked() {
    s.line_len = 0;
    s.line_overflow = false;
}

void wake_readers_locked() {
    sched::wait_queue_wake_all(&s.readers);
    /* M23：新数据到达即通知 epoll 等待者重扫（本函数在关中断下调用，
     * poll_signal 内部保存/恢复中断状态，安全）。 */
    wenkernel_poll_signal();
}

/* 提交当前行（含 '\n'）到 ready 环。空间不足时丢弃整行并置 overrun。 */
void commit_line_locked() {
    if (s.line_overflow) {
        s.line_overflows++;
        reset_line_locked();
        return;
    }
    const unsigned need = s.line_len + 1;
    if (READY_CAP - s.ready_count < need) {
        s.overrun = true;
        reset_line_locked();
        wake_readers_locked();
        return;
    }
    for (unsigned i = 0; i < s.line_len; ++i) {
        s.ready[s.ready_tail] = s.line[i];
        s.ready_tail = (s.ready_tail + 1) % READY_CAP;
        s.ready_count++;
    }
    s.ready[s.ready_tail] = '\n';
    s.ready_tail = (s.ready_tail + 1) % READY_CAP;
    s.ready_count++;
    reset_line_locked();
    wake_readers_locked();
}

/* M10.32：raw（非 ICANON）模式的逐字节投递。不做行编辑、不等 '\n'，
 * 环满时置 overrun 并丢弃字节（与 commit_line_locked 的整行丢弃同语义）。 */
void push_raw_locked(unsigned char c) {
    if (READY_CAP - s.ready_count < 1) {
        s.overrun = true;
        wake_readers_locked();
        return;
    }
    s.ready[s.ready_tail] = c;
    s.ready_tail = (s.ready_tail + 1) % READY_CAP;
    s.ready_count++;
    wake_readers_locked();
}

/* 从 ready 环取数据，最多到第一个 '\n'。返回 >0 字节数，0 表示暂无数据。 */
long take_ready_locked(void* buf, unsigned long len) {
    if (s.ready_count == 0) {
        if (s.overrun) {
            s.overrun = false;
            return -WENKERNEL_EOVERFLOW;
        }
        return 0;
    }
    unsigned char* out = static_cast<unsigned char*>(buf);
    /* 上界必须在消费前固定：循环内 s.ready_count 会递减，不能用作边界。 */
    const unsigned available = s.ready_count;
    unsigned n = 0;
    /* M10.32：raw 模式无行界，一次取走全部可用字节。 */
    const bool canon = (s.t_lflag & T_ICANON) != 0;
    while (n < len && n < available) {
        unsigned char c = s.ready[s.ready_head];
        s.ready_head = (s.ready_head + 1) % READY_CAP;
        s.ready_count--;
        out[n++] = c;
        if (canon && c == '\n') {
            break;
        }
    }
    return static_cast<long>(n);
}

void input_byte_locked(unsigned char c) {
    s.bytes_in++;

    /* M10.32：raw（非 ICANON）通路——不吞转义序列、不做行编辑、不按 '\n'
     * 组行，字节逐一到 ready 环（ash 行编辑、ESC[6n 的 CPR 响应都靠这条
     * 路）。只做两项处理：ICRNL 的 '\r'->'\n' 翻译（raw 应用通常自己清
     * ICRNL）与 ECHO 回显。 */
    const bool canon = (s.t_lflag & T_ICANON) != 0;

    /* M10.33：ISIG——VINTR/VQUIT 命中即向 tty 前台进程组发 SIGINT/SIGQUIT。
     * 与 Linux 一致不按 ICANON 分流：raw（ash 行编辑）下同样生成信号且
     * 字节不再入环（此前 raw 下 ^C 原样透传是 M10.32 记录的偏差，现已消除）。
     * fg_pgrp == 0（尚无前台组，如内核自测上下文）时无投递目标：cooked
     * 保留 M10.32 的退化行为（清行 + 计数 + 回显），raw 照旧透传。
     * t_cc 槽为 0 表示该字符禁用（_POSIX_VDISABLE）。M10.34：VSUSP（^Z）
     * → SIGTSTP，前台组整组停止并经 wait4 报 WIFSTOPPED——作业控制闭环。 */
    if ((s.t_lflag & T_ISIG) != 0) {
        if (s.t_cc[0] != 0 && c == s.t_cc[0]) { /* VINTR → SIGINT */
            if (s.fg_pgrp != 0) {
                s.intr_count++;
                reset_line_locked();
                echo_bytes("^C\r\n", 4);
                (void)sched::task_signal_pgrp(s.fg_pgrp, 2 /* SIGINT */, 0);
                return;
            }
            if (canon) {
                s.intr_count++;
                reset_line_locked();
                echo_bytes("^C\r\n", 4);
                return;
            }
        } else if (s.fg_pgrp != 0 && s.t_cc[1] != 0 && c == s.t_cc[1]) {
            /* VQUIT → SIGQUIT（Linux 同样回显 "^\\"）。 */
            reset_line_locked();
            echo_bytes("^\\\r\n", 4);
            (void)sched::task_signal_pgrp(s.fg_pgrp, 3 /* SIGQUIT */, 0);
            return;
        } else if (s.fg_pgrp != 0 && s.t_cc[10] != 0 && c == s.t_cc[10]) {
            /* M10.34：VSUSP（^Z）→ SIGTSTP。前台组默认动作整组停止，
             * task_notify_stop 给父投 SIGCHLD、wait4 报 WIFSTOPPED；
             * shell wait 到后把前台作业转后台，tty 交还给 shell。 */
            reset_line_locked();
            echo_bytes("^Z\r\n", 4);
            (void)sched::task_signal_pgrp(s.fg_pgrp, 20 /* SIGTSTP */, 0);
            return;
        }
    }

    if (!canon) {
        unsigned char d = c;
        if (d == '\r' && (s.t_iflag & T_ICRNL) != 0) {
            d = '\n';
        }
        echo_bytes(reinterpret_cast<const char*>(&d), 1);
        push_raw_locked(d);
        return;
    }

    /* M10.10：吞终端回的转义序列（含 CPR 光标位置报告 ESC[<n>;<m>R）。
     * busybox 行编辑的 ASK_TERMINAL 查询会发 ESC[6n，支持 ANSI 的终端回
     * ESC[18;10R；本行规程恒 cooked+回显（TCSETS 为桩），会把 "[18;10R"
     * 回显并混进命令行残影。cooked 整行语义下 ash 也无法逐字符读到响应，
     * 干脆把所有 ESC 引导的序列（CSI：ESC[...、SS3：ESC O x、单 ESC）整体
     * 静默丢弃——正常键盘输入不含 ESC，无副作用；busybox 查询超时后取
     * 缺省列宽，行为正常。状态机：0 空闲 → 1 吞了 ESC → 2 序列体中
     * （数字/';' 继续，字母或 '~' 终止）。 */
    if (s.cpr_state == 0) {
        if (c == 0x1B) {
            s.cpr_state = 1;
            return;
        }
    } else if (s.cpr_state == 1) {
        if (c == '[' || c == 'O') {
            s.cpr_state = 2; /* CSI / SS3 引导符：进入序列体，整条吞掉。 */
            return;
        }
        /* M26：ESC 后面不是引导符（单发 ESC、Ctrl+[ 之后继续打字）：不能把
         * 这个字节一起吞掉，否则"按了 ESC 再输入，第一个字符消失"。复位后
         * 落到下面的行编辑逻辑，按普通字节处理。 */
        s.cpr_state = 0;
    } else {
        const bool digit = (c >= '0' && c <= '9');
        const bool terminator = (c == '~') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        if (terminator) {
            s.cpr_state = 0; /* 序列结束（如 CPR 的 'R'、方向键的 'A'）。 */
        }
        /* digit/';'/其他中间字节：保持 state 2 继续吞。 */
        (void)digit;
        return;
    }

    if (c == '\r' || c == '\n') {
        commit_line_locked();
        echo_bytes("\r\n", 2);
        return;
    }
    if (c == 0x7F || c == 0x08) {
        if (s.line_len > 0) {
            s.line_len--;
            s.line_overflow = false;
            echo_bytes("\b \b", 3);
        }
        return;
    }
    if (c == 0x04) { /* Ctrl-D：行首 EOF，行中提交。 */
        if (s.line_len == 0) {
            s.eof_pending = true;
            wake_readers_locked();
        } else {
            commit_line_locked();
            echo_bytes("\r\n", 2);
        }
        return;
    }
    if (c == 0x15) { /* Ctrl-U：清行。 */
        while (s.line_len > 0) {
            s.line_len--;
            echo_bytes("\b \b", 3);
        }
        s.line_overflow = false;
        return;
    }
    if (c >= 0x20 && c <= 0x7E) {
        if (s.line_len < LINE_CAP) {
            s.line[s.line_len++] = c;
            echo_bytes(reinterpret_cast<const char*>(&c), 1);
        } else if (!s.line_overflow) {
            s.line_overflow = true;
            s.line_overflows++;
            echo_bytes("\a", 1);
        }
        return;
    }
    /* 其他控制字符忽略。 */
}

bool irq_handler(unsigned gsi, void* ctx) {
    (void)gsi;
    (void)ctx;
    TtyState* old = g_override_state;
    g_override_state = &g_vt[g_active_vt];
    for (unsigned loop = 0; loop < IRQ_LOOP_LIMIT; ++loop) {
        const unsigned char iir = io_inb(s.base + UART_REG_IIR);
        if (iir & UART_IIR_NO_INT) {
            break;
        }
        const unsigned char type = iir & UART_IIR_TYPE_MASK;
        if (type == UART_IIR_RX_DATA || type == UART_IIR_RX_TIMEOUT) {
            for (unsigned n = 0; n < IRQ_DRAIN_BYTES; ++n) {
                const unsigned char lsr = io_inb(s.base + UART_REG_LSR);
                if (!(lsr & UART_LSR_DATA_READY)) {
                    break;
                }
                const unsigned char data = io_inb(s.base + UART_REG_DATA);
                /* M10.30：overrun 只表示 FIFO 之前满、硬件已丢过旧字节，
                 * 当前 RBR 字节本身有效——必须照投，否则命令 burst 注入
                 * 时（RX FIFO 16 深 + IRQ 延迟）overrun 触发一次就额外再
                 * 丢一个字符，实测表现为命令前缀丢失（如 "ping" 变 "g"）。
                 * parity/framing/break 才是当前字节受损，丢弃并计数。 */
                if (lsr & (UART_LSR_PARITY | UART_LSR_FRAMING |
                            UART_LSR_BREAK)) {
                    s.rx_errors++;
                } else {
                    if (lsr & UART_LSR_OVERRUN) {
                        s.rx_errors++;
                    }
                    input_byte_locked(data);
                }
            }
        } else if (type == UART_IIR_LINE_STATUS) {
            const unsigned char lsr = io_inb(s.base + UART_REG_LSR);
            if (lsr & (UART_LSR_PARITY | UART_LSR_FRAMING |
                        UART_LSR_BREAK)) {
                s.rx_errors++;
                /* 受损字节仍占着 RBR；读走以避免残留触发后续异常。 */
                if (lsr & UART_LSR_DATA_READY) {
                    (void)io_inb(s.base + UART_REG_DATA);
                }
            } else if (lsr & UART_LSR_OVERRUN) {
                /* M10.30：overrun 时 RBR 里的是有效字节（硬件丢的是更早
                 * 的），照投不丢；只计数。 */
                s.rx_errors++;
                if (lsr & UART_LSR_DATA_READY) {
                    const unsigned char data = io_inb(s.base + UART_REG_DATA);
                    input_byte_locked(data);
                }
            }
        } else if (type == UART_IIR_MODEM) {
            (void)io_inb(s.base + UART_REG_MSR);
        } else if (type == UART_IIR_THRE) {
            /* TX 中断未启用；读 IIR 已清源，直接退出避免空转。 */
            break;
        }
    }
    g_override_state = old;
    return true;
}

bool cmdline_contains(const boot_params* bp, const char* needle) {
    if (bp == nullptr || needle == nullptr) {
        return false;
    }
    /* 启动页表恒等映射低 1 GiB；GRUB 可能把 cmdline 放在 1 MiB 以上，不能只认低 1 MiB。 */
    constexpr unsigned kIdentityLimit = 0x40000000u;
    const unsigned ptr = bp->hdr.cmd_line_ptr;
    if (ptr == 0 || ptr >= kIdentityLimit) {
        return false;
    }
    const char* text = reinterpret_cast<const char*>(static_cast<unsigned long long>(ptr));
    unsigned needle_len = 0;
    while (needle[needle_len]) {
        needle_len++;
    }
    if (needle_len == 0) {
        return false;
    }
    /* 扫描仍限制 1 KiB，且不越过恒等映射末端，避免异常指针触发 #PF。 */
    const unsigned remain = kIdentityLimit - ptr;
    const unsigned max_scan = remain < 1024u ? remain : 1024u;
    for (unsigned i = 0; i < max_scan && text[i]; ++i) {
        unsigned j = 0;
        while (j < needle_len && i + j < max_scan && text[i + j] && text[i + j] == needle[j]) {
            j++;
        }
        if (j == needle_len) {
            return true;
        }
    }
    return false;
}

} // namespace

extern "C" long wenkernel_tty_read(void* buf, unsigned long len) {
    if (buf == nullptr) {
        return -WENKERNEL_EFAULT;
    }
    if (len == 0) {
        return 0;
    }

    for (;;) {
        irq_off();
        /* M10.33：前台组认领——fg_pgrp 为 0（从未认领）或前台组已无成员
         * （前台作业退出）时，读 tty 的调用者接管前台。这是无作业控制下的
         * 退化语义：谁读 tty 谁是前台，交互 shell 与其前台作业交替认领，
         * ^C/^\\ 才有正确的 SIGINT/SIGQUIT 投递目标。 */
        if (s.fg_pgrp == 0 ||
            sched::wenkernel_task_pgrp_in_session(static_cast<long long>(s.fg_pgrp), 0) == 0) {
            sched::Task* reader = sched::current();
            if (reader != nullptr && reader->pgid != 0) {
                s.fg_pgrp = reader->pgid;
            }
        }
        /* M10.34：SIGTTIN——后台进程组读 tty 且有前台组时向读任务的组投
         * SIGTTIN 并以 -EINTR 返回（被停止的任务经 wait4 报告）。SIGTTIN
         * 被显式忽略或屏蔽时按 POSIX/Linux 不发信号，读直接以 -EIO 失败。
         * fg==0 的认领退化路径在前，无前台组时后台读仍然成功。 */
        if (s.ctty_sid != 0 && s.fg_pgrp != 0) {
            sched::Task* bg_reader = sched::current();
            if (bg_reader != nullptr && bg_reader->sid == s.ctty_sid &&
                bg_reader->pgid != 0 && bg_reader->pgid != s.fg_pgrp) {
                const bool ignored =
                    bg_reader->sighand != nullptr &&
                    bg_reader->sighand->actions[sched::SIGTTIN].handler == sched::SIG_IGN;
                const bool blocked =
                    (bg_reader->sig_blocked & (1ULL << (sched::SIGTTIN - 1))) != 0;
                irq_on();
                if (ignored || blocked) {
                    return -WENKERNEL_EIO;
                }
                (void)sched::task_signal_pgrp(bg_reader->pgid,
                                              sched::SIGTTIN, 0);
                return -WENKERNEL_EINTR;
            }
        }
        const long n = take_ready_locked(buf, len);
        if (n != 0) {
            irq_on();
            return n;
        }
        if (s.eof_pending) {
            s.eof_pending = false;
            irq_on();
            return 0;
        }
        if (!s.input_ok) {
            irq_on();
            return -WENKERNEL_EIO;
        }

        sched::Task* waiter = sched::current();
        if (waiter != nullptr && sched::signal_deliverable(waiter)) {
            irq_on();
            return -WENKERNEL_EINTR;
        }
        if (waiter != nullptr) {
            waiter->sig_woken = false;
        }
        if (!sched::wait_queue_sleep_locked(&s.readers)) {
            irq_on();
            return -WENKERNEL_EINTR;
        }
        if (waiter != nullptr && waiter->sig_woken) {
            waiter->sig_woken = false;
            irq_on();
            return -WENKERNEL_EINTR;
        }
    }
}

extern "C" long wenkernel_tty_poll_events(unsigned long events) {
    constexpr unsigned long kPollIn = 0x01;
    constexpr unsigned long kPollOut = 0x04;
    constexpr unsigned long kPollErr = 0x08;
    long revents = 0;
    irq_off();
    if ((events & kPollIn) != 0) {
        if (s.ready_count > 0 || s.eof_pending || s.overrun) {
            revents |= static_cast<long>(kPollIn);
        }
        if (!s.input_ok) {
            /* 输入端已关：读立即返回 -EIO，poll 报告可读 + 错误。 */
            revents |= static_cast<long>(kPollIn | kPollErr);
        }
    }
    if ((events & kPollOut) != 0) {
        /* 控制台写忙等 UART，始终可容纳。 */
        revents |= static_cast<long>(kPollOut);
    }
    irq_on();
    return revents;
}

extern "C" long wenkernel_tty_write(const void* buf, unsigned long len) {
    if (buf == nullptr) {
        return -WENKERNEL_EFAULT;
    }
    /* M10.34：TOSTOP——后台组写 tty 生成 SIGTTOU（与 SIGTTIN 同为
     * 作业控制面）。前台 shell 自身写不受影响（fg 即 shell 组）；
     * 无 TOSTOP 位时保持 Linux 默认：后台写成功，不投信号。 */
    if ((s.t_lflag & T_TOSTOP) != 0 && s.ctty_sid != 0 && s.fg_pgrp != 0) {
        sched::Task* bg_writer = sched::current();
        if (bg_writer != nullptr && bg_writer->sid == s.ctty_sid &&
            bg_writer->pgid != 0 && bg_writer->pgid != s.fg_pgrp) {
            (void)sched::task_signal_pgrp(bg_writer->pgid,
                                          22 /* SIGTTOU */, 0);
            return -WENKERNEL_EINTR;
        }
    }
    /* M10.32：写路径不持 cli——write_byte 忙等 UART，长输出不能关中断。
     * t_oflag 是 4 字节对齐读，单核下与 set_termios 的竞争最多让一次
     * 写用旧翻译，可接受。 */
    const unsigned char* p = static_cast<const unsigned char*>(buf);
    for (unsigned long i = 0; i < len; ++i) {
        /* M10.32：与 Linux n_tty_write 一致，输出处理整体由 OPOST 门控，
         * ONLCR 只在 OPOST 置位时才把 '\n' 翻成 "\r\n"；raw 应用关掉 OPOST
         * 后原样输出，单独的 ONLCR 不生效。 */
        if (p[i] == '\n' && (s.t_oflag & (T_OPOST | T_ONLCR)) == (T_OPOST | T_ONLCR)) {
            write_byte('\r');
        }
        write_byte(p[i]);
    }
    return static_cast<long>(len);
}

/* M10.32：termios 活动设置的导出/写入桥（36 字节 Linux 内核 termios
 * 布局：4×u32 标志 + c_line@16 + cc[19]@17）。sys_ioctl 的 TCGETS/TCSETS
 * 一族转发到这里；此前 TCSETS 是「接受即忽略」的桩。 */
extern "C" long wenkernel_tty_get_termios(void* buf, unsigned long len) {
    if (buf == nullptr || len < 36) {
        return -WENKERNEL_EINVAL;
    }
    unsigned char* p = static_cast<unsigned char*>(buf);
    const unsigned long long flags = irq_save();
    irq_off();
    auto put_u32 = [&p](unsigned v) {
        p[0] = static_cast<unsigned char>(v);
        p[1] = static_cast<unsigned char>(v >> 8);
        p[2] = static_cast<unsigned char>(v >> 16);
        p[3] = static_cast<unsigned char>(v >> 24);
        p += 4;
    };
    put_u32(s.t_iflag);
    put_u32(s.t_oflag);
    put_u32(s.t_cflag);
    put_u32(s.t_lflag);
    p[0] = static_cast<unsigned char>(s.t_line);
    p += 1;
    for (unsigned i = 0; i < 19; ++i) {
        p[i] = s.t_cc[i];
    }
    irq_restore(flags);
    return 0;
}

extern "C" long wenkernel_tty_set_termios(const void* buf, unsigned long len) {
    if (buf == nullptr || len < 36) {
        return -WENKERNEL_EINVAL;
    }
    const unsigned char* p = static_cast<const unsigned char*>(buf);
    auto get_u32 = [&p]() {
        const unsigned v = static_cast<unsigned>(p[0]) |
                           (static_cast<unsigned>(p[1]) << 8) |
                           (static_cast<unsigned>(p[2]) << 16) |
                           (static_cast<unsigned>(p[3]) << 24);
        p += 4;
        return v;
    };
    const unsigned iflag = get_u32();
    const unsigned oflag = get_u32();
    const unsigned cflag = get_u32();
    const unsigned lflag = get_u32();
    const unsigned line = p[0];
    p += 1;
    unsigned char cc[19];
    for (unsigned i = 0; i < 19; ++i) {
        cc[i] = p[i];
    }

    const unsigned long long flags = irq_save();
    irq_off();
    /* 与 Linux 一致：改 termios 即丢弃未提交的行缓冲（防止 cooked 半行
     * 被 raw 应用读到，或反过来）。 */
    reset_line_locked();
    s.t_iflag = iflag;
    s.t_oflag = oflag;
    s.t_cflag = cflag;
    s.t_lflag = lflag;
    s.t_line = line;
    for (unsigned i = 0; i < 19; ++i) {
        s.t_cc[i] = cc[i];
    }
    irq_restore(flags);
    return 0;
}

/* ---- M10.33：前台进程组 / 控制会话桥 ----
 * TIOCGPGRP/TIOCSPGRP/TIOCSCTTY 的落地端。组存在性与会话归属经 task.cpp
 * 的 wenkernel_task_pgrp_in_session 校验（任务池只有 sched 侧能迭代）。 */
extern "C" unsigned long long wenkernel_tty_get_pgrp(void) {
    const unsigned long long flags = irq_save();
    irq_off();
    const unsigned long long fg = s.fg_pgrp;
    irq_restore(flags);
    return fg;
}

extern "C" long wenkernel_tty_set_pgrp(long long pgid) {
    if (pgid <= 0) {
        return -WENKERNEL_EINVAL;
    }
    sched::Task* t = sched::current();
    if (t == nullptr) {
        return -WENKERNEL_EPERM;
    }
    const unsigned long long flags = irq_save();
    irq_off();
    long rc = 0;
    if (s.ctty_sid != 0) {
        if (static_cast<unsigned long long>(t->sid) != s.ctty_sid) {
            /* 调用者不在控制会话内。 */
            rc = -WENKERNEL_ENOTTY;
        } else if (sched::wenkernel_task_pgrp_in_session(pgid, static_cast<long long>(s.ctty_sid)) == 0) {
            rc = -WENKERNEL_EPERM; /* 目标组不存在，或不属于本 tty 的会话 */
        }
    } else {
        /* 无控制会话记录（TIOCSCTTY 从未调用，如内核自测或 getty 未建
         * 会话）：退化为「组存在即接受」，不限会话。 */
        if (sched::wenkernel_task_pgrp_in_session(pgid, 0) == 0) {
            rc = -WENKERNEL_EPERM;
        }
    }
    if (rc == 0) {
        s.fg_pgrp = static_cast<unsigned long long>(pgid);
    }
    irq_restore(flags);
    return rc;
}

extern "C" long wenkernel_tty_set_controlling(void) {
    sched::Task* t = sched::current();
    if (t == nullptr) {
        return -WENKERNEL_EPERM;
    }
    const unsigned long long flags = irq_save();
    irq_off();
    s.ctty_sid = t->sid;
    if (t->pgid != 0) {
        s.fg_pgrp = t->pgid; /* 会话建立者即首个前台组 */
    }
    irq_restore(flags);
    return 0;
}

extern "C" void wenkernel_tty_attach_input_source(const char* name) {
    const unsigned long long flags = irq_save();
    irq_off();
    s_pending_input_ok = true;
    copy_source_name(s_pending_source, name);
    /* tty::init() 可能已经跑过（输入源晚于 tty 初始化的情形），立即套用。
     * 键盘是全局输入源，六个 VT 都应当可交互。 */
    for (unsigned i = 0; i < wenkernel::fb::kVtCount; ++i) {
        g_vt[i].input_ok = true;
        copy_source_name(g_vt[i].input_source, s_pending_source);
    }
    irq_restore(flags);

    /* 日志在临界区外打：输出路径要忙等 UART 并写 fbcon，不能持 cli。 */
    serial_write_str("[tty] console input source: ");
    serial_puts_line(s_pending_source[0] != '\0' ? s_pending_source : "external");
}

extern "C" void wenkernel_tty_inject_char(char c) {
    const unsigned long long flags = irq_save();
    irq_off();
    TtyState* old = g_override_state;
    g_override_state = &g_vt[g_active_vt];
    input_byte_locked(static_cast<unsigned char>(c));
    s.injected_bytes++;
    g_override_state = old;
    irq_restore(flags);
}

extern "C" void wenkernel_tty_inject_bytes(const void* buf, unsigned long len) {
    if (buf == nullptr) {
        return;
    }
    const unsigned char* p = static_cast<const unsigned char*>(buf);
    const unsigned long long flags = irq_save();
    irq_off();
    TtyState* old = g_override_state;
    g_override_state = &g_vt[g_active_vt];
    for (unsigned long i = 0; i < len; ++i) {
        input_byte_locked(p[i]);
        s.injected_bytes++;
    }
    g_override_state = old;
    irq_restore(flags);
}

namespace {

bool init_uart(const boot_params* bp) {
    for (unsigned i = 0; i < wenkernel::fb::kVtCount; ++i) {
        zero_state_in(g_vt[i]);
        sched::wait_queue_init(&g_vt[i].readers);
    }
    auto set_all_base = [](unsigned short b, bool out, bool in) {
        for (unsigned i = 0; i < wenkernel::fb::kVtCount; ++i) {
            g_vt[i].base = b;
            g_vt[i].output_ok = out;
            g_vt[i].input_ok = in;
        }
    };

    unsigned short base = UART_COM1;
    unsigned isa_irq = UART_ISA_IRQ_COM1;
    if (cmdline_contains(bp, "console=com2")) {
        base = UART_COM2;
        isa_irq = UART_ISA_IRQ_COM2;
    }

    if (!uart_probe(base)) {
        if (base != UART_COM1 && uart_probe(UART_COM1)) {
            serial_puts_line("[tty] requested console missing; falling back to COM1");
            base = UART_COM1;
            isa_irq = UART_ISA_IRQ_COM1;
        } else {
            set_all_base(base, false, false);
            serial_puts_line("[tty] no usable UART; log output goes to fbcon only, input waits for an external source");
            return false;
        }
    }

    (void)uart_init(base);
    set_all_base(base, true, false);

    const bool loop_ok = uart_loopback_test(base) != 0;
    serial_write_str("[tty] UART base=");
    serial_write_hex(base);
    serial_write_str(" loopback=");
    serial_write_str(loop_ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");

    if (!loop_ok) {
        set_all_base(base, true, false);
        uart_disable_irq(base);
        serial_puts_line("[tty] UART data path failed; console input disabled");
        return false;
    }

    uint32_t gsi = 0;
    uint16_t flags = 0;
    bool irq_ok = wenkernel::arch::irq_isa_to_gsi(static_cast<uint8_t>(isa_irq), &gsi, &flags);
    if (irq_ok) {
        irq_ok = wenkernel::arch::irq_request(gsi, flags, irq_handler, nullptr, "uart");
    }
    if (irq_ok) {
        uart_flush_rx(base);
        uart_enable_rx_irq(base);
        irq_ok = wenkernel::arch::irq_enable(gsi);
        if (!irq_ok) {
            uart_disable_irq(base);
        }
    }

    if (!irq_ok) {
        set_all_base(base, true, false);
        serial_puts_line("[tty] UART interrupt registration failed; console input disabled");
        return false;
    }

    set_all_base(base, true, true);
    serial_write_str("[tty] console input irq=");
    serial_write_dec(isa_irq);
    serial_write_str(" gsi=");
    serial_write_dec(gsi);
    serial_puts_line(" ready");
    return true;
}

} // namespace

bool init(const boot_params* bp) {
    const bool uart_ok = init_uart(bp);

    /* 外部输入源（USB HID / i8042 键盘）可能在 device_init() 阶段就已挂上，
     * 早于本函数；上面的 zero_state() 会把 input_ok 清掉，这里统一补回。 */
    const unsigned long long flags = irq_save();
    irq_off();
    const bool restore_input = s_pending_input_ok;
    if (restore_input) {
        for (unsigned i = 0; i < wenkernel::fb::kVtCount; ++i) {
            g_vt[i].input_ok = true;
            copy_source_name(g_vt[i].input_source, s_pending_source);
        }
    }
    irq_restore(flags);

    if (restore_input) {
        serial_write_str("[tty] console input restored from external source: ");
        serial_puts_line(s_pending_source[0] != '\0' ? s_pending_source : "external");
    }
    return uart_ok;
}

#if WENKERNEL_SELFTEST
bool selftest() {
    const unsigned long long flags = irq_save();
    irq_off();

    const bool old_mute = s.echo_muted;
    s.echo_muted = true;
    reset_line_locked();
    s.ready_head = 0;
    s.ready_tail = 0;
    s.ready_count = 0;
    s.eof_pending = false;
    s.overrun = false;
    s.intr_count = 0;
    s.line_overflows = 0;
    s.rx_errors = 0;

    bool ok = true;
    char out[300];

    auto feed = [](const char* text) {
        while (*text) {
            input_byte_locked(static_cast<unsigned char>(*text++));
        }
    };

    /* 基本行提交与回显缓冲。 */
    feed("abc\r");
    long n = take_ready_locked(out, sizeof(out));
    ok = ok && n == 4 && out[0] == 'a' && out[1] == 'b' && out[2] == 'c' && out[3] == '\n';

    /* 退格：删除最后一个字符后重新输入。 */
    feed("xy");
    feed("\x7f");
    feed("z\r");
    n = take_ready_locked(out, sizeof(out));
    ok = ok && n == 3 && out[0] == 'x' && out[1] == 'z' && out[2] == '\n';

    /* Ctrl-U 清行。 */
    feed("ab");
    feed("\x15");
    ok = ok && s.line_len == 0;

    /* Ctrl-C 计数并清行。 */
    feed("x");
    feed("\x03");
    ok = ok && s.intr_count == 1 && s.line_len == 0;

    /* 空行 Ctrl-D 产生 EOF。 */
    feed("\x04");
    ok = ok && s.eof_pending;
    s.eof_pending = false;

    /* 行溢出：超长行整行丢弃并计数。 */
    for (unsigned i = 0; i < LINE_CAP + 8; ++i) {
        input_byte_locked('A');
    }
    input_byte_locked('\r');
    ok = ok && s.line_overflows >= 1 && s.ready_count == 0 && s.line_len == 0;

    /* ready 环溢出：整行丢弃、置 overrun，read 返回 -EOVERFLOW。 */
    s.ready_head = 0;
    s.ready_tail = 0;
    s.ready_count = 0;
    s.overrun = false;
    for (int line = 0; line < 4; ++line) {
        for (unsigned i = 0; i < 200; ++i) {
            input_byte_locked('B');
        }
        input_byte_locked('\r');
    }
    ok = ok && s.overrun;
    n = take_ready_locked(out, sizeof(out));
    ok = ok && n == 201;
    n = take_ready_locked(out, sizeof(out));
    ok = ok && n == 201;
    n = take_ready_locked(out, sizeof(out));
    ok = ok && n == -WENKERNEL_EOVERFLOW;

    /* 外部输入源注入（USB HID / i8042 键盘走这条路径）：与 UART RX 等价，
     * 同样过行规程（'\r' 提交并转成 '\n'）。 */
    s.ready_head = 0;
    s.ready_tail = 0;
    s.ready_count = 0;
    s.overrun = false;
    s.injected_bytes = 0;
    wenkernel_tty_inject_bytes("inj", 3);
    wenkernel_tty_inject_char('\r');
    ok = ok && s.injected_bytes == 4;
    n = take_ready_locked(out, sizeof(out));
    ok = ok && n == 4 && out[0] == 'i' && out[1] == 'n' && out[2] == 'j' &&
         out[3] == '\n';

    /* M10.32：raw 通路——termios 全零（非 ICANON/ECHO/ICRNL）时逐字节
     * 透传：ESC 序列不吞（cooked 下会吞）、'\r' 不翻译、不组行；读一次
     * 取走全部可用字节而非停在 '\n'。get/set 桥往返一致性一并检查。 */
    unsigned char tio[36];
    for (unsigned i = 0; i < 36; ++i) {
        tio[i] = 0;
    }
    ok = ok && wenkernel_tty_get_termios(tio, 10) == -WENKERNEL_EINVAL;
    ok = ok && wenkernel_tty_set_termios(tio, 36) == 0;
    unsigned char got[36];
    ok = ok && wenkernel_tty_get_termios(got, 36) == 0;
    ok = ok && got[12] == 0 && got[13] == 0; /* lflag 低 16 位全 0 → raw */
    s.ready_head = 0;
    s.ready_tail = 0;
    s.ready_count = 0;
    s.overrun = false;
    input_byte_locked('A');
    input_byte_locked(0x1B);
    input_byte_locked('[');
    input_byte_locked('D');
    input_byte_locked('\r');
    ok = ok && s.ready_count == 5;
    n = take_ready_locked(out, sizeof(out));
    ok = ok && n == 5 && out[0] == 'A' && out[1] == 0x1B && out[2] == '[' &&
         out[3] == 'D' && out[4] == '\r';
    /* 恢复 cooked：termios 默认值回到初始化视图，'\r' 重新按行提交。 */
    termios_default_locked();
    ok = ok && wenkernel_tty_get_termios(got, 36) == 0;
    ok = ok && (got[12] & (T_ISIG | T_ICANON | T_ECHO)) == (T_ISIG | T_ICANON | T_ECHO);
    s.ready_head = 0;
    s.ready_tail = 0;
    s.ready_count = 0;
    feed("q\r");
    n = take_ready_locked(out, sizeof(out));
    ok = ok && n == 2 && out[0] == 'q' && out[1] == '\n';

    /* M10.33：前台进程组 / 控制会话桥。
     * fg==0（尚未认领，自测上下文没有控制终端）时 cooked 的 ^C 仍走
     * M10.32 退化路径：清行 + 计数，不投递、不崩溃。set_pgrp 拒绝非法
     * 值与不存在的组；接受路径用自测线程自身的 pgid（组真实存在）。 */
    const unsigned long long old_fg = s.fg_pgrp;
    const unsigned long long old_ctty = s.ctty_sid;
    s.fg_pgrp = 0;
    s.ctty_sid = 0;
    s.intr_count = 0;
    ok = ok && wenkernel_tty_get_pgrp() == 0;
    feed("\x03");
    ok = ok && s.intr_count == 1 && s.line_len == 0 && s.ready_count == 0;
    ok = ok && wenkernel_tty_set_pgrp(0) == -WENKERNEL_EINVAL;
    ok = ok && wenkernel_tty_set_pgrp(-5) == -WENKERNEL_EINVAL;
    ok = ok && wenkernel_tty_set_pgrp(999999) == -WENKERNEL_EPERM;
    const unsigned long long my_pgid = sched::wenkernel_task_pgid();
    const unsigned long long my_sid = sched::wenkernel_task_sid();
    ok = ok && my_pgid != 0 && wenkernel_tty_set_pgrp(static_cast<long long>(my_pgid)) == 0;
    ok = ok && wenkernel_tty_get_pgrp() == my_pgid;
    ok = ok && wenkernel_tty_set_controlling() == 0;
    ok = ok && s.ctty_sid == my_sid && s.fg_pgrp == my_pgid;
    /* 会话不匹配（调用者不在控制会话内）→ Linux 语义 ENOTTY。 */
    s.ctty_sid = my_sid + 12345;
    ok = ok && wenkernel_tty_set_pgrp(static_cast<long long>(my_pgid)) == -WENKERNEL_ENOTTY;
    s.ctty_sid = my_sid;
    /* ISIG 投递路径：指向不存在的组——命中 0 个进程，安全地走完
     * 清行 + 计数 + task_signal_pgrp 全链路。 */
    s.fg_pgrp = 999999;
    feed("\x03");
    ok = ok && s.intr_count == 2 && s.line_len == 0 && s.ready_count == 0;
    s.fg_pgrp = old_fg;
    s.ctty_sid = old_ctty;

    /* 恢复运行状态，避免自测数据污染真实控制台。 */
    reset_line_locked();
    s.ready_head = 0;
    s.ready_tail = 0;
    s.ready_count = 0;
    s.eof_pending = false;
    s.overrun = false;
    s.intr_count = 0;
    s.line_overflows = 0;
    s.rx_errors = 0;
    s.bytes_in = 0;
    s.injected_bytes = 0;
    s.echo_muted = old_mute;

    irq_restore(flags);
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

unsigned long long rx_bytes() { return s.bytes_in; }
unsigned long long tx_bytes() { return s.bytes_out; }
unsigned long long rx_errors() { return s.rx_errors; }
unsigned long long line_overflows() { return s.line_overflows; }
unsigned long long intr_count() { return s.intr_count; }

/* ---- M24：虚拟终端对外桥 ----
 * 每个用户任务在 Task.console_ctx 上记住自己绑定的 VT；阻塞 read 跨调度
 * 返回后仍指向同一个 VT，不会被别的 getty 改写。 */
namespace {

unsigned normalize_vt(unsigned vt) {
    if (vt == WENKERNEL_VT_ACTIVE) {
        /* /dev/console 与 /dev/ttyS0 跟随"调用者自己的控制台"，而不是全局
         * 显示终端：Linux 下 console 指向会话的控制终端，所以 tty2 上的
         * getty/login 写 /dev/console 必须落到 tty2，否则六个 getty 的
         * issue banner 会全部叠在 tty1 上。未绑定（内核线程/早期）时才回落
         * 到当前显示终端。 */
        sched::Task* t = sched::current();
        if (t != nullptr && t->console_ctx != nullptr) {
            return vt_index_of(static_cast<TtyState*>(t->console_ctx));
        }
        return g_active_vt;
    }
    if (vt == WENKERNEL_VT_CURRENT) {
        return vt_index_of(current_state());
    }
    return vt < wenkernel::fb::kVtCount ? vt : 0;
}

void bind_vt(unsigned vt) {
    const unsigned idx = normalize_vt(vt);
    sched::wenkernel_task_set_console_ctx(&g_vt[idx]);
}

} // namespace

/* M24：打开 /dev/ttyN 时无条件把该 VT 绑成任务的默认控制台。
 * 与 TIOCSCTTY / 会话 leader 判定无关——那套是"控制终端"语义；这里解决的是
 * "这个任务的 /dev/tty 与 console 占位 fd 该画到哪块 VT"。缺了它，凡是不满足
 * pgid==sid 的进程（login 打 issue、子进程继承 console fd）都会落到 tty1，
 * 表现为多个 tty 的输出叠在同一屏上。 */
extern "C" void wenkernel_vt_bind(unsigned vt) {
    bind_vt(vt);
}

extern "C" long wenkernel_vt_read(unsigned vt, void* buf, unsigned long len) {
    bind_vt(vt);
    return wenkernel_tty_read(buf, len);
}

extern "C" long wenkernel_vt_write(unsigned vt, const void* buf, unsigned long len) {
    bind_vt(vt);
    return wenkernel_tty_write(buf, len);
}

extern "C" long wenkernel_vt_get_termios(unsigned vt, void* buf, unsigned long len) {
    bind_vt(vt);
    return wenkernel_tty_get_termios(buf, len);
}

extern "C" long wenkernel_vt_set_termios(unsigned vt, const void* buf, unsigned long len) {
    bind_vt(vt);
    return wenkernel_tty_set_termios(buf, len);
}

/* TCSETSF：设置 termios 并丢弃已提交但未读走的输入（行缓冲由
 * wenkernel_tty_set_termios 清掉，这里清 ready 队列与 EOF/overrun 状态）。 */
extern "C" long wenkernel_vt_flush_input(unsigned vt) {
    bind_vt(vt);
    const unsigned long long flags = irq_save();
    irq_off();
    reset_line_locked();
    s.ready_head = 0;
    s.ready_tail = 0;
    s.ready_count = 0;
    s.eof_pending = false;
    s.overrun = false;
    irq_restore(flags);
    return 0;
}

extern "C" unsigned long long wenkernel_vt_get_pgrp(unsigned vt) {
    bind_vt(vt);
    return wenkernel_tty_get_pgrp();
}

extern "C" long wenkernel_vt_set_pgrp(unsigned vt, long long pgid) {
    bind_vt(vt);
    return wenkernel_tty_set_pgrp(pgid);
}

extern "C" long wenkernel_vt_set_controlling(unsigned vt) {
    bind_vt(vt);
    return wenkernel_tty_set_controlling();
}

extern "C" long wenkernel_vt_release_controlling(unsigned vt) {
    const unsigned long long flags = irq_save();
    irq_off();
    TtyState& st = g_vt[normalize_vt(vt)];
    const unsigned long long sid = sched::wenkernel_task_sid();
    if (st.ctty_sid != 0 && sid != 0 && st.ctty_sid == sid) {
        st.ctty_sid = 0;
        st.fg_pgrp = 0;
    }
    irq_restore(flags);
    return 0;
}

extern "C" long wenkernel_vt_maybe_set_controlling(unsigned vt) {
    sched::Task* t = sched::current();
    if (t == nullptr || t->pgid == 0 || t->pgid != t->sid) {
        return 0; /* 非会话 leader：Linux 下 open 不会自动取得控制终端。 */
    }
    bind_vt(vt);
    const unsigned long long flags = irq_save();
    irq_off();
    TtyState& st = g_vt[normalize_vt(vt)];
    if (st.ctty_sid == 0) {
        st.ctty_sid = t->sid;
        st.fg_pgrp = t->pgid;
    }
    irq_restore(flags);
    return 0;
}

extern "C" void wenkernel_vt_set_active(unsigned vt) {
    const unsigned long long flags = irq_save();
    irq_off();
    g_active_vt = normalize_vt(vt);
    irq_restore(flags);
    wenkernel::fb::set_active_vt(g_active_vt);
}

extern "C" unsigned wenkernel_vt_active(void) { return g_active_vt; }

extern "C" unsigned wenkernel_vt_current_index(void) {
    return vt_index_of(current_state());
}

extern "C" void wenkernel_vt_winsize(unsigned vt, unsigned* rows, unsigned* cols) {
    const wenkernel::fb::Info* info = wenkernel::fb::info();
    (void)vt;
    if (rows != nullptr) {
        *rows = info != nullptr ? info->rows : 24;
    }
    if (cols != nullptr) {
        *cols = info != nullptr ? info->cols : 80;
    }
}

namespace {
unsigned char g_vt_mode_data[WENKERNEL_VT_COUNT][8] = {};
unsigned g_vt_alloc_mask = 0x3Fu;
int g_kbd_mode = 1; /* K_XLATE */
int g_kbd_meta = 3; /* K_METABIT */
int g_kbd_leds = 0;
bool g_vt_lock_switch = false;
} // namespace

extern "C" long wenkernel_vt_openqry(void) {
    for (unsigned i = 0; i < WENKERNEL_VT_COUNT; ++i) {
        if ((g_vt_alloc_mask & (1u << i)) == 0) {
            return static_cast<long>(i + 1);
        }
    }
    return 1;
}

extern "C" long wenkernel_vt_get_state(unsigned vt, unsigned short* active,
                                       unsigned short* state,
                                       unsigned short* signal) {
    if (vt >= WENKERNEL_VT_COUNT || active == nullptr || state == nullptr ||
        signal == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    *active = static_cast<unsigned short>(wenkernel_vt_active() + 1);
    *state = static_cast<unsigned short>(g_vt_alloc_mask & 0x3Fu);
    *signal = 0;
    return 0;
}

extern "C" long wenkernel_vt_activate(unsigned vt) {
    if (vt >= WENKERNEL_VT_COUNT) {
        return -WENKERNEL_EINVAL;
    }
    if (g_vt_lock_switch && vt != wenkernel_vt_active()) {
        return -WENKERNEL_EPERM;
    }
    wenkernel_vt_set_active(vt);
    return 0;
}

extern "C" long wenkernel_vt_wait_active(unsigned vt) {
    if (vt >= WENKERNEL_VT_COUNT) {
        return -WENKERNEL_EINVAL;
    }
    while (wenkernel_vt_active() != vt) {
        if (sched::wenkernel_signal_pending() != 0) {
            return -WENKERNEL_EINTR;
        }
        sched::sched_yield();
    }
    return 0;
}

extern "C" long wenkernel_vt_disallocate(unsigned vt) {
    if (vt >= WENKERNEL_VT_COUNT) {
        return -WENKERNEL_EINVAL;
    }
    g_vt_alloc_mask &= ~(1u << vt);
    return 0;
}

extern "C" long wenkernel_vt_release_display(unsigned vt, int arg) {
    if (vt >= WENKERNEL_VT_COUNT || arg < 0 || arg > 2) {
        return -WENKERNEL_EINVAL;
    }
    return 0;
}

extern "C" long wenkernel_vt_lock_switch(unsigned vt, int on) {
    if (vt >= WENKERNEL_VT_COUNT) {
        return -WENKERNEL_EINVAL;
    }
    g_vt_lock_switch = on != 0;
    return 0;
}

extern "C" long wenkernel_vt_get_mode_data(unsigned vt, unsigned char* out8) {
    if (vt >= WENKERNEL_VT_COUNT || out8 == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    for (unsigned i = 0; i < 8; ++i) {
        out8[i] = g_vt_mode_data[vt][i];
    }
    return 0;
}

extern "C" long wenkernel_vt_set_mode_data(unsigned vt, const unsigned char* in8) {
    if (vt >= WENKERNEL_VT_COUNT || in8 == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    if (in8[0] != 0 && in8[0] != 1) {
        return -WENKERNEL_EINVAL;
    }
    for (unsigned i = 0; i < 8; ++i) {
        g_vt_mode_data[vt][i] = in8[i];
    }
    return 0;
}

extern "C" long wenkernel_vt_get_kbd_mode(unsigned vt) {
    if (vt >= WENKERNEL_VT_COUNT) {
        return -WENKERNEL_EINVAL;
    }
    return g_kbd_mode;
}

extern "C" long wenkernel_vt_set_kbd_mode(unsigned vt, int mode) {
    if (vt >= WENKERNEL_VT_COUNT || mode < 0 || mode > 4) {
        return -WENKERNEL_EINVAL;
    }
    g_kbd_mode = mode;
    return 0;
}

extern "C" long wenkernel_vt_get_kbd_meta(unsigned vt) {
    if (vt >= WENKERNEL_VT_COUNT) {
        return -WENKERNEL_EINVAL;
    }
    return g_kbd_meta;
}

extern "C" long wenkernel_vt_set_kbd_meta(unsigned vt, int meta) {
    if (vt >= WENKERNEL_VT_COUNT || (meta != 3 && meta != 4)) {
        return -WENKERNEL_EINVAL;
    }
    g_kbd_meta = meta;
    return 0;
}

extern "C" long wenkernel_vt_get_kbd_led(unsigned vt) {
    if (vt >= WENKERNEL_VT_COUNT) {
        return -WENKERNEL_EINVAL;
    }
    return g_kbd_leds;
}

extern "C" long wenkernel_vt_set_kbd_led(unsigned vt, int leds) {
    if (vt >= WENKERNEL_VT_COUNT || leds < 0 || leds > 7) {
        return -WENKERNEL_EINVAL;
    }
    g_kbd_leds = leds;
    return 0;
}

} // namespace wenkernel::tty


