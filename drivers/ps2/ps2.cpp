/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/ps2/ps2.h"

#include "config/serial.h"
#include "arch/x86_64/irq/irq.h"
#include "drivers/input/evdev.h"
#include "drivers/fb/fb.h"
#include "kernel/lib/io.h"
#include "kernel/tty/tty.h"

/*
 *  ┌───┐   ┌───┬───┬───┬───┐ ┌───┬───┬───┬───┐ ┌───┬───┬───┬───┐ ┌───┬───┬───┐
 *  │Esc│   │ F1│ F2│ F3│ F4│ │ F5│ F6│ F7│ F8│ │ F9│F10│F11│F12│ │P/S│S L│P/B│  ┌┐    ┌┐    ┌┐
 *  └───┘   └───┴───┴───┴───┘ └───┴───┴───┴───┘ └───┴───┴───┴───┘ └───┴───┴───┘  └┘    └┘    └┘
 *  ┌───┬───┬───┬───┬───┬───┬───┬───┬───┬───┬───┬───┬───┬───────┐ ┌───┬───┬───┐ ┌───┬───┬───┬───┐
 *  │~ `│! 1│@ 2│# 3│$ 4│% 5│^ 6│& 7│* 8│( 9│) 0│_ -│+ =│ BacSp │ │Ins│Hom│PUp│ │N L│ / │ * │ - │
 *  ├───┴─┬─┴─┬─┴─┬─┴─┬─┴─┬─┴─┬─┴─┬─┴─┬─┴─┬─┴─┬─┴─┬─┴─┬─┴─┬─────┤ ├───┼───┼───┤ ├───┼───┼───┼───┤
 *  │ Tab │ Q │ W │ E │ R │ T │ Y │ U │ I │ O │ P │{ [│} ]│ | \ │ │Del│End│PDn│ │ 7 │ 8 │ 9 │   │
 *  ├─────┴┬──┴┬──┴┬──┴┬──┴┬──┴┬──┴┬──┴┬──┴┬──┴┬──┴┬──┴┬──┴─────┤ └───┴───┴───┘ ├───┼───┼───┤ + │
 *  │ Caps │ A │ S │ D │ F │ G │ H │ J │ K │ L │: ;│" '│ Enter  │               │ 4 │ 5 │ 6 │   │
 *  ├──────┴─┬─┴─┬─┴─┬─┴─┬─┴─┬─┴─┬─┴─┬─┴─┬─┴─┬─┴─┬─┴─┬─┴────────┤     ┌───┐     ├───┼───┼───┼───┤
 *  │ Shift  │ Z │ X │ C │ V │ B │ N │ M │< ,│> .│? /│  Shift   │     │ ↑ │     │ 1 │ 2 │ 3 │   │
 *  ├─────┬──┴─┬─┴──┬┴───┴───┴───┴───┴───┴──┬┴───┼───┴┬────┬────┤ ┌───┼───┼───┐ ├───┴───┼───┤ E││
 *  │ Ctrl│    │Alt │         Space         │ Alt│    │    │Ctrl│ │ ← │ ↓ │ → │ │   0   │ . │←─┘│
 *  └─────┴────┴────┴───────────────────────┴────┴────┴────┴────┘ └───┴───┴───┘ └───────┴───┴───┘
 */

namespace wenkernel::ps2 {

namespace {

/* i8042 端口与命令（依据 8042 控制器公开接口约定）。 */
constexpr unsigned short kPortData = 0x60;
constexpr unsigned short kPortStatusCommand = 0x64;

constexpr unsigned char kStatusOutFull = 0x01;   /* 输出缓冲非空 */
constexpr unsigned char kStatusInFull = 0x02;    /* 输入缓冲忙 */
constexpr unsigned char kStatusAuxData = 0x20;   /* 本次输出来自 port2 */

constexpr unsigned char kCmdDisablePort1 = 0xAD;
constexpr unsigned char kCmdDisablePort2 = 0xA7;
constexpr unsigned char kCmdEnablePort1 = 0xAE;
constexpr unsigned char kCmdEnablePort2 = 0xA8;
constexpr unsigned char kCmdTestController = 0xAA;
constexpr unsigned char kCmdWriteConfig = 0x60;
constexpr unsigned char kCmdWritePort2 = 0xD4;

/* 设备命令（经 0x60 写入设备侧）。 */
constexpr unsigned char kDevReset = 0xFF;
constexpr unsigned char kDevSetDefaults = 0xF6;
constexpr unsigned char kDevEnableReporting = 0xF4;

constexpr unsigned char kReplyAck = 0xFA;
constexpr unsigned char kReplySelfTestOk = 0xAA;
/* 控制器自测通过返回 0x55（0xFC/0xFD 为失败）。 */
constexpr unsigned char kCtrlSelfTestOk = 0x55;

/* 编号含义见头文件；bit6=1 翻译模式（仅键盘路径，鼠标不理会）。 */
constexpr unsigned char kConfigValue = 0x40;

/* 超时上界：控制器/设备慢速但有限，任何命令在若干万次自旋内应完成。 */
constexpr unsigned kReplySpins = 300000u;
constexpr unsigned kFlushMaxBytes = 128u;

struct State {
    bool controller_ok;
    bool keyboard_present;
    bool mouse_present;
    unsigned char keyboard_id[2];
};

State g_ps2{};

MouseState g_mouse{};

/* M9.14：IRQ 注册结果（探测成功后填充）。 */
bool g_keyboard_irq = false;
bool g_mouse_irq = false;
unsigned g_keyboard_gsi = 0;
unsigned g_mouse_gsi = 0;

/* 键盘解码状态：翻译后的 set-1 字节流。 */
bool g_kbd_shift = false;
bool g_kbd_caps = false;
bool g_kbd_e0 = false;
bool g_kbd_break = false;
/* M24：Ctrl+Alt+F1..F6 的修饰键状态（set-1 make code 0x1D/0x38）。 */
bool g_kbd_ctrl = false;
bool g_kbd_alt = false;

/* 鼠标递增解码状态：0..2 表示已积累的包字节数。 */
unsigned g_mouse_phase = 0;
unsigned char g_mouse_packet[3] = {0, 0, 0};

/* M11.7：evdev 设备槽（-1 = 未注册）；键鼠事件同时注入 TTY 与 evdev。 */
int g_kbd_evdev = -1;
int g_mouse_evdev = -1;

/* M11.7：set-1 scancode -> Linux KEY_*（input-event-codes.h）。0 表示无映射。
 * ASCII 注入仍由 kScanNormal/kScanShift 负责，本表只服务 evdev。 */
constexpr unsigned short kKeyNormal[128] = {
    /* 0x00 */ 0, 1 /*KEY_ESC*/, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 /*KEY_0*/, 12, 13,
    14 /*BACKSPACE*/, 15 /*TAB*/,
    /* 0x10 */ 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28 /*ENTER*/, 29 /*LEFTCTRL*/,
    30, 31,
    /* 0x20 */ 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43,
    44, 45, 46, 47,
    /* 0x30 */ 48, 49, 50, 51, 52, 53, 54 /*RIGHTSHIFT*/, 55 /*KPASTERISK*/,
    56 /*LEFTALT*/, 57 /*SPACE*/, 58 /*CAPSLOCK*/, 59, 60, 61, 62, 63,
    /* 0x40 */ 64, 65, 66, 67, 68, 69 /*NUMLOCK*/, 70 /*SCROLLLOCK*/, 71,
    72, 73, 74, 75, 76, 77, 78, 79,
    /* 0x50 */ 80, 81, 82, 83, 0, 0, 0, 87 /*F11*/,
    88 /*F12*/, 0, 0, 0, 0, 0, 0, 0,
    /* 0x60 */ 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    /* 0x70 */ 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0
};

/* E0 前缀扩展键（set-1）。 */
constexpr unsigned short kKeyExtended[128] = {
    /* 0x00 */ 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    /* 0x10 */ 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 96 /*KPENTER*/, 97 /*RIGHTCTRL*/, 0, 0,
    /* 0x20 */ 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    /* 0x30 */ 0, 0, 0, 0, 0, 98 /*KPSLASH*/, 0, 99 /*SYSRQ*/,
    100 /*RIGHTALT*/, 0, 0, 0, 0, 0, 0, 0,
    /* 0x40 */ 0, 0, 0, 0, 0, 0, 0, 102 /*HOME*/,
    103 /*UP*/, 104 /*PAGEUP*/, 0, 105 /*LEFT*/, 0, 106 /*RIGHT*/, 0, 107 /*END*/,
    /* 0x50 */ 108 /*DOWN*/, 109 /*PAGEDOWN*/, 110 /*INSERT*/, 111 /*DELETE*/, 0, 0,
    0, 0, 0, 0, 0, 125 /*LEFTMETA*/, 126 /*RIGHTMETA*/, 127 /*COMPOSE*/,
    0, 0
};

bool wait_output(unsigned char* value, bool* from_aux) {
    for (unsigned i = 0; i < kReplySpins; i++) {
        /* M11 perf 轮：自旋加 pause，降低端口 I/O 风暴对总线/低功耗态的搅动。 */
        __asm__ volatile("pause");
        const unsigned char status = io_inb(kPortStatusCommand);
        if ((status & kStatusOutFull) != 0) {
            if (value != nullptr) {
                *value = io_inb(kPortData);
            }
            if (from_aux != nullptr) {
                *from_aux = (status & kStatusAuxData) != 0;
            }
            return true;
        }
    }
    return false;
}

void drain_output() {
    for (unsigned i = 0; i < kFlushMaxBytes; i++) {
        const unsigned char status = io_inb(kPortStatusCommand);
        if ((status & kStatusOutFull) == 0) {
            return;
        }
        (void)io_inb(kPortData);
    }
}

void wait_input_clear() {
    for (unsigned i = 0; i < kReplySpins; i++) {
        if ((io_inb(kPortStatusCommand) & kStatusInFull) == 0) {
            return;
        }
    }
}

/* count 位宽的符号扩展（鼠标位移 8 位）。 */
int extend(int value, unsigned count) {
    return (value & ((1 << count) - 1)) | ~((1 << count) - 1);
}

void send_command(unsigned char command) {
    wait_input_clear();
    io_outb(kPortStatusCommand, command);
}

void send_port2_command(unsigned char command) {
    send_command(kCmdWritePort2);
    wait_input_clear();
    io_outb(kPortData, command);
}

void send_port1_command(unsigned char command) {
    wait_input_clear();
    io_outb(kPortData, command);
}

bool device_aux(bool is_aux, unsigned char command) {
    if (is_aux) {
        send_port2_command(command);
    } else {
        send_port1_command(command);
    }
    unsigned char reply = 0;
    if (!wait_output(&reply, nullptr)) {
        return false;
    }
    return reply == kReplyAck;
}

/* 设备复位序列：ACK(0xFA) -> 自检通过(0xAA) -> 设备 ID 1..2 字节。 */
bool reset_device(bool is_aux, unsigned char id[2], unsigned id_len) {
    if (!device_aux(is_aux, kDevReset)) {
        return false;
    }
    unsigned char reply = 0;
    if (!wait_output(&reply, nullptr)) {
        return false;
    }
    if (reply != kReplySelfTestOk) {
        return false;
    }
    for (unsigned i = 0; i < id_len; i++) {
        id[i] = 0;
    }
    for (unsigned i = 0; i < id_len; i++) {
        unsigned char next = 0;
        if (!wait_output(&next, nullptr)) {
            break; /* 鼠标只有 1 字节 ID；不足视为结束。 */
        }
        id[i] = next;
    }
    return true;
}

bool probe_keyboard() {
    send_command(kCmdEnablePort1);
    unsigned char id[2] = {0, 0};
    if (!reset_device(false, id, 2)) {
        return false;
    }
    g_ps2.keyboard_id[0] = id[0];
    g_ps2.keyboard_id[1] = id[1];
    return true;
}

bool probe_mouse() {
    send_command(kCmdEnablePort2);
    unsigned char id[1] = {0};
    if (!reset_device(true, id, 1)) {
        return false;
    }
    /* 标准鼠标 ID = 0x00；滚轮/5 键鼠标返回 0x03/0x04。 */
    (void)id[0];
    if (!device_aux(true, kDevSetDefaults) ||
        !device_aux(true, kDevEnableReporting)) {
        return false;
    }
    return true;
}

/* M9.14：翻译后 set-1 scancode（0x00..0x7F）→ ASCII，0 表示不产生字节。
 * 只覆盖主区可打印字符与回车/退格/Tab/Esc/空格；shift 第二张表给
 * 大写与上档符号。extended（0xE0 前缀：方向键/keypad enter/ctrl 等）
 * 不注入。break 码只对字母数字注 0x80 供行规程序判断，其余丢弃。 */
constexpr char kScanNormal[128] = {
    /* 0x00 */ 0, 0x1B, '1', '2', '3', '4', '5', '6',
               '7', '8', '9', '0', '-', '=', '\b', '\t',
    /* 0x10 */ 'q', 'w', 'e', 'r', 't', 'y', 'u', 'i',
               'o', 'p', '[', ']', '\r', 0, 'a', 's',
    /* 0x20 */ 'd', 'f', 'g', 'h', 'j', 'k', 'l', ';',
               '\'', '`', 0, '\\', 'z', 'x', 'c', 'v',
    /* 0x30 */ 'b', 'n', 'm', ',', '.', '/', 0, 0,
               0, ' ', 0, 0, 0, 0, 0, 0,
    /* 0x40 */ 0, 0, 0, 0, 0, 0, 0, 0,
               0, 0, 0, 0, 0, 0, 0, 0,
    /* 0x50 */ 0, 0, 0, 0, 0, 0, '\\', 0,
               0, 0, 0, 0, 0, 0, 0, 0,
    /* 0x60 */ 0, 0, 0, 0, 0, 0, 0, 0,
               0, 0, 0, 0, 0, 0, 0, 0,
    /* 0x70 */ 0, 0, 0, 0, 0, 0, 0, 0,
               0, 0, 0, 0, 0, 0, 0, 0
};
constexpr char kScanShift[128] = {
    /* 0x00 */ 0, 0x1B, '!', '@', '#', '$', '%', '^',
               '&', '*', '(', ')', '_', '+', '\b', '\t',
    /* 0x10 */ 'Q', 'W', 'E', 'R', 'T', 'Y', 'U', 'I',
               'O', 'P', '{', '}', '\r', 0, 'A', 'S',
    /* 0x20 */ 'D', 'F', 'G', 'H', 'J', 'K', 'L', ':',
               '"', '~', 0, '|', 'Z', 'X', 'C', 'V',
    /* 0x30 */ 'B', 'N', 'M', '<', '>', '?', 0, 0,
               0, ' ', 0, 0, 0, 0, 0, 0,
    /* 0x40 */ 0, 0, 0, 0, 0, 0, 0, 0,
               0, 0, 0, 0, 0, 0, 0, 0,
    /* 0x50 */ 0, 0, 0, 0, 0, 0, '|', 0,
               0, 0, 0, 0, 0, 0, 0, 0,
    /* 0x60 */ 0, 0, 0, 0, 0, 0, 0, 0,
               0, 0, 0, 0, 0, 0, 0, 0,
    /* 0x70 */ 0, 0, 0, 0, 0, 0, 0, 0,
               0, 0, 0, 0, 0, 0, 0, 0
};

/* 递增解码键盘字节流并注入 TTY（ISR/任务上下文皆可）。 */
#if WENKERNEL_SELFTEST
void kbd_feed(unsigned char byte) {
    if (byte == 0xE0) {
        g_kbd_e0 = true;
        return;
    }
    if (byte == 0xF0) {
        g_kbd_break = true;
        return;
    }
    const bool extended = g_kbd_e0;
    const bool break_code = g_kbd_break;
    g_kbd_e0 = false;
    g_kbd_break = false;
    /* set-1 的 break 是 0x80|make；F0 形式（未翻译的 set-2）也按 break 处理。 */
    const bool is_break = break_code || byte >= 128;
    const unsigned char code = static_cast<unsigned char>(byte & 0x7F);

    /* M11.7：先投递 evdev 事件（含修饰键与 E0 扩展键），ASCII 注入逻辑不变。 */
    if (g_kbd_evdev >= 0) {
        const unsigned short key =
            extended ? kKeyExtended[code] : kKeyNormal[code];
        if (key != 0) {
            wenkernel::input::evdev_emit(g_kbd_evdev, wenkernel::input::kEvKey, key,
                                     is_break ? 0 : 1);
            wenkernel::input::evdev_emit(g_kbd_evdev, wenkernel::input::kEvSyn,
                                     wenkernel::input::kSynReport, 0);
        }
    }

    /* M24：Ctrl+Alt+F1..F6 —— 在 ASCII 注入之前吞掉，切换 VT 后返回。
     * 修饰键的 make/break 照常记录；F 键本身不进入行规程。
     * M25：右 Ctrl/右 Alt 走 E0 前缀（extended），这里也要记录——否则
     * 用右侧修饰键按 Ctrl+Alt+F、或右手按 Ctrl+C，全都失效。 */
    if (code == 0x1D) {
        g_kbd_ctrl = !is_break;
    } else if (code == 0x38) {
        g_kbd_alt = !is_break;
    } else if (!extended && g_kbd_ctrl && g_kbd_alt && !is_break &&
               code >= 0x3B && code <= 0x40) {
        wenkernel_vt_set_active(code - 0x3B);
        return;
    }

    /* 0xE0 0x2A / 0xE0 0xB8 是 fake shift：只用于 E0 序列同步，忽略。 */
    if (!extended && (code == 0x2A || code == 0x36)) {
        g_kbd_shift = !is_break;
        return;
    }
    /* M26：CapsLock（0x3A）——此前完全没接，按了等于没按，用户报的
     * "输入不了大写"就是它。make 翻转、break 忽略（与 Linux 一致）。 */
    if (!extended && code == 0x3A) {
        if (!is_break) {
            g_kbd_caps = !g_kbd_caps;
        }
        return;
    }
    /* M26：Shift+PageUp/PageDown 翻滚动历史，Shift+Up/Down 按行翻，
     * Shift+Home/End 跳到最早/回到实时屏。必须在 ASCII 注入前吞掉：
     * cooked 行规程会把 ESC 引导序列整体丢弃，方向键到不了应用，
     * 控制台也就没有任何回看入口。 */
    if (!is_break && g_kbd_shift && extended) {
        if (code == 0x49) {
            wenkernel_fb_scroll_pages(1);
            return;
        }
        if (code == 0x51) {
            wenkernel_fb_scroll_pages(-1);
            return;
        }
        if (code == 0x48) {
            wenkernel_fb_scroll_lines(1);
            return;
        }
        if (code == 0x50) {
            wenkernel_fb_scroll_lines(-1);
            return;
        }
        if (code == 0x47) { /* Home：跳到历史最早一行 */
            wenkernel_fb_scroll_lines(0x7FFFFFFF);
            return;
        }
        if (code == 0x4F) { /* End：回实时屏 */
            wenkernel_fb_scroll_lines(-0x7FFFFFFF);
            return;
        }
    }
    if (byte >= 128) {
        return;
    }
    const char base = kScanNormal[byte];
    /* 字母受 Shift 与 CapsLock 的异或控制（Caps 打开时按 Shift 反而小写）；
     * 数字与符号只受 Shift 影响，Caps 不改变它们。 */
    char c = base;
    if (base >= 'a' && base <= 'z') {
        c = (g_kbd_shift != g_kbd_caps)
                ? static_cast<char>(base - 'a' + 'A')
                : base;
    } else if (g_kbd_shift) {
        c = kScanShift[byte];
    }
    if (c == 0) {
        return;
    }
    if (!break_code) {
        /* M26：有键盘输入就回实时屏——翻着历史打字，回显落在屏幕外，
         * 看起来像"输入被吞了"。 */
        wenkernel_fb_scroll_bottom();
        /* M25：Ctrl 组合键必须翻译成控制字符（Linux/PC 键盘约定）。此前
         * Ctrl 只用于 VT 切换，字母键仍按可打印字符注入——按 Ctrl+C 送进
         * 行规程的是 'c'，ISIG 的 VINTR 分支永远命中不了，这就是"Ctrl+C
         * 没用"的根因。Ctrl+字母 → 0x01..0x1A；标点按 ASCII 的经典映射
         * （^[ ^\ ^] ^^ ^_ ^?）。Ctrl+空格/@/2 生成 NUL，内核无消费者，
         * 直接丢弃。 */
        if (g_kbd_ctrl) {
            char ctrl = 0;
            if (c >= 'a' && c <= 'z') {
                ctrl = static_cast<char>(c - 'a' + 1);
            } else if (c >= 'A' && c <= 'Z') {
                ctrl = static_cast<char>(c - 'A' + 1);
            } else if (c == '[') {
                ctrl = 0x1B;
            } else if (c == '\\') {
                ctrl = 0x1C;
            } else if (c == ']') {
                ctrl = 0x1D;
            } else if (c == '^' || c == '6') {
                ctrl = 0x1E;
            } else if (c == '_' || c == '-') {
                ctrl = 0x1F;
            } else if (c == '?' || c == '/') {
                ctrl = 0x7F;
            }
            if (ctrl != 0) {
                wenkernel_tty_inject_char(ctrl);
            }
            return;
        }
        wenkernel_tty_inject_char(c);
        return;
    }
    /* break：仅字母/数字给 0x80 标志，供行规程类程序区分按下/释放。 */
    if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
        (c >= 'a' && c <= 'z')) {
        wenkernel_tty_inject_char(static_cast<char>(c | 0x80));
    }
}
#endif /* WENKERNEL_SELFTEST */

/* 递增解码鼠标 3 字节包（与 mouse_poll 共用判定规则）。 */
void mouse_feed(unsigned char byte) {
    if (g_mouse_phase == 0) {
        if ((byte & 0x08) == 0) {
            g_mouse.dropped++;
            g_mouse.synced = false;
            return;
        }
        g_mouse.synced = true;
    }
    g_mouse_packet[g_mouse_phase] = byte;
    g_mouse_phase++;
    if (g_mouse_phase < 3) {
        return;
    }
    g_mouse_phase = 0;
    const unsigned char first = g_mouse_packet[0];
    const int buttons = first & 0x7;
    const int x_neg = (first & 0x10) != 0;
    const int y_neg = (first & 0x20) != 0;
    int dx = static_cast<int>(g_mouse_packet[1]);
    int dy = static_cast<int>(g_mouse_packet[2]);
    if (x_neg) {
        dx = extend(dx, 8);
    }
    if (y_neg) {
        dy = extend(dy, 8);
    }

    /* M11.7：按钮/位移投递 evdev；PS/2 的 dy 正方向向上，Linux REL_Y
     * 正方向向下，故取 -dy。 */
    if (g_mouse_evdev >= 0) {
        int prev = g_mouse.buttons;
        bool any = false;
        const int masks[3] = {0x1, 0x2, 0x4};
        const unsigned short codes[3] = {wenkernel::input::kBtnLeft,
                                         wenkernel::input::kBtnRight,
                                         wenkernel::input::kBtnMiddle};
        for (unsigned i = 0; i < 3; i++) {
            const bool now = (buttons & masks[i]) != 0;
            const bool was = (prev & masks[i]) != 0;
            if (now != was) {
                wenkernel::input::evdev_emit(g_mouse_evdev, wenkernel::input::kEvKey,
                                         codes[i], now ? 1 : 0);
                any = true;
            }
        }
        if (dx != 0) {
            wenkernel::input::evdev_emit(g_mouse_evdev, wenkernel::input::kEvRel,
                                     wenkernel::input::kRelX, dx);
            any = true;
        }
        if (dy != 0) {
            wenkernel::input::evdev_emit(g_mouse_evdev, wenkernel::input::kEvRel,
                                     wenkernel::input::kRelY, -dy);
            any = true;
        }
        if (any) {
            wenkernel::input::evdev_emit(g_mouse_evdev, wenkernel::input::kEvSyn,
                                     wenkernel::input::kSynReport, 0);
        }
    }

    g_mouse.buttons = buttons;
    g_mouse.dx = dx;
    g_mouse.dy = dy;
    g_mouse.packets++;
}

/* IRQ1：输出缓冲非空且非 aux 数据才归键盘；处理后 true 触发 EOI。 */
bool keyboard_irq_handler(unsigned, void*) {
    if (!g_ps2.keyboard_present || !g_keyboard_irq) {
        return false;
    }
    const unsigned char status = io_inb(kPortStatusCommand);
    if ((status & (kStatusOutFull | kStatusAuxData)) != kStatusOutFull) {
        return false;
    }
    kbd_feed(io_inb(kPortData));
    return true;
}

/* IRQ12：输出缓冲非空且来自 port2 才归鼠标。 */
bool mouse_irq_handler(unsigned, void*) {
    if (!g_ps2.mouse_present || !g_mouse_irq) {
        return false;
    }
    const unsigned char status = io_inb(kPortStatusCommand);
    if ((status & (kStatusOutFull | kStatusAuxData)) !=
        (kStatusOutFull | kStatusAuxData)) {
        return false;
    }
    mouse_feed(io_inb(kPortData));
    return true;
}

/* ISA IRQ → GSI 注册（含 override flags；成功后仍保持屏蔽）。 */
bool request_isa_irq(uint8_t isa_irq, wenkernel::arch::IrqHandler handler,
                     const char* name, unsigned* gsi_out) {
    uint32_t gsi = 0;
    uint16_t flags = 0;
    if (!wenkernel::arch::irq_isa_to_gsi(isa_irq, &gsi, &flags)) {
        return false;
    }
    if (gsi >= wenkernel::arch::IRQ_MAX_GSI) {
        return false;
    }
    if (!wenkernel::arch::irq_request(gsi, flags, handler, nullptr, name)) {
        return false;
    }
    *gsi_out = gsi;
    return true;
}

} // namespace

bool init() {
    g_ps2 = State{};
    g_mouse = MouseState{};
    g_keyboard_irq = false;
    g_mouse_irq = false;
    g_kbd_shift = false;
    g_kbd_caps = false;
    g_kbd_e0 = false;
    g_kbd_break = false;
    g_kbd_ctrl = false;
    g_kbd_alt = false;
    g_mouse_phase = 0;
    g_kbd_evdev = -1;
    g_mouse_evdev = -1;

    /* 摸底：复位自测前先清缓冲，避免残障回应混淆。 */
    drain_output();
    send_command(kCmdDisablePort1);
    send_command(kCmdDisablePort2);
    drain_output();

    send_command(kCmdTestController);
    unsigned char reply = 0;
    if (!wait_output(&reply, nullptr) || reply != kCtrlSelfTestOk) {
        serial_puts_line("[ps2] controller self-test failed");
        return false;
    }
    g_ps2.controller_ok = true;

    /* 写配置：探测期关闭两个设备的 IRQ（仅时钟+翻译位）；全程轮询。 */
    send_command(kCmdWriteConfig);
    wait_input_clear();
    io_outb(kPortData, kConfigValue);

    g_ps2.keyboard_present = probe_keyboard();
    if (!g_ps2.keyboard_present) {
        drain_output();
    }
    g_ps2.mouse_present = probe_mouse();
    if (!g_ps2.mouse_present) {
        drain_output();
    }

    serial_write_str("[ps2] controller ok, keyboard=");
    serial_write_dec(g_ps2.keyboard_present);
    serial_write_str(" mouse=");
    serial_write_dec(static_cast<unsigned long long>(g_ps2.mouse_present ? 1 : 0));
    serial_write_str("\r\n");

    /* M9.14：探测成功后注册 IRQ1/IRQ12，重写配置字节打开对应 IRQ
     * 使能位，再 irq_enable。键盘先并入 TTY（attach 允许早于
     * tty::init，效果挂起）；IRQ 注册失败的设备保持轮询模型。 */
    if (g_ps2.keyboard_present) {
        wenkernel_tty_attach_input_source("ps2");
    }
    unsigned char config = kConfigValue;
    if (g_ps2.keyboard_present &&
        request_isa_irq(1, keyboard_irq_handler, "ps2-keyboard",
                        &g_keyboard_gsi)) {
        config |= 0x01;
        g_keyboard_irq = true;
    }
    if (g_ps2.mouse_present &&
        request_isa_irq(12, mouse_irq_handler, "ps2-mouse",
                        &g_mouse_gsi)) {
        config |= 0x02;
        g_mouse_irq = true;
    }
    send_command(kCmdWriteConfig);
    wait_input_clear();
    io_outb(kPortData, config);
    if (g_keyboard_irq) {
        (void)wenkernel::arch::irq_enable(g_keyboard_gsi);
    }
    if (g_mouse_irq) {
        (void)wenkernel::arch::irq_enable(g_mouse_gsi);
    }
    serial_write_str("[ps2] irq=");
    if (g_keyboard_irq || g_mouse_irq) {
        serial_write_str("on(kbd=");
        serial_write_dec(g_keyboard_irq);
        serial_write_str(",mouse=");
        serial_write_dec(g_mouse_irq);
        serial_write_str(")");
    } else if (g_ps2.keyboard_present || g_ps2.mouse_present) {
        serial_write_str("unavailable; polling fallback");
    } else {
        serial_write_str("off (no devices)");
    }
    serial_write_str("\r\n");
    if (!g_ps2.keyboard_present && !g_ps2.mouse_present) {
        /* 控制器活，但没有可用的设备侧：仍算 init 成功。 */
    }

    /* M11.7：注册 evdev 设备，供 /dev/input/eventN 与 X 输入栈使用。
     * evdev 注册不依赖中断模型，轮询退化时同样有效。 */
    if (g_ps2.keyboard_present) {
        g_kbd_evdev = wenkernel::input::evdev_register(
            "AT Translated Set 2 keyboard", "isa0060/serio0", 0x11, 0x0001,
            0x0001, 0xab41);
        if (g_kbd_evdev >= 0) {
            wenkernel::input::evdev_set_bit(g_kbd_evdev, wenkernel::input::kEvSyn,
                                        wenkernel::input::kSynReport);
            for (unsigned code = 0; code < 128; code++) {
                if (kKeyNormal[code] != 0) {
                    wenkernel::input::evdev_set_bit(g_kbd_evdev, wenkernel::input::kEvKey,
                                                kKeyNormal[code]);
                }
                if (kKeyExtended[code] != 0) {
                    wenkernel::input::evdev_set_bit(g_kbd_evdev, wenkernel::input::kEvKey,
                                                kKeyExtended[code]);
                }
            }
            /* LED：NUM/CAPS/SCROLL（Linux ledbit 0..2）。 */
            for (unsigned led = 0; led < 3; led++) {
                wenkernel::input::evdev_set_bit(g_kbd_evdev, wenkernel::input::kEvLed,
                                            static_cast<unsigned short>(led));
            }
        }
    }
    if (g_ps2.mouse_present) {
        g_mouse_evdev = wenkernel::input::evdev_register(
            "ImPS/2 Generic Wheel Mouse", "isa0060/serio1", 0x11, 0x0002,
            0x0001, 0x0000);
        if (g_mouse_evdev >= 0) {
            wenkernel::input::evdev_set_bit(g_mouse_evdev, wenkernel::input::kEvSyn,
                                        wenkernel::input::kSynReport);
            wenkernel::input::evdev_set_bit(g_mouse_evdev, wenkernel::input::kEvKey,
                                        wenkernel::input::kBtnLeft);
            wenkernel::input::evdev_set_bit(g_mouse_evdev, wenkernel::input::kEvKey,
                                        wenkernel::input::kBtnRight);
            wenkernel::input::evdev_set_bit(g_mouse_evdev, wenkernel::input::kEvKey,
                                        wenkernel::input::kBtnMiddle);
            wenkernel::input::evdev_set_bit(g_mouse_evdev, wenkernel::input::kEvRel,
                                        wenkernel::input::kRelX);
            wenkernel::input::evdev_set_bit(g_mouse_evdev, wenkernel::input::kEvRel,
                                        wenkernel::input::kRelY);
        }
    }
    return true;
}

bool controller_ok() {
    return g_ps2.controller_ok;
}

bool keyboard_present() {
    return g_ps2.keyboard_present;
}

bool mouse_present() {
    return g_ps2.mouse_present;
}

void mouse_poll() {
    /* M9.14：IRQ 模式下鼠标包由 IRQ12 推进，轮询路径直接退出；
     * 保留本入口作为无中断退化与自测注入路径。 */
    if (g_mouse_irq) {
        return;
    }
    if (!g_ps2.mouse_present) {
        return;
    }
    /* 一次最多处理 4 个包：容忍鼠标事件集攒时排空输出缓冲。
     * M11 perf 轮：先查一次状态位，无数据立即返回——此前 idle 循环每圈
     * 误用 wait_output 的 30 万次端口自旋（它是给命令应答等待用的），
     * 轮询退化模式下空闲 CPU 被无谓搅热。 */
    for (unsigned n = 0; n < 4; n++) {
        if ((io_inb(kPortStatusCommand) & kStatusOutFull) == 0) {
            return;
        }
        bool from_aux = false;
        unsigned char byte = 0;
        if (!wait_output(&byte, &from_aux)) {
            return;
        }
        /* 非鼠标来源（键盘等）：直接丢弃，重新尝试同步。 */
        if (!from_aux) {
            g_mouse.dropped++;
            g_mouse.synced = false;
            continue;
        }
        /* 判定与字节流推进与 IRQ 路径共用 mouse_feed（3 字节包，
         * 首字节 bit3=1）。 */
        mouse_feed(byte);
    }
}

bool irq_ready() {
    return g_keyboard_irq || g_mouse_irq;
}

const MouseState& mouse_state() {
    return g_mouse;
}

#if WENKERNEL_SELFTEST
int selftest() {
    if (!g_ps2.controller_ok) {
        return -1;
    }
    if (!g_ps2.keyboard_present && !g_ps2.mouse_present) {
        return 0;
    }
    /* 存在设备 + 控制器自测通过即算通过；具体 packets 数依赖用户移动
     * 鼠标，X/Y 位移留待运行期。 */
    return 1;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::ps2


