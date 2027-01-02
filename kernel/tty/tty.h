/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_TTY_TTY_H
#define WENKERNEL_KERNEL_TTY_TTY_H

/*
 * M9.3：串口控制台行规程。
 *
 * cooked（ICANON）模式：行缓冲、退格、Ctrl-C/Ctrl-D/Ctrl-U、回显、
 * 有界 ready 环与 EOF/overrun 语义。M10.32 起 termios 活动设置真实生效：
 * sys_ioctl 的 TCGETS/TCSETS 一族经 wenkernel_tty_{get,set}_termios 读写，
 * ICANON/ECHO/ISIG（cooked 侧）与 OPOST+ONLCR（输出翻译）被行规程消费；
 * 非 ICANON 走 raw 通路（逐字节透传、ESC 序列不吞、不组行）。
 * 其余位（波特率、奇偶、流控、VMIN/VTIME 等）原样存取、不影响行为。
 */

struct boot_params;

namespace wenkernel::tty {

/* 初始化选定的 UART 并注册 RX 中断。失败时禁用输入，日志输出继续。 */
bool init(const struct boot_params* bp);

/* 纯软件行规程自测；不依赖真实输入中断。 */
bool selftest();

unsigned long long rx_bytes();
unsigned long long tx_bytes();
unsigned long long rx_errors();
unsigned long long line_overflows();
unsigned long long intr_count();

} // namespace wenkernel::tty

#ifdef __cplusplus
extern "C" {
#endif

/* 阻塞读取一行（最多到第一个 '\n'）；返回字节数、0=EOF 或负 WENKERNEL 错误码。 */
long wenkernel_tty_read(void* buf, unsigned long len);

/* 行编辑状态查询：events 为 Linux POLLIN/POLLOUT；返回就绪的 POLL* 位。 */
long wenkernel_tty_poll_events(unsigned long events);

/* 控制台输出（OPOST：'\n' -> "\r\n"）；返回写入长度或负错误码。 */
long wenkernel_tty_write(const void* buf, unsigned long len);

/*
 * 外部输入源接口（USB HID 键盘、i8042 键盘等非 UART 设备）。
 *
 * 注入的字节与 UART RX 中断走同一条行规程，行编辑、回显、ready 环与
 * EOF/overrun 语义完全一致。可在任务上下文或中断上下文调用，内部自带
 * cli/sti 临界区；调用方不需要（也不应该）自己关中断。
 *
 * attach 与 inject 都可以在 tty::init() 之前调用：kmain 里 device_init()
 * 早于 tty::init()，而 init() 会清零行规程状态，所以 attach 的效果被挂起
 * 保存、由 init() 结尾重新套用。init() 之前注入的字节会随清零一并丢弃。
 */

/* 声明一个非 UART 输入源已就绪：置 input_ok，使 wenkernel_tty_read 不再立即
 * 返回 -WENKERNEL_EIO。没有 COM1 的机器上 UART 探测必然失败，控制台输入只能
 * 由这里恢复。name 仅用于日志（截断到 15 字节），可传 nullptr。 */
void wenkernel_tty_attach_input_source(const char* name);

/* 向行规程注入单个字节 / 一段字节（如 HID boot protocol 解出的 ASCII）。 */
void wenkernel_tty_inject_char(char c);
void wenkernel_tty_inject_bytes(const void* buf, unsigned long len);

/* M10.32：termios 桥（36 字节 Linux 内核 termios 布局：4×u32 标志 +
 * c_line@16 + cc[19]@17）。返回 0 或负 WENKERNEL 错误码（buf 空 / len<36 →
 * -WENKERNEL_EINVAL）。set 会丢弃未提交的行缓冲（与 Linux 语义一致）。 */
long wenkernel_tty_get_termios(void* buf, unsigned long len);
long wenkernel_tty_set_termios(const void* buf, unsigned long len);

/*
 * M10.33：前台进程组 / 控制会话桥。
 *
 * get 返回当前前台进程组（0 = 尚无前台组，调用方自行回退——sys_ioctl 的
 * TIOCGPGRP 在 fg==0 时回填调用者自身 pgid，防 busybox ash setjobctl
 * 的 tcgetpgrp==getpgrp 比较自旋）。
 *
 * set（TIOCSPGRP）：pgid<=0 → -WENKERNEL_EINVAL；无控制会话记录时组存在
 * 即接受（退化），有记录时调用者必须在控制会话内且目标组存在于该会话，
 * 否则 -WENKERNEL_EPERM。
 *
 * controlling（TIOCSCTTY）：把调用者的会话登记为控制会话并认领前台组。
 * force/抢占语义不做（记偏差）。
 */
unsigned long long wenkernel_tty_get_pgrp(void);
long wenkernel_tty_set_pgrp(long long pgid);
long wenkernel_tty_set_controlling(void);

/* M24：虚拟终端（tty1..tty6）。vt == WENKERNEL_VT_ACTIVE(0xFFFF) 表示
 * 「当前显示终端」，用于 /dev/console、/dev/tty、/dev/ttyS0 这类别名。 */
#define WENKERNEL_VT_ACTIVE 0xFFFFu
#define WENKERNEL_VT_CURRENT 0xFFFEu
#define WENKERNEL_VT_COUNT 6u

long wenkernel_vt_read(unsigned vt, void* buf, unsigned long len);
long wenkernel_vt_write(unsigned vt, const void* buf, unsigned long len);
long wenkernel_vt_get_termios(unsigned vt, void* buf, unsigned long len);
long wenkernel_vt_set_termios(unsigned vt, const void* buf, unsigned long len);
/* TCSETSF 的输入队列丢弃（清行缓冲与已提交未读字节）。 */
long wenkernel_vt_flush_input(unsigned vt);
unsigned long long wenkernel_vt_get_pgrp(unsigned vt);
long wenkernel_vt_set_pgrp(unsigned vt, long long pgid);
long wenkernel_vt_set_controlling(unsigned vt);
/* TIOCNOTTY：会话与前台组都指向调用者时剥离，返回 0。 */
long wenkernel_vt_release_controlling(unsigned vt);
/* open(2) 自动取得控制终端：仅会话 leader 且该 VT 尚无控制会话时生效。 */
long wenkernel_vt_maybe_set_controlling(unsigned vt);
/* 把该 VT 绑成调用任务的默认控制台（open 时无条件调用，与 ctty 语义无关）。 */
void wenkernel_vt_bind(unsigned vt);
void wenkernel_vt_set_active(unsigned vt);
unsigned wenkernel_vt_active(void);
/* 当前任务绑定的 VT（未绑定时为 0）。 */
unsigned wenkernel_vt_current_index(void);
void wenkernel_vt_winsize(unsigned vt, unsigned* rows, unsigned* cols);

/* Linux VT / KD console ioctl support (systemd-free console session path). */
long wenkernel_vt_openqry(void);
long wenkernel_vt_get_state(unsigned vt, unsigned short* active,
                            unsigned short* state, unsigned short* signal);
long wenkernel_vt_activate(unsigned vt);
long wenkernel_vt_wait_active(unsigned vt);
long wenkernel_vt_disallocate(unsigned vt);
long wenkernel_vt_release_display(unsigned vt, int arg);
long wenkernel_vt_lock_switch(unsigned vt, int on);
long wenkernel_vt_get_mode_data(unsigned vt, unsigned char* out8);
long wenkernel_vt_set_mode_data(unsigned vt, const unsigned char* in8);
long wenkernel_vt_get_kbd_mode(unsigned vt);
long wenkernel_vt_set_kbd_mode(unsigned vt, int mode);
long wenkernel_vt_get_kbd_meta(unsigned vt);
long wenkernel_vt_set_kbd_meta(unsigned vt, int meta);
long wenkernel_vt_get_kbd_led(unsigned vt);
long wenkernel_vt_set_kbd_led(unsigned vt, int leds);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_KERNEL_TTY_TTY_H */

