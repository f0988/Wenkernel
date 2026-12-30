/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_TTY_PTY_H
#define WENKERNEL_KERNEL_TTY_PTY_H

/*
 * M22：POSIX 伪终端（pty）。
 *
 * 一对 pty 由主设备（master，`/dev/ptmx` 每次 open 新建）与从设备
 * （slave，`/dev/pts/N`）组成。slave 侧跑完整行规程（ICANON/ECHO/ISIG/
 * OPOST），与 console 的 `kernel/tty/tty.cpp` 语义一致；master 侧是原始
 * 字节流，由用户态终端模拟器/sshd 读写。
 *
 * 数据方向：
 *   master write  -> slave 行规程输入（等同键盘敲入）
 *   slave  read   <- 行规程提交的行（或 raw 模式的字节）
 *   slave  write  -> OPOST 处理后进 master 读取队列
 *   master read   <- 上面那条队列
 *
 * 与 console 的差异：不做 ESC 序列吞咽。console 吞 ESC 是因为真实键盘
 * 不该产生转义序列；pty 的 master 端本来就是终端模拟器，方向键/CPR 响应
 * 必须原样送到 slave 的应用（vim、bash readline 依赖它）。
 */

namespace wenkernel::pty {

constexpr int kMaxPtys = 16;

/* 初始化槽表（幂等）。 */
void init();

/* 纯软件自测：行规程、EOF、回显、OPOST、termios 切换。 */
bool selftest();

} // namespace wenkernel::pty

#ifdef __cplusplus
extern "C" {
#endif

/* 分配一对 pty，返回槽号（0..kMaxPtys-1）或负 WENKERNEL 错误码。
 * 主设备 open 时调用；slave 随后可按 /dev/pts/N 打开。 */
long wenkernel_pty_alloc(void);

/* 槽是否已分配（devfs 用它决定 /dev/pts/N 是否可见）。 */
int wenkernel_pty_used(int index);

/* 槽号 -> 对外编号（当前二者相同，保留给未来动态编号）。 */
int wenkernel_pty_number(int index);

/* TIOCSPTLCK：1 = 锁定（拒绝 slave open），0 = 解锁。返回旧值或负错误码。 */
int wenkernel_pty_get_locked(int index);
int wenkernel_pty_set_locked(int index, int locked);

/* 打开/关闭引用计数。master 由 sys_open 的匿名 fd 路径持有，slave 由
 * /dev/pts/N 的 open/close 持有。引用归零时释放槽（master 先关则 slave
 * 读到 EOF；slave 先关则 master 写得到 EIO）。 */
long wenkernel_pty_acquire(int index, int is_master);
long wenkernel_pty_release(int index, int is_master);

/* master 侧读写/轮询。nonblock 非 0 时无数据返回 -EAGAIN。 */
long wenkernel_pty_master_read(int index, void* buf, unsigned long len, int nonblock);
long wenkernel_pty_master_write(int index, const void* buf, unsigned long len, int nonblock);
long wenkernel_pty_master_poll(int index, unsigned long events);

/* slave 侧读写/轮询。 */
long wenkernel_pty_slave_read(int index, void* buf, unsigned long len, int nonblock);
long wenkernel_pty_slave_write(int index, const void* buf, unsigned long len, int nonblock);
long wenkernel_pty_slave_poll(int index, unsigned long events);

/* termios（36 字节内核布局，与 tty.cpp 的桥一致）。 */
long wenkernel_pty_get_termios(int index, void* buf, unsigned long len);
long wenkernel_pty_set_termios(int index, const void* buf, unsigned long len);

/* 前台进程组 / 控制会话（TIOCGPGRP / TIOCSPGRP / TIOCSCTTY）。 */
unsigned long long wenkernel_pty_get_pgrp(int index);
long wenkernel_pty_set_pgrp(int index, long long pgid);
long wenkernel_pty_set_controlling(int index);

/* 窗口尺寸（TIOCGWINSZ / TIOCSWINSZ）：buf 是 8 字节 struct winsize
 * （4 个 u16：ws_row/ws_col/ws_xpixel/ws_ypixel，小端本机序）。
 * set 成功且尺寸变化时向前台组投递 SIGWINCH。 */
long wenkernel_pty_get_winsz(int index, void* buf, unsigned long len);
long wenkernel_pty_set_winsz(int index, const void* buf, unsigned long len);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_KERNEL_TTY_PTY_H */
