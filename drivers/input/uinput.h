/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_INPUT_UINPUT_H
#define WENKERNEL_DRIVERS_INPUT_UINPUT_H

/*
 * M11.9：/dev/uinput —— 用户态创建虚拟输入设备。
 *
 * Linux uinput 语义（子集）：
 *   open("/dev/uinput") 得到一个「待创建」实例（每打开文件描述一份，
 *   身份是 VFS 的 FileObj token）；随后用 UI_SET_*BIT 声明能力位、用
 *   UI_DEV_SETUP / UI_ABS_SETUP 填设备描述与绝对轴，UI_DEV_CREATE 时
 *   真正向 evdev 注册设备（于是 /dev/input/eventN 出现、uevent add 广播）。
 *   之后 write() 写 24 字节 input_event 流即注入事件；EV_LED 回写
 *   （evdev 的 EVIOCSLED 下发）以事件形式从同一个 fd read 出来。
 *   UI_DEV_DESTROY 注销设备并吊销已打开者，close 兜底注销。
 *
 * 主设备号 10 / minor 223（Linux 约定），devfs 节点 /dev/uinput。
 * 表 8 项；超出 open 返 -ENOSPC。
 */

namespace wenkernel::input {

/* token = VFS 打开文件描述身份；返回 0 成功、-ENOSPC 表满、-ENODEV 已关闭。 */
int uinput_open(unsigned long long token);
void uinput_release(unsigned long long token);

/* ioctl 面：UI_SET_*BIT / UI_DEV_SETUP / UI_ABS_SETUP / UI_DEV_CREATE /
 * UI_DEV_DESTROY。req 是完整 32 位值；arg 语义随 req。 */
long long uinput_ioctl(unsigned long long token, unsigned int req,
                       unsigned long long arg);

/* 注入 24 字节 input_event 流（长度非 24 倍数返回 -EINVAL，未创建设备
 * 返回 -EINVAL）。返回写入字节数。 */
long long uinput_write(unsigned long long token, const void* buf,
                       unsigned long len);

/* 读回驱动侧回灌的事件（目前只有 EV_LED）；空队列 -EAGAIN。 */
long long uinput_read(unsigned long long token, void* buf, unsigned long len);

/* poll：可写恒真，可读看回灌队列。 */
unsigned uinput_poll(unsigned long long token, unsigned events);

/* 自测：open→声明 EV_KEY/KEY_A→CREATE→确认 evdev 设备出现→write 一个
 * KEY_A 按下+SYN→经 /dev/input/eventN 读到→EVIOCSLED 触发 EV_LED 回灌→
 * DESTROY→设备消失。须在 devfs 挂载之后调用。返回 1 通过、0 失败。 */
int uinput_selftest();

} // namespace wenkernel::input

#endif /* WENKERNEL_DRIVERS_INPUT_UINPUT_H */

