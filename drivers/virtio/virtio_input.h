/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_VIRTIO_VIRTIO_INPUT_H
#define WENKERNEL_DRIVERS_VIRTIO_VIRTIO_INPUT_H

/* M9.15：virtio-input 键盘驱动入口（C++ 侧）。
 *
 * 现代 virtio PCI 传输 + event 虚拟队列（queue 0）。设备交付
 * `struct virtio_input_event { u16 type, code; u32 value; }`，本驱动只消费
 * EV_KEY（type=1）：按键按下时按当前 Shift/Ctrl 状态译成 ASCII/控制字符，
 * 经 `wenkernel_tty_inject_char()` 并入串口 TTY 的同一条行规程（与 UART RX、
 * PS/2 键盘、USB HID 共用）。鼠标/触摸的 EV_REL/EV_ABS 事件被静默丢弃。
 *
 * 事件队列在 probe 时一次性挂满 8 个 device-writable 描述符，之后由
 * `poll()` 在 idle 上下文回收完成项并重新提交；中断只负责唤醒 hlt，
 * 事件解码始终在任务/idle 上下文执行（与 M9.14 的底半部约束一致）。
 * 设备缺失时所有入口安全返回，不阻塞启动。 */

namespace wenkernel::virtio {

/* 向设备模型注册 virtio-input 驱动（device_init() 之前调用）。 */
void register_input_driver();

/* 回收已完成的键盘事件并重新提交描述符；幂等，设备缺失时直接返回。 */
void input_poll();

/* 自测：-1 = 设备缺失；1 = 事件解码/修饰键/控制字符用例通过；
 * 0 = 有设备但队列可疑或解码用例失败。 */
int input_selftest();

} // namespace wenkernel::virtio

#endif /* WENKERNEL_DRIVERS_VIRTIO_VIRTIO_INPUT_H */

