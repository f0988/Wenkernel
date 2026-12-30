/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_PS2_PS2_H
#define WENKERNEL_DRIVERS_PS2_PS2_H

#include <stdint.h>



namespace wenkernel::ps2 {

struct MouseState {
    int buttons;      /* 位 0..2：左/中/右 */
    int dx;           /* 最近一次包位移（相对） */
    int dy;
    unsigned packets; /* 成功解析包数 */
    unsigned dropped; /* 同步失败/溢出导致的丢字节数 */
    bool synced;      /* 当前是否对齐在包首字节 */
};

bool init();

/* 控制器自测 0xAA/0x55 是否通过。 */
bool controller_ok();

bool keyboard_present();
bool mouse_present();

/* 轮询输出缓冲：解析鼠标包（3 字节格式，bit3=1 为首字节）。
 * M9.14：IRQ 模式下鼠标包由中断推进，本入口直接返回（保留为
 * 无中断退化路径与自测注入路径）。 */
void mouse_poll();

/* M9.14：IRQ1/IRQ12 是否已成功注册并使能。 */
bool irq_ready();

const MouseState& mouse_state();

/* 自测：-1 = 控制器不可探测；1 = 控制器 + 至少一个设备确认；
 * 0 = 自测/复位序列失败。 */
int selftest();

} // namespace wenkernel::ps2

#endif /* WENKERNEL_DRIVERS_PS2_PS2_H */

