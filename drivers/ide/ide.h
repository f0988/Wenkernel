/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_IDE_IDE_H
#define WENKERNEL_DRIVERS_IDE_IDE_H

/* M9.8 第二批：PCI IDE（ATA PIO，兼容/原生口）驱动入口（C++ 侧）。
 * QEMU `-drive if=ide`（pc 机型默认 PIIX3-IDE，兼容口 0x1F0/0x3F6）；
 * native 模式时用 PCI BAR。只接主通道：IDENTIFY + 读写扇区停等轮询，
 * 无 IRQ/无 DMA控制器；通过 blk 层注册 "hda"。设备缺失时返回 SKIP。 */

namespace wenkernel::ide {

/* 向设备模型注册 IDE 驱动；必须在 device_init() 之前调用。 */
void register_driver();

/* 自测：-1 = 无 IDE 控制器/主通道无盘；1 = 有盘且回环读写通过；0 = 有盘但验证失败。 */
int selftest();

/* 已接入可用主通道盘的控制器数。 */
unsigned device_count();

} // namespace wenkernel::ide

#endif /* WENKERNEL_DRIVERS_IDE_IDE_H */

