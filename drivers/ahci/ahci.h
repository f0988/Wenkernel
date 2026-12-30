/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_AHCI_AHCI_H
#define WENKERNEL_DRIVERS_AHCI_AHCI_H

/* M9.8 第二批：AHCI 1.x HBA 驱动入口（C++ 侧）。
 * QEMU `-device ich9-ahci,id=sata0`；驱动按 PCI class 01/06/01（SATA/AHCI 1.0）
 * 匹配，不认 vendor/device id。单端口、单命令槽停等、无中断轮询；
 * 通过块层注册 "sda"。设备缺失时返回 SKIP，不阻塞启动。 */

namespace wenkernel::ahci {

/* 向设备模型注册 AHCI 驱动；必须在 device_init() 之前调用。 */
void register_driver();

/* 自测：-1 = 无设备/无可用端口；1 = 有设备且回环读写验证通过；0 = 有设备但验证失败。 */
int selftest();

/* 已接入存储端口的 AHCI 控制器数。 */
unsigned device_count();

} // namespace wenkernel::ahci

#endif /* WENKERNEL_DRIVERS_AHCI_AHCI_H */

