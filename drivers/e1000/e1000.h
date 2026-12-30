/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_E1000_E1000_H
#define WENKERNEL_DRIVERS_E1000_E1000_H

/* M9.8：Intel 8254x（e1000，QEMU "e1000" 模型 82540EM）以太网驱动入口。
 * 传统寄存器布局（依据 Intel 8254x/SDM 公开文档）；MMIO 化的 CSR 用 mmio_map；
 * TX/RX 描述符环为 DMA 连续内存；沿用 net 层"单线程轮询"模型，
 * 不注册 INTx/MSI（中断路径延后）。
 * 设备经过 device model Driver 注册；设备缺失时不打扰启动。 */

namespace wenkernel::e1000 {

/* 向设备模型注册 e1000 驱动；必须在 device_init() 之前调用。 */
void register_driver();

/* 自测：-1 = 无设备；1 = 有设备且广播帧 TX 完成；0 = 有设备但验证失败。 */
int selftest();

/* 已探测到的 e1000 设备数。 */
unsigned device_count();

} // namespace wenkernel::e1000

#endif /* WENKERNEL_DRIVERS_E1000_E1000_H */

