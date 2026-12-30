/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_NVME_NVME_H
#define WENKERNEL_DRIVERS_NVME_NVME_H

/* M9.11 / M11.11：NVMe 1.x 控制器驱动（C++ 侧）。
 * QEMU `-device nvme,serial=wenkernel0,drive=...`；驱动按 PCI class 01/08/02
 * （非易失性存储 / NVMe 控制器 / NVM I/O）匹配，不认 vendor/device id。
 * 单控制器、最多 4 个 IO 队列对（Admin + qid 1..4），MSI-X 每队列独立
 * 向量，MSI 降级为单向量，均不可用时退回轮询；CQ 由 ISR 消费并唤醒
 * 提交者，轮转选择队列。命名空间用 Identify CNS=2 主动枚举，最多注册
 * 8 个 nvme0n<nsid>。
 * 每个 IO 队列带独立 4KB 读/写 bounce，单次 IO ≤ 4KB，只用 PRP1（无需
 * PRP List）；namespace LBA 为 4096 字节时在驱动内做 512B 拆分（真机
 * Surface 常见），其他非 512/4096 的 LBA 大小直接放弃该 namespace 并打日志。
 * 设备缺失/空控制器返回 SKIP，不阻塞启动。 */

namespace wenkernel::nvme {

/* 向设备模型注册 NVMe 驱动；必须在 device_init() 之前调用。 */
void register_driver();

/* 自测：-1 = 无设备/无可用 namespace；1 = 有设备且回环读写验证通过；0 = 有设备但验证失败。 */
int selftest();

/* 已注册为块设备的 namespace 数。 */
unsigned device_count();

} // namespace wenkernel::nvme

#endif /* WENKERNEL_DRIVERS_NVME_NVME_H */

