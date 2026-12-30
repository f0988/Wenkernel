/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_VIRTIO_VIRTIO_NET_H
#define WENKERNEL_DRIVERS_VIRTIO_VIRTIO_NET_H

/* M9.5：virtio-net 驱动入口（C++ 侧）。
 * 驱动向 net::LinkOps 注册以太网接口 eth0，只提供帧收发与链路状态，
 * 不解析 IP/ARP/UDP。 */

namespace wenkernel::virtio {

/* 向设备模型注册 virtio-net 驱动。
 * 必须在 device_init() 之前调用：设备模型在 device_init() 内部绑定驱动。 */
void register_net_driver();

/* 运行期收发校验：1 = 有设备且通过，0 = 有设备但失败，-1 = 无设备。 */
int net_selftest();

/* 已探测到的 virtio-net 接口数（0 = 无网卡，仅 loopback）。 */
unsigned net_device_count();

} // namespace wenkernel::virtio

#endif /* WENKERNEL_DRIVERS_VIRTIO_VIRTIO_NET_H */

