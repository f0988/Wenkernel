/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_VIRTIO_VIRTIO_BLK_H
#define WENKERNEL_DRIVERS_VIRTIO_VIRTIO_BLK_H

/* M9.4：virtio-blk 驱动入口（C++ 侧）。 */

namespace wenkernel::virtio {

/* 向设备模型注册 virtio-blk 驱动。
 * 必须在 device_init() 之前调用：设备模型在 device_init() 内部绑定驱动。 */
void register_blk_driver();

/* 运行期读写校验：1 = 有设备且通过，0 = 有设备但失败，-1 = 无设备。 */
int blk_selftest();

} // namespace wenkernel::virtio

#endif /* WENKERNEL_DRIVERS_VIRTIO_VIRTIO_BLK_H */

