/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_VIRTIO_VIRTIO_RNG_H
#define WENKERNEL_DRIVERS_VIRTIO_VIRTIO_RNG_H

#include <stdint.h>

/* M9.8：virtio-rng 驱动入口（C++ 侧）。
 * 单请求队列：请求设备注入最多 512 字节熵。absent 时 rng_fill 返回 0。 */

namespace wenkernel::virtio {

/* 向设备模型注册 virtio-rng 驱动（device_init() 之前调用）。 */
void register_rng_driver();

/* 自测：1 = 通过，0 = 有设备但失败，-1 = 无设备。 */
int rng_selftest();

/* 已探测到的 virtio-rng 设备数。 */
unsigned rng_device_count();

} // namespace wenkernel::virtio

/* 硬件熵桥：给 Rust rand 的播种阶段提供一次 virtio 采样。
 * 返回实际填充字节数；设备缺失/异常返回 0。 */
extern "C" unsigned long long wenkernel_rng_hw_fill(void* buffer, unsigned long long length);

#endif /* WENKERNEL_DRIVERS_VIRTIO_VIRTIO_RNG_H */

