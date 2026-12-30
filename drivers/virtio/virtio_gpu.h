/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_VIRTIO_VIRTIO_GPU_H
#define WENKERNEL_DRIVERS_VIRTIO_VIRTIO_GPU_H

/* M9.8 第二批：virtio-gpu（modern-only，QEMU `-device virtio-gpu-pci`）驱动入口。
 * 复用现代 PCI transport，只使用控制队列（queue 0），单请求停等（无中断）。
 * 自测创建 64x64 2D 资源、填充帧缓冲、TRANSFER_TO_HOST_2D + RESOURCE_FLUSH；
 * `-display none` 下也可运行（产物不进显示器仅消耗 TCG 算力）。
 * 设备缺失时返回 SKIP，不阻塞启动；不接入 VFS/console。 */

namespace wenkernel::virtio {

/* 向设备模型注册 virtio-gpu 驱动；必须在 device_init() 之前调用。 */
void register_gpu_driver();

/* 自测：-1 = 无设备；1 = 建资源/回传/flush 全部命令 OK；0 = 有设备但失败。 */
int gpu_selftest();

/* ---- M11.2：DRM KMS-lite 后端（drivers/drm/drm.cpp 专用）---- */

/* 设备就绪（probe 完成）即可用。 */
bool gpu_drm_ready();

/* GET_DISPLAY_INFO：取首个 enabled pmode。返回 false 时调用方退化默认几何。 */
bool gpu_drm_display_mode(unsigned* width, unsigned* height);

/* RESOURCE_CREATE_2D（format 固定 B8G8R8X8_UNORM）。 */
bool gpu_drm_resource_create_2d(unsigned resource_id, unsigned width,
                                unsigned height);

/* RESOURCE_ATTACH_BACKING：单 entry，指向调用方（DRM dumb 的 DMA 缓冲）。 */
bool gpu_drm_resource_attach(unsigned resource_id,
                             unsigned long long phys_addr,
                             unsigned long long len);

/* SET_SCANOUT：scanout 0，资源全幅。 */
bool gpu_drm_set_scanout(unsigned width, unsigned height,
                         unsigned resource_id);

/* TRANSFER_TO_HOST_2D：资源全幅、offset 0。 */
bool gpu_drm_transfer(unsigned resource_id, unsigned width, unsigned height);

/* RESOURCE_FLUSH：资源全幅。 */
bool gpu_drm_flush(unsigned resource_id, unsigned width, unsigned height);

/* RESOURCE_UNREF。 */
bool gpu_drm_resource_unref(unsigned resource_id);

} // namespace wenkernel::virtio

#endif /* WENKERNEL_DRIVERS_VIRTIO_VIRTIO_GPU_H */

