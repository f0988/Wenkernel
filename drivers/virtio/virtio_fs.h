/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_VIRTIO_VIRTIO_FS_H
#define WENKERNEL_DRIVERS_VIRTIO_VIRTIO_FS_H

namespace wenkernel::virtio {

/* M11.13：virtio-fs（PCI 0x1AF4:0x105A / transitional 0x101A）。
 * 设备 probe 时建立 hiprio + request 两个 virtqueue；FUSE 协议由
 * rust/wenkernel-sys/src/fuse.rs 生成，本驱动只负责把请求送上队列并等待响应。 */
void register_fs_driver();

/* 无 virtio-fs 设备时返回 -1；有设备返回 1。 */
int fs_selftest();

/* 把设备根挂到 path（先尝试 mkdir）。无设备 -1（SKIP），失败 0，成功 1。 */
int fs_mount_at(const char* path);

/* 设备标签（无设备时为空串）。 */
const char* fs_tag();

} // namespace wenkernel::virtio

#endif /* WENKERNEL_DRIVERS_VIRTIO_VIRTIO_FS_H */

