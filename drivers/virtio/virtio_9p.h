/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_VIRTIO_VIRTIO_9P_H
#define WENKERNEL_DRIVERS_VIRTIO_VIRTIO_9P_H

#include <stdint.h>

/* virtio-9p（9P2000.L）传输驱动（C++ 侧）。
 *
 * 与 virtio-blk/virtio-fs 不同，一块 virtio-9p 设备只有**一个** virtqueue
 * （virtio spec 5.11.3：virtqueue 0 = request queue），没有独立的响应队列；
 * 一次请求的描述符链里，前半段（无 VRING_DESC_F_WRITE）是设备读取的 T 消息，
 * 后半段（带 VRING_DESC_F_WRITE）是设备写回的 R 消息，二者在同一次 avail
 * 提交/notify 里完成。QEMU 侧（hw/9pfs/virtio-9p-device.c）的两条硬性约束：
 *   - 响应链总长必须 ≥ 7 字节，否则 virtio_error("... without space for the
 *     reply")；
 *   - 请求链偏移 0 起必须正好能读到 7 字节 9P 头，否则 virtio_error(
 *     "... malformed VirtFS request: header size is ... should be 7")。
 * 响应长度由 QEMU 的 virtqueue_push(..., pdu->size) 给出，即 used 环的 len。
 *
 * 这里只做「一条消息进、一条消息出」的同步传输（单请求停等，不做流水线）；
 * 9P 的编解码、fid 生命周期与 VFS 回调全在 rust/wenkernel-sys/src/ninep.rs。 */

namespace wenkernel::virtio {

/* 向设备模型注册 virtio-9p 驱动（device_init() 之前调用）。
 * 不调用也能工作：wenkernel_virtio_9p_probe() 会自行惰性绑定。 */
void register_9p_driver();

/* 传输层自测：发一条 Tversion("9P2000.L", 8192) 并校验 Rversion。
 * 1 = 通过，0 = 有设备但失败，-1 = 无设备（SKIP）。 */
int virtio_9p_selftest();

} // namespace wenkernel::virtio

extern "C" {

/* 扫描并绑定一块 virtio-9p 设备（vendor 0x1AF4，device id 0x1009
 * transitional / 0x1049 modern-only），配置队列 0 并置 DRIVER_OK。
 * 幂等：已就绪直接返回 0。成功 0，无设备 -1。 */
int wenkernel_virtio_9p_probe(void);

/* 把设备 config 里的 mount tag（最多 32 字节，不写结尾 NUL）拷到 out，
 * 返回长度；无设备返回 -1。 */
int wenkernel_virtio_9p_tag(char* out, int cap);

/* 一次同步 9P 请求-响应。req 已含 4 字节 size 前缀；resp 整条写回（含 size
 * 前缀），返回写入 resp 的实际字节数（= 设备写回的 used ring 长度）。
 * 超时 / 协议失步（连接被隔离）返回 -5（EIO），队列未就绪返回 -19
 * （ENODEV）。参数非法返回 -22（EINVAL）。 */
long wenkernel_virtio_9p_rpc(const void* req, unsigned long req_len, void* resp,
                         unsigned long resp_cap);

} // extern "C"

#endif /* WENKERNEL_DRIVERS_VIRTIO_VIRTIO_9P_H */

