/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_VIRTIO_VIRTIO_SND_H
#define WENKERNEL_DRIVERS_VIRTIO_VIRTIO_SND_H

namespace wenkernel::virtio {

/* 注册 virtio-snd 驱动（在 device_init 之前调用）。 */
void register_snd_driver();

/* 设备是否就绪（devfs 用它决定 /dev/snd 节点是否可见）。 */
int snd_device_count();

/* PCM 流信息查询（stream_id 当前只支持 0）。返回 1 成功 / 0 失败。
 * out 至少 32 字节（virtio_snd_pcm_info 布局）。 */
int snd_pcm_info(unsigned stream_id, void* out, unsigned long len);

/* PCM 生命周期控制：SET_PARAMS / PREPARE / START / STOP / RELEASE。
 * params 是对应消息的原始字节（见 virtio_snd 规范）；返回 0 成功。 */
int snd_pcm_set_params(unsigned stream_id, const void* params, unsigned long len);
int snd_pcm_prepare(unsigned stream_id);
int snd_pcm_start(unsigned stream_id);
int snd_pcm_stop(unsigned stream_id);

/* 把一帧 PCM 数据投到 TX 队列（playback）。返回实际写入字节数或负 errno。 */
long snd_pcm_write(const void* buf, unsigned long len);

} // namespace wenkernel::virtio

#endif /* WENKERNEL_DRIVERS_VIRTIO_VIRTIO_SND_H */
