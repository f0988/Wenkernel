/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_DRM_DRM_H
#define WENKERNEL_DRIVERS_DRM_DRM_H

#include <stdint.h>

/* M11.2：DRM/KMS-lite 接口层（规范见 docs/drm.md）。
 * Linux DRM ioctl ABI 的结构体与号值在 drm.cpp 内按公开 UAPI 字段定义实现（
 * 只取 ABI 常量），不复制任何内核实现代码。
 * 后端：virtio-gpu（优先）或 fbcon（32bpp 线性帧缓冲）；两者皆无则缺席。 */

namespace wenkernel {
namespace drm {

/* 选择后端并初始化（kmain 在 device_init 之后、devfs 挂载之前调用）。 */
void init();

/* 是否有可用后端（devfs 据此决定是否出现 /dev/dri/card0）。 */
bool present();

/* -1 = 无后端（SKIP）；1 = 全链路 PASS；0 = FAIL。 */
int selftest();

} // namespace drm
} // namespace wenkernel

#ifdef __cplusplus
extern "C" {
#endif

/* sys_ioctl 的 'd' 族分派入口。fd 是发起 ioctl 的 DRM fd（事件队列 token
 * 由它推导），arg 是用户指针；C++ 侧内部做预检拷贝。seq 是 VFS 在 open
 * 时记下的客户端序号（wenkernel_drm_client_seq），用来识别「这条 fd 描述已关闭
 * 而 token 被复用」；传 0 表示调用方不校验身份（仅限内核自测）。 */
long long wenkernel_drm_ioctl(int fd, unsigned int req, unsigned long long arg,
                          unsigned long long seq);

/* 该 token 当前占槽时的 open 序号；0 = 当前没有客户端占这个 token。
 * VFS 在 open 成功后记录一次，之后 read/poll/ioctl 前复验。 */
unsigned long long wenkernel_drm_client_seq(unsigned long long token);

/* devfs 查询 /dev/dri/card0 是否出现。 */
int wenkernel_drm_present(void);

/* uspace_mmap 钩子：offset 是 MAP_DUMB 发出的伪 offset（dma-buf fd 用
 * offset 0，句柄由 fd 表反查）。命中返回 1 并写出 dumb 的物理基址
 * （vaddr/len 用于 mapped 记账，并为此 +1 一份 GEM 引用，由
 * wenkernel_drm_munmap_range 在映射消失时归还）；未命中返回 0；参数非法返回负
 * errno。一个对象同时只允许一个用户映射（重复返回 -EBUSY）。
 * fd 只在 offset 0 路径下用于反查句柄，伪 offset 路径不校验（记偏差）。 */
int wenkernel_drm_mmap_resolve(unsigned long long fd, unsigned long long offset,
                           unsigned long long len, unsigned long long vaddr,
                           unsigned long long* out_phys);

/* 该用户页是否登记为 DRM 映射页（munmap/MAP_FIXED 替换不得归还 PMM）。 */
int wenkernel_drm_mapped_page(unsigned long long vaddr);

/* M11.2 续：vblank / flip-complete 事件是「每打开文件描述」的（Linux
 * drm_file 语义）。token 由 VFS 的 fileobj_token_of() 生成；attach 在 open
 * 时占位，最后一个引用关闭时 file_release 回收。read/poll 由 VFS 在 vfs_read
 * / vfs_poll 里按 fo->drm 分派，事件队列空时 read 返 -EAGAIN。 */
int wenkernel_drm_client_attach(unsigned long long token);
long long wenkernel_drm_event_read(unsigned long long token, void* buf,
                               unsigned long long len,
                               unsigned long long nonblock);
unsigned wenkernel_drm_event_poll(unsigned long long token, unsigned events);
void wenkernel_drm_file_release(unsigned long long token);

/* M11.2 续：dma-buf fd（PRIME_HANDLE_TO_FD 创建）关闭时归还 GEM 引用。 */
void wenkernel_drm_dmabuf_release(int handle);

/* M11.2 续：dma-buf fd 被 mmap 时先为它单独取一份 GEM 引用（+1），供
 * munmap 的 wenkernel_drm_munmap_range 归还。返回 0 或负 errno（-ENOENT 表示
 * 句柄不存在；-EBUSY 表示已被 DESTROY_DUMB 标记待释放——此时仍可映射，
 * 但不再加引用，由 munmap 的 unmapped 记账回收）。按引用语义，一个对象最多
 * 只该有一个映射：重复 mmap 同一句柄返回 -EBUSY（内存被双重记账）。 */
int wenkernel_drm_gem_acquire(int handle);

/* 用户区间解除映射后清除 mapped 记账（区间交叠即清除）。 */
void wenkernel_drm_munmap_range(unsigned long long vaddr, unsigned long long len);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_DRIVERS_DRM_DRM_H */
