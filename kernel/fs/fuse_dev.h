/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_FS_FUSE_DEV_H
#define WENKERNEL_KERNEL_FS_FUSE_DEV_H

/* M11.13：/dev/fuse 内核侧连接。
 *
 * 每个 /dev/fuse 打开文件描述对应一个连接：VFS 后端（rust/wenkernel-sys/src/fuse.rs）
 * 把 FUSE 请求交给 `wenkernel_fuse_dev_request()`，它把请求排进连接并阻塞当前任务，
 * 直到守护进程从 /dev/fuse read() 取走请求并 write() 回复。
 *
 * 规模：4 条并发连接，单连接单请求在途，单次 I/O ≤ 32 KiB。 */

#ifdef __cplusplus
extern "C" {
#endif

/* 打开文件描述（token 由 kernel/fs/vfs.cpp 的 FileObj 世代号生成）。 */
int wenkernel_fuse_dev_open(unsigned long long token);
void wenkernel_fuse_dev_release(unsigned long long token);

/* 守护进程侧：读请求 / 写回复 / poll。 */
long long wenkernel_fuse_dev_read(unsigned long long token, void* buf,
                              unsigned long long len, int nonblock);
long long wenkernel_fuse_dev_write(unsigned long long token, const void* buf,
                               unsigned long long len);
unsigned wenkernel_fuse_dev_poll(unsigned long long token, unsigned events);

/* 由 mount(2) 经 token 找回连接（返回不透明 xport 指针，失败为 NULL）。 */
void* wenkernel_fuse_dev_xport(unsigned long long token);

/* 由 Rust FUSE 后端调用：把请求送进连接并等待守护进程回复。 */
long long wenkernel_fuse_dev_request(void* xport, const void* req,
                                 unsigned long long req_len, void* out,
                                 unsigned long long out_cap);

/* umount 时交还槽位（不唤醒、不发请求；连接可能已无服务者）。 */
void wenkernel_fuse_dev_forget(void* xport);

/* mount 成功后标记连接，避免 fd 关闭时立刻回收槽位。 */
void wenkernel_fuse_dev_mark_mounted(void* xport);

/* 自测：无守护进程时只检查连接表可用性（不阻塞）。 */
int wenkernel_fuse_dev_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_KERNEL_FS_FUSE_DEV_H */
