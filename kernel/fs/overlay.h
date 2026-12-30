/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_FS_OVERLAY_H
#define WENKERNEL_KERNEL_FS_OVERLAY_H

#include <stdint.h>

/* 三个入口在 overlay.cpp 里都是 extern "C" 定义（Rust 侧 syscall.rs 与 C++ 侧
 * kmain 共用）。头文件必须给出同样的 C 链接声明，否则 C++ 调用方会引用到
 * 名字修饰后的符号，链接期报 undefined reference。 */
#ifdef __cplusplus
extern "C" {
#endif

/* M20：overlayfs（联合挂载）——lowerdir 只读、upperdir 可写，
 * 读取时上层遮蔽下层，写入触发 copy-up，删除在 upper 里落白障
 * （`.whdir/<name>` 空文件）。实现见 kernel/fs/overlay.cpp 顶部注释。 */

/* 建立一次联合挂载的超级块（不挂载）。lower/upper 为已存在目录路径，
 * work 可为 nullptr（当前实现不占用 workdir，仅做存在性与同卷校验）。
 * 成功返回 sb 指针（永久有效），失败返回 nullptr 并写 *out_err。 */
void* wenkernel_overlay_build_sb(const char* lower, const char* upper, const char* work,
                             int* out_err);

/* build_sb + 挂到 target。返回 0 或负 errno。 */
int wenkernel_overlay_mount(const char* lower, const char* upper, const char* work,
                        const char* target);

/* 启动自测：用 tmpfs 上的三个目录跑一遍「只读遮蔽 → 写入 copy-up →
 * 删除白障」全链。1 PASS / 0 FAIL / -1 SKIP。 */
int wenkernel_overlay_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_KERNEL_FS_OVERLAY_H */
