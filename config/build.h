/* SPDX-License-Identifier: GPL-3.0-or-later */
/* 构建期功能开关的默认值。
 *
 * wbuild profile 通过 defines 显式传入 -DWENKERNEL_SELFTEST=0/1；直接编译
 * （未定义该宏）时保守默认关闭，避免误把启动自测带进独立构建。
 * 开关只控制启动链中的自测调用与静态辅助代码，不影响驱动/子系统初始化。
 */
#ifndef WENKERNEL_CONFIG_BUILD_H
#define WENKERNEL_CONFIG_BUILD_H

#ifndef WENKERNEL_SELFTEST
#define WENKERNEL_SELFTEST 0
#endif

#endif /* WENKERNEL_CONFIG_BUILD_H */
