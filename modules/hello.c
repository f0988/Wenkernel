/* SPDX-License-Identifier: GPL-3.0-or-later */
/* WenKernel 示例内核模块（M6.5）。
 *
 * 演示：跨模块调用内核导出符号（kallsyms）、init/exit 生命周期。
 * 由构建系统编译为 ET_REL 并嵌入内核镜像，运行时由模块加载器载入。 */

#include "modules/wenkernel_module.h"

extern void serial_puts_line(const char* s);

static int hello_init(void) {
    serial_puts_line("[hello] hello.ko: init() invoked by module loader");
    return 0;
}

static void hello_exit(void) {
    serial_puts_line("[hello] hello.ko: exit() invoked, module unloaded");
}

WENKERNEL_MODULE_DEFINE("hello", "1.0", hello_init, hello_exit);