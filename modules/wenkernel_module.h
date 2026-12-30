/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_MODULES_WENKERNEL_MODULE_H
#define WENKERNEL_MODULES_WENKERNEL_MODULE_H

/* WenKernel 内核模块元数据 ABI（M6.5）。
 *
 * 模块以 ELF64 可重定位对象（ET_REL）形式交付，须导出全局符号
 * `wenkernel_module_meta`。内核加载器解析该符号取得元数据并调用 init/exit。
 * 字段布局须与 Rust 侧 `rust/wenkernel-sys/src/module.rs::ModuleMeta` 一致。 */

#include <stdint.h>

#define WENKERNEL_MODULE_MAGIC 0x57454E4Bu /* "WENK" */
#define WENKERNEL_MODULE_ABI_VERSION 1u

struct wenkernel_module_meta {
    uint32_t magic;
    uint32_t abi_version;
    const char* name;
    const char* version;
    int (*init)(void);
    void (*exit)(void);
};

/* 元数据符号必须真的出现在 .ko 的 .symtab 里：加载器
 * （rust/wenkernel-sys/src/module.rs，第 6 步）是按名在符号表里找
 * `wenkernel_module_meta`，找不到整个模块就返 -ENOENT。
 *
 * C++ 下有两件事会把它悄悄弄没，且不报任何错：
 *   1) 命名空间作用域的 `const` 变量默认是内部链接（C 里才是外部链接）；
 *   2) 翻译单元内没有任何代码引用它（加载器按名查找，编译器看不见这个
 *      "引用"），-O2 会当作无用数据直接删掉。
 * 因此这里强制 extern "C"（C++ 下即外部链接）+ used（禁止删除）。 */
#ifdef __cplusplus
#define WENKERNEL_MODULE_META_LINKAGE extern "C"
#else
/* C 里文件作用域的 const 本来就是外部链接，不需要额外修饰。 */
#define WENKERNEL_MODULE_META_LINKAGE
#endif

/* 在模块源文件中使用：定义并导出元数据符号 wenkernel_module_meta。 */
#define WENKERNEL_MODULE_DEFINE(nm, ver, initfn, exitfn) \
    WENKERNEL_MODULE_META_LINKAGE                         \
    __attribute__((used, visibility("default")))          \
    const struct wenkernel_module_meta wenkernel_module_meta = { \
        WENKERNEL_MODULE_MAGIC,                           \
        WENKERNEL_MODULE_ABI_VERSION,                     \
        (nm),                                             \
        (ver),                                            \
        (initfn),                                         \
        (exitfn),                                         \
    }

#endif /* WENKERNEL_MODULES_WENKERNEL_MODULE_H */