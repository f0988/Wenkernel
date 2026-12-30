/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_MODULES_LINUX_MODULE_SHIM_H
#define WENKERNEL_MODULES_LINUX_MODULE_SHIM_H



#include <stddef.h>

#include "../../include/linux_abi/linux_abi.h"

#define __init
#define __exit
#define __maybe_unused __attribute__((unused))

#ifndef KERN_INFO
#define KERN_INFO ""
#endif
#ifndef KERN_ERR
#define KERN_ERR ""
#endif
#ifndef KERN_WARNING
#define KERN_WARNING ""
#endif

/* Linux 的 struct module 随版本变化且很大；垫片只保留 THIS_MODULE->name
 * 会读到的前缀，其余用填充。WenKernel 加载器把整段当不透明数据。 */
struct module {
    unsigned int state;
    unsigned int pad0;
    void *list_next;
    void *list_prev;
    char name[56];
    unsigned long rest[48];
};

extern struct module __this_module;
#define THIS_MODULE (&__this_module)

/* 模块名同时进 .modinfo 的 name= 和 __this_module.name。 */
#define DEFINE_THIS_MODULE(modname)                                            \
    struct module __this_module                                                \
        __attribute__((section(".gnu.linkonce.this_module"), used,              \
                       visibility("default"))) = { .name = modname }

#define module_init(fn) int init_module(void) { return fn(); }
#define module_exit(fn) void cleanup_module(void) { fn(); }

/* .modinfo 是连续的 NUL 结尾 "tag=value"；每个宏一个独立数组，
 * 链接器按 section 拼接，与 Linux 的 MODULE_INFO 行为一致。 */
#define MODULE_INFO(tag, value)                                            \
    static const char __modinfo_##tag[]                                    \
        __attribute__((section(".modinfo"), used, aligned(1))) = #tag "=" value

#define MODULE_LICENSE(v) MODULE_INFO(license, v)
#define MODULE_DESCRIPTION(v) MODULE_INFO(description, v)
#define MODULE_AUTHOR(v) MODULE_INFO(author, v)
#define MODULE_VERSION(v) MODULE_INFO(version, v)
#define MODULE_ALIAS(v) MODULE_INFO(alias, v)

/* ------------------------------------------------------------------ */
/* module_param 族                                                    */
/* ------------------------------------------------------------------ */

/*
 * 与 7.x 的 __module_param_call 同形：一张 __param 段里的 kernel_param 记录
 * （7.x 仍是 name/mod/ops/perm/level/flags/{arg}，40 字节，arg 在偏移 32），
 * 外加一条 ".modinfo" 的 parm= 描述。ops 结构本身已无 version 字段，
 * 数组能力由 param_array_ops 的 set/get 承担。
 * MODULE_PARAM_PREFIX 留空，参数名就是裸名；真实 kbuild 模块会带
 * "<modname>." 前缀，加载器两种都认（kernel/linux/params.cpp）。
 */
#ifndef MODULE_PARAM_PREFIX
#define MODULE_PARAM_PREFIX ""
#endif

#define __param_section                                                        \
    __attribute__((section("__param"), used, aligned(sizeof(void *))))

#define __module_param_call(prefix, name, ops, arg, perm, level, typestr)       \
    static const char __param_str_##name[] = prefix #name;                      \
    static const char __param_type_##name[]                                    \
        __attribute__((section(".modinfo"), used, aligned(1))) =               \
            "parm=" prefix #name ":" typestr;                                   \
    static struct kernel_param __param_##name __param_section = {              \
        __param_str_##name, THIS_MODULE, ops, perm, level, 0, { arg }           \
    }

#define module_param(name, type, perm)                                         \
    __module_param_call(MODULE_PARAM_PREFIX, name, &param_ops_##type, &name,    \
                        perm, -1, #type)

#define module_param_named(name, value, type, perm)                            \
    __module_param_call(MODULE_PARAM_PREFIX, name, &param_ops_##type, &(value), \
                        perm, -1, #type)

#define module_param_cb(name, ops, arg, perm)                                  \
    __module_param_call(MODULE_PARAM_PREFIX, name, ops, arg, perm, -1, #ops)

/* 字符串参数：内核写进模块给的字符数组，所以需要 str 信封。 */
#define module_param_string(name, string, len, perm)                           \
    static struct kparam_string __param_str_wrap_##name = {                    \
        (unsigned int)(len), (string)                                          \
    };                                                                         \
    __module_param_call(MODULE_PARAM_PREFIX, name, &param_ops_string,          \
                        &__param_str_wrap_##name, perm, -1, "string")

/* 数组参数：num 由内核写回元素个数（7.x 的 kparam_array 同样 5 字段）。 */
#define module_param_array(name, type, nump, perm)                             \
    static struct kparam_array __param_arr_##name = {                          \
        KERNEL_PARAM_MAX_ARRAY, (unsigned int)sizeof(type),                    \
        (unsigned int *)(nump), &param_ops_##type, (void *)(name)              \
    };                                                                         \
    __module_param_call(MODULE_PARAM_PREFIX, name, &param_array_ops,           \
                        &__param_arr_##name, perm, -1, "array of " #type)

#endif /* WENKERNEL_MODULES_LINUX_MODULE_SHIM_H */
