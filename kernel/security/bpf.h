/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_SECURITY_BPF_H
#define WENKERNEL_KERNEL_SECURITY_BPF_H

#include <stdint.h>

#include "kernel/security/seccomp.h"

/*
 * M13：bpf(2) 的最小可用面（不是通用 eBPF 运行时）。
 *
 * 目标：让「seccomp 过滤器由用户态预先编译并检查」这条常用路径可用，
 * 并为后续 eBPF 留出对象与 fd 的骨架。
 *
 * 支持的命令：
 *  - BPF_MAP_CREATE / LOOKUP_ELEM / UPDATE_ELEM / DELETE_ELEM / GET_NEXT_KEY
 *    （MAP_TYPE_HASH 与 MAP_TYPE_ARRAY）；
 *  - BPF_PROG_LOAD：只认 BPF_PROG_TYPE_SOCKET_FILTER(1) 的 cBPF 指令流，
 *    与 seccomp 共用 bpf_verify() 验证；不生成 JIT，不做 helper 调用；
 *  - BPF_OBJ_GET_INFO_BY_FD。
 *
 * 需要 CAP_BPF 或 CAP_SYS_ADMIN（Linux 自 5.8 起同此规则）。
 *
 * 偏差（记入 docs/refactor_plan.md §5 与 docs/m10_compat.md）：
 *  - 无 eBPF（BPF_PROG_TYPE_* 除 SOCKET_FILTER 外一律 -EOPNOTSUPP）；
 *  - 无 verifier 的寄存器/栈分析（cBPF 语义简单，逐条合法性已足够）；
 *  - 无 helper 函数、无 map-in-map、无 BTF、无 JIT；
 *  - map 容量上限 64 项、键/值 ≤ 64 字节，静态池 8 个 map / 8 个 prog。
 */

namespace wenkernel::sched {
struct Task;
}

namespace wenkernel::security {

/* ---- bpf(2) 命令号 ---- */
constexpr int BPF_MAP_CREATE = 0;
constexpr int BPF_MAP_LOOKUP_ELEM = 1;
constexpr int BPF_MAP_UPDATE_ELEM = 2;
constexpr int BPF_MAP_DELETE_ELEM = 3;
constexpr int BPF_MAP_GET_NEXT_KEY = 4;
constexpr int BPF_PROG_LOAD = 5;
constexpr int BPF_OBJ_PIN = 6;
constexpr int BPF_OBJ_GET = 7;
constexpr int BPF_PROG_ATTACH = 8;
constexpr int BPF_PROG_DETACH = 9;
constexpr int BPF_PROG_TEST_RUN = 10;
constexpr int BPF_OBJ_GET_INFO_BY_FD = 15;

/* ---- map 类型 ---- */
constexpr uint32_t BPF_MAP_TYPE_HASH = 1;
constexpr uint32_t BPF_MAP_TYPE_ARRAY = 2;

/* ---- prog 类型 ---- */
constexpr uint32_t BPF_PROG_TYPE_SOCKET_FILTER = 1;

/* ---- update 标志 ---- */
constexpr uint64_t BPF_ANY = 0;
constexpr uint64_t BPF_NOEXIST = 1;
constexpr uint64_t BPF_EXIST = 2;

/* ---- 上限 ---- */
constexpr int BPF_MAX_MAPS = 8;
constexpr int BPF_MAX_PROGS = 8;
constexpr int BPF_MAX_ENTRIES = 64;
constexpr int BPF_MAX_KEY = 64;
constexpr int BPF_MAX_VALUE = 64;

/* 不透明句柄；fd 侧由 VFS 的 KIND_BPF 承载。 */
struct BpfMap;
struct BpfProg;

/* bpf_attr 的并集（Linux 是 union，这里按最大成员的字段铺开，由 cmd 决定读哪些）。 */
struct BpfAttr {
    uint32_t map_type;
    uint32_t key_size;
    uint32_t value_size;
    uint32_t max_entries;
    uint32_t map_flags;
    uint32_t inner_map_fd;
    uint32_t numa_node;

    /* PROG_LOAD */
    uint32_t prog_type;
    uint32_t insn_cnt;
    uint64_t insns;      /* 用户指针，Rust 侧已拷到内核缓冲 */
    uint64_t license;
    uint32_t log_level;
    uint32_t log_size;
    uint64_t log_buf;
    uint32_t kern_version;
    uint32_t prog_flags;

    /* ELEM 操作 */
    uint64_t map_fd;
    uint64_t key;        /* 用户指针 → 由 Rust 侧拷贝 */
    uint64_t value;      /* 同上（LOOKUP 时为输出） */
    uint64_t flags;
    uint64_t next_key;
};

/* ---- 命令实现（attr 已由 syscall 层校验过用户指针） ---- */
BpfMap* bpf_map_create(const BpfAttr& a);
int bpf_map_lookup_elem(BpfMap* m, const void* key, void* value_out);
int bpf_map_update_elem(BpfMap* m, const void* key, const void* value, uint64_t flags);
int bpf_map_delete_elem(BpfMap* m, const void* key);
int bpf_map_get_next_key(BpfMap* m, const void* key, void* next_key_out);

/* prog load：insns 指向内核缓冲。返回句柄或 nullptr。 */
BpfProg* bpf_prog_load(uint32_t prog_type, const SockFilter* insns, unsigned count);

/* 对象信息（BPF_OBJ_GET_INFO_BY_FD）。type: 1=map, 2=prog。 */
int bpf_map_info(BpfMap* m, void* info_out, uint32_t* info_len);
int bpf_prog_info(BpfProg* p, void* info_out, uint32_t* info_len);

/* fd 关闭时的释放。 */
void bpf_map_put(BpfMap* m);
void bpf_prog_put(BpfProg* p);

bool bpf_selftest();

} // namespace wenkernel::security

/* ---- C 桥 ---- */
/* cmd 分派：attr 为内核副本；key/value/log 由调用者（Rust）负责用户空间拷贝。
 * 返回值语义与 Linux bpf(2) 一致（map/prog 命令返回 fd 或 0）。 */
extern "C" long wenkernel_sec_bpf(int cmd, const void* attr_kernel, unsigned attr_size,
                                  void* key_buf, void* value_buf, void* next_key_buf);
/* fd → 句柄绑定/解绑（VFS 的 KIND_BPF 在 open 时不需要这两个，close 时需要 put）。 */
extern "C" void wenkernel_sec_bpf_obj_put(int obj_type, void* obj);

#endif /* WENKERNEL_KERNEL_SECURITY_BPF_H */

