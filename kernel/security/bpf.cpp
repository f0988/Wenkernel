/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/security/bpf.h"
#include "kernel/security/caps.h"

#include "kernel/fs/vfs.h"
#include "kernel/lib/klog.h"
#include "kernel/lib/memory.h"
#include "kernel/sched/task.h"

#define BPF_MOD "sec"

/*
 * M13：bpf(2) 最小实现（hash/array 两种 map + cBPF prog 装载）。
 *
 * 对象用静态池承载，不依赖内核堆；句柄就是对象指针（只在 C 桥与 Rust 之间
 * 以 uintptr 传递，从不落用户态）。VFS 的 KIND_BPF 在 fd 关闭时回调
 * wenkernel_sec_bpf_obj_put 释放。
 */

namespace wenkernel::security {

/* 完整定义（头文件只前置声明）。 */
struct BpfMap {
    bool used;
    int refs;
    uint32_t type;
    uint32_t key_size;
    uint32_t value_size;
    uint32_t max_entries;
    int count;
    struct Entry {
        bool occupied;
        uint8_t key[BPF_MAX_KEY];
        uint8_t value[BPF_MAX_VALUE];
    } entries[BPF_MAX_ENTRIES];
};

struct BpfProg {
    bool used;
    int refs;
    uint32_t type;
    unsigned count;
    SockFilter insns[SECCOMP_MAX_INSNS];
};

namespace {

BpfMap g_maps[BPF_MAX_MAPS];
BpfProg g_progs[BPF_MAX_PROGS];

volatile int g_lock;

void lock() {
    while (__atomic_test_and_set(&g_lock, __ATOMIC_ACQUIRE)) {
    }
}

void unlock() { __atomic_clear(&g_lock, __ATOMIC_RELEASE); }

bool bytes_equal(const uint8_t* a, const uint8_t* b, unsigned n) {
    return memcmp(a, b, n) == 0;
}

void bytes_copy(uint8_t* dst, const uint8_t* src, unsigned n) {
    memcpy(dst, src, n);
}

int find_entry(const BpfMap* m, const uint8_t* key) {
    for (int i = 0; i < BPF_MAX_ENTRIES; ++i) {
        if (m->entries[i].occupied && bytes_equal(m->entries[i].key, key, m->key_size)) return i;
    }
    return -1;
}

} // namespace

/* ---- map ---- */
BpfMap* bpf_map_create(const BpfAttr& a) {
    if (a.map_type != BPF_MAP_TYPE_HASH && a.map_type != BPF_MAP_TYPE_ARRAY) return nullptr;
    if (a.key_size == 0 || a.key_size > BPF_MAX_KEY) return nullptr;
    if (a.value_size == 0 || a.value_size > BPF_MAX_VALUE) return nullptr;
    if (a.max_entries == 0 || a.max_entries > BPF_MAX_ENTRIES) return nullptr;
    if (a.map_type == BPF_MAP_TYPE_ARRAY && a.key_size != 4) return nullptr;

    lock();
    BpfMap* m = nullptr;
    for (int i = 0; i < BPF_MAX_MAPS; ++i) {
        if (!g_maps[i].used) {
            m = &g_maps[i];
            m->used = true;
            m->refs = 1;
            m->type = a.map_type;
            m->key_size = a.key_size;
            m->value_size = a.value_size;
            m->max_entries = a.max_entries;
            m->count = 0;
            for (int k = 0; k < BPF_MAX_ENTRIES; ++k) m->entries[k].occupied = false;
            if (a.map_type == BPF_MAP_TYPE_ARRAY) {
                /* ARRAY 预建全部槽位（值为 0），key = 下标。 */
                for (uint32_t k = 0; k < a.max_entries; ++k) {
                    m->entries[k].occupied = true;
                    for (uint32_t b = 0; b < 4; ++b) {
                        m->entries[k].key[b] = static_cast<uint8_t>((k >> (8 * b)) & 0xFF);
                    }
                    for (uint32_t b = 0; b < BPF_MAX_VALUE; ++b) m->entries[k].value[b] = 0;
                }
                m->count = static_cast<int>(a.max_entries);
            }
            break;
        }
    }
    unlock();
    return m;
}

int bpf_map_lookup_elem(BpfMap* m, const void* key, void* value_out) {
    if (!m || !m->used || !key || !value_out) return -WENKERNEL_EINVAL;
    lock();
    const int idx = find_entry(m, static_cast<const uint8_t*>(key));
    if (idx < 0) {
        unlock();
        return -WENKERNEL_ENOENT;
    }
    bytes_copy(static_cast<uint8_t*>(value_out), m->entries[idx].value, m->value_size);
    unlock();
    return 0;
}

int bpf_map_update_elem(BpfMap* m, const void* key, const void* value, uint64_t flags) {
    if (!m || !m->used || !key || !value) return -WENKERNEL_EINVAL;
    if (flags != BPF_ANY && flags != BPF_NOEXIST && flags != BPF_EXIST) return -WENKERNEL_EINVAL;
    lock();
    int idx = find_entry(m, static_cast<const uint8_t*>(key));
    if (idx >= 0 && flags == BPF_NOEXIST) {
        unlock();
        return -WENKERNEL_EEXIST;
    }
    if (idx < 0 && flags == BPF_EXIST) {
        unlock();
        return -WENKERNEL_ENOENT;
    }
    if (idx < 0) {
        if (m->type == BPF_MAP_TYPE_ARRAY) {
            unlock();
            return -WENKERNEL_EINVAL; /* ARRAY 的 key 越界 */
        }
        if (m->count >= static_cast<int>(m->max_entries)) {
            unlock();
            return -WENKERNEL_ENOSPC;
        }
        for (int i = 0; i < BPF_MAX_ENTRIES; ++i) {
            if (!m->entries[i].occupied) {
                idx = i;
                m->entries[i].occupied = true;
                bytes_copy(m->entries[i].key, static_cast<const uint8_t*>(key), m->key_size);
                m->count++;
                break;
            }
        }
        if (idx < 0) {
            unlock();
            return -WENKERNEL_ENOSPC;
        }
    }
    bytes_copy(m->entries[idx].value, static_cast<const uint8_t*>(value), m->value_size);
    unlock();
    return 0;
}

int bpf_map_delete_elem(BpfMap* m, const void* key) {
    if (!m || !m->used || !key) return -WENKERNEL_EINVAL;
    if (m->type == BPF_MAP_TYPE_ARRAY) return -WENKERNEL_EINVAL; /* Linux：array 不可删 */
    lock();
    const int idx = find_entry(m, static_cast<const uint8_t*>(key));
    if (idx < 0) {
        unlock();
        return -WENKERNEL_ENOENT;
    }
    m->entries[idx].occupied = false;
    m->count--;
    unlock();
    return 0;
}

int bpf_map_get_next_key(BpfMap* m, const void* key, void* next_key_out) {
    if (!m || !m->used || !next_key_out) return -WENKERNEL_EINVAL;
    lock();
    const int start = key ? find_entry(m, static_cast<const uint8_t*>(key)) : -1;
    for (int i = start + 1; i < BPF_MAX_ENTRIES; ++i) {
        if (m->entries[i].occupied) {
            bytes_copy(static_cast<uint8_t*>(next_key_out), m->entries[i].key, m->key_size);
            unlock();
            return 0;
        }
    }
    unlock();
    return -WENKERNEL_ENOENT; /* Linux：没有下一个 key 也返回 ENOENT */
}

/* ---- prog ---- */
BpfProg* bpf_prog_load(uint32_t prog_type, const SockFilter* insns, unsigned count) {
    if (prog_type != BPF_PROG_TYPE_SOCKET_FILTER) return nullptr;
    if (bpf_verify(insns, count) != 0) return nullptr;

    lock();
    BpfProg* p = nullptr;
    for (int i = 0; i < BPF_MAX_PROGS; ++i) {
        if (!g_progs[i].used) {
            p = &g_progs[i];
            p->used = true;
            p->refs = 1;
            p->type = prog_type;
            p->count = count;
            for (unsigned k = 0; k < count; ++k) p->insns[k] = insns[k];
            break;
        }
    }
    unlock();
    return p;
}

/* ---- info ---- */
int bpf_map_info(BpfMap* m, void* info_out, uint32_t* info_len) {
    if (!m || !m->used || !info_out || !info_len) return -WENKERNEL_EINVAL;
    struct MapInfo {
        uint32_t type;
        uint32_t id;
        uint32_t key_size;
        uint32_t value_size;
        uint32_t max_entries;
        uint32_t map_flags;
    };
    if (*info_len < sizeof(MapInfo)) return -WENKERNEL_EINVAL;
    MapInfo* out = static_cast<MapInfo*>(info_out);
    out->type = m->type;
    out->id = static_cast<uint32_t>(m - g_maps) + 1;
    out->key_size = m->key_size;
    out->value_size = m->value_size;
    out->max_entries = m->max_entries;
    out->map_flags = 0;
    *info_len = sizeof(MapInfo);
    return 0;
}

int bpf_prog_info(BpfProg* p, void* info_out, uint32_t* info_len) {
    if (!p || !p->used || !info_out || !info_len) return -WENKERNEL_EINVAL;
    struct ProgInfo {
        uint32_t type;
        uint32_t id;
        uint8_t tag[8];
        uint32_t xlated_prog_len;
        uint64_t xlated_prog_insns;
        uint32_t nr_map_ids;
    };
    if (*info_len < sizeof(ProgInfo)) return -WENKERNEL_EINVAL;
    ProgInfo* out = static_cast<ProgInfo*>(info_out);
    out->type = p->type;
    out->id = static_cast<uint32_t>(p - g_progs) + 1;
    for (int i = 0; i < 8; ++i) out->tag[i] = 0;
    out->xlated_prog_len = p->count * static_cast<uint32_t>(sizeof(SockFilter));
    out->xlated_prog_insns = 0;
    out->nr_map_ids = 0;
    *info_len = sizeof(ProgInfo);
    return 0;
}

/* ---- 释放 ---- */
void bpf_map_put(BpfMap* m) {
    if (!m) return;
    lock();
    if (--m->refs <= 0) {
        m->used = false;
        m->refs = 0;
        m->count = 0;
        for (int i = 0; i < BPF_MAX_ENTRIES; ++i) m->entries[i].occupied = false;
    }
    unlock();
}

void bpf_prog_put(BpfProg* p) {
    if (!p) return;
    lock();
    if (--p->refs <= 0) {
        p->used = false;
        p->refs = 0;
        p->count = 0;
    }
    unlock();
}

/* ---- 自测 ---- */
#if WENKERNEL_SELFTEST
bool bpf_selftest() {
    bool ok = true;

    /* HASH map：插入 / 查 / 覆盖 / 删 / 不存在键。 */
    BpfAttr a{};
    a.map_type = BPF_MAP_TYPE_HASH;
    a.key_size = 4;
    a.value_size = 8;
    a.max_entries = 8;
    BpfMap* m = bpf_map_create(a);
    if (!m) {
        KERR(BPF_MOD, "selftest: map create failed");
        return false;
    }

    const uint32_t key = 7;
    const uint64_t val = 0x1122334455667788ULL;
    uint64_t out = 0;
    if (bpf_map_update_elem(m, &key, &val, BPF_ANY) != 0) {
        KERR(BPF_MOD, "selftest: update failed");
        ok = false;
    }
    if (bpf_map_lookup_elem(m, &key, &out) != 0 || out != val) {
        KERR(BPF_MOD, "selftest: lookup mismatch");
        ok = false;
    }
    if (bpf_map_update_elem(m, &key, &val, BPF_NOEXIST) != -WENKERNEL_EEXIST) {
        KERR(BPF_MOD, "selftest: NOEXIST not enforced");
        ok = false;
    }
    const uint32_t miss = 99;
    if (bpf_map_lookup_elem(m, &miss, &out) != -WENKERNEL_ENOENT) {
        KERR(BPF_MOD, "selftest: missing key should be ENOENT");
        ok = false;
    }
    uint32_t next = 0;
    if (bpf_map_get_next_key(m, nullptr, &next) != 0 || next != 7) {
        KERR(BPF_MOD, "selftest: get_next_key first failed");
        ok = false;
    }
    if (bpf_map_get_next_key(m, &key, &next) != -WENKERNEL_ENOENT) {
        KERR(BPF_MOD, "selftest: get_next_key end should be ENOENT");
        ok = false;
    }
    if (bpf_map_delete_elem(m, &key) != 0) {
        KERR(BPF_MOD, "selftest: delete failed");
        ok = false;
    }
    if (bpf_map_delete_elem(m, &key) != -WENKERNEL_ENOENT) {
        KERR(BPF_MOD, "selftest: double delete should be ENOENT");
        ok = false;
    }
    bpf_map_put(m);

    /* ARRAY map：预建槽位、key 越界拒绝、不可删除。 */
    BpfAttr aa{};
    aa.map_type = BPF_MAP_TYPE_ARRAY;
    aa.key_size = 4;
    aa.value_size = 4;
    aa.max_entries = 4;
    BpfMap* am = bpf_map_create(aa);
    if (!am) {
        KERR(BPF_MOD, "selftest: array create failed");
        ok = false;
    } else {
        const uint32_t ik = 2;
        const uint32_t iv = 0xdeadbeefu;
        uint32_t ov = 0;
        if (bpf_map_update_elem(am, &ik, &iv, BPF_ANY) != 0 ||
            bpf_map_lookup_elem(am, &ik, &ov) != 0 || ov != iv) {
            KERR(BPF_MOD, "selftest: array update/lookup failed");
            ok = false;
        }
        const uint32_t oob = 4;
        if (bpf_map_update_elem(am, &oob, &iv, BPF_ANY) != -WENKERNEL_EINVAL) {
            KERR(BPF_MOD, "selftest: array out-of-range key accepted");
            ok = false;
        }
        if (bpf_map_delete_elem(am, &ik) != -WENKERNEL_EINVAL) {
            KERR(BPF_MOD, "selftest: array delete should be EINVAL");
            ok = false;
        }
        bpf_map_put(am);
    }

    /* prog load：非法指令流必须拒绝，合法的最小流必须接受。 */
    SockFilter good[1];
    good[0] = SockFilter{0x06, 0, 0, SECCOMP_RET_ALLOW};
    BpfProg* p = bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, good, 1);
    if (!p) {
        KERR(BPF_MOD, "selftest: valid prog rejected");
        ok = false;
    } else {
        bpf_prog_put(p);
    }
    SockFilter bad[1];
    bad[0] = SockFilter{0x05, 0, 0, 0}; /* ja 0：最后一条不是 RET */
    if (bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, bad, 1) != nullptr) {
        KERR(BPF_MOD, "selftest: invalid prog accepted");
        ok = false;
    }
    if (bpf_prog_load(99, good, 1) != nullptr) {
        KERR(BPF_MOD, "selftest: unsupported prog type accepted");
        ok = false;
    }

    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::security

/* ---- C 桥 ---- */
extern "C" long wenkernel_sec_bpf(int cmd, const void* attr_kernel, unsigned attr_size, void* key_buf,
                              void* value_buf, void* next_key_buf) {
    using namespace wenkernel::security;
    if (!attr_kernel || attr_size < sizeof(BpfAttr)) return -WENKERNEL_EINVAL;
    /* 非特权调用一律拒绝（CAP_BPF 或 CAP_SYS_ADMIN）。 */
    if (!current_has_cap(CAP_BPF) && !current_has_cap(CAP_SYS_ADMIN)) return -WENKERNEL_EPERM;

    const BpfAttr& a = *static_cast<const BpfAttr*>(attr_kernel);

    switch (cmd) {
    case BPF_MAP_CREATE: {
        BpfMap* m = bpf_map_create(a);
        if (!m) return -WENKERNEL_EINVAL;
        return static_cast<long>(reinterpret_cast<uintptr_t>(m));
    }
    case BPF_PROG_LOAD: {
        if (!a.insns || a.insn_cnt == 0 || a.insn_cnt > static_cast<uint64_t>(SECCOMP_MAX_INSNS)) {
            return -WENKERNEL_EINVAL;
        }
        BpfProg* p = bpf_prog_load(a.prog_type, reinterpret_cast<const SockFilter*>(a.insns),
                                   static_cast<unsigned>(a.insn_cnt));
        if (!p) return -WENKERNEL_EINVAL;
        return static_cast<long>(reinterpret_cast<uintptr_t>(p));
    }
    case BPF_MAP_LOOKUP_ELEM:
    case BPF_MAP_UPDATE_ELEM:
    case BPF_MAP_DELETE_ELEM:
    case BPF_MAP_GET_NEXT_KEY: {
        BpfMap* m = reinterpret_cast<BpfMap*>(static_cast<uintptr_t>(a.map_fd));
        if (!m || !m->used) return -WENKERNEL_EBADF;
        if (cmd == BPF_MAP_LOOKUP_ELEM) return bpf_map_lookup_elem(m, key_buf, value_buf);
        if (cmd == BPF_MAP_UPDATE_ELEM) return bpf_map_update_elem(m, key_buf, value_buf, a.flags);
        if (cmd == BPF_MAP_DELETE_ELEM) return bpf_map_delete_elem(m, key_buf);
        return bpf_map_get_next_key(m, key_buf, next_key_buf);
    }
    case BPF_OBJ_GET_INFO_BY_FD: {
        /* info 写到 value_buf，长度在 a.value_size（入/出）；句柄在 a.key。 */
        uint32_t len = a.value_size;
        return bpf_map_info(reinterpret_cast<BpfMap*>(static_cast<uintptr_t>(a.key)), value_buf,
                            &len);
    }
    default:
        return -WENKERNEL_EOPNOTSUPP;
    }
}

extern "C" void wenkernel_sec_bpf_obj_put(int obj_type, void* obj) {
    using namespace wenkernel::security;
    if (!obj) return;
    if (obj_type == 1) {
        bpf_map_put(static_cast<BpfMap*>(obj));
    } else if (obj_type == 2) {
        bpf_prog_put(static_cast<BpfProg*>(obj));
    }
}

