/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kernel/cgroup/cgroup.h"

#include "kernel/fs/vfs.h"

namespace wenkernel::cgroup {

namespace {

constexpr u64 kDirBase = 0x10000ULL;
constexpr u64 kFileBase = 0x20000ULL;
constexpr u64 kFileStride = 64ULL;

wenkernel_vfs_superblock g_sbs[16];
bool g_sb_used[16];

u64 dir_ino(Cgroup* c) { return kDirBase + node_index(c); }
u64 file_ino(Cgroup* c, unsigned slot) { return kFileBase + node_index(c) * kFileStride + slot; }

Cgroup* dir_node(u64 ino) {
    if (ino < kDirBase || ino >= kFileBase) return nullptr;
    return node_at(ino - kDirBase);
}

bool file_split(u64 ino, Cgroup** out_c, unsigned* out_slot) {
    if (ino < kFileBase) return false;
    u64 off = ino - kFileBase;
    u64 idx = off / kFileStride;
    unsigned slot = static_cast<unsigned>(off % kFileStride);
    Cgroup* c = node_at(idx);
    if (!c) return false;
    *out_c = c;
    *out_slot = slot;
    return true;
}

bool same(const char* a, const char* b) {
    while (*a && *b) { if (*a++ != *b++) return false; }
    return *a == *b;
}

/* VFS 回调签名按 vfs.h 用 uint64_t/uint32_t（与模块内 u64 = unsigned long long 不同型），
 * 两处必须逐字匹配，否则函数指针转换失败（-fpermissive 下为错误）。 */
int op_lookup(wenkernel_vfs_superblock* sb, uint64_t dir_ino_v, const char* name,
              uint64_t* out_ino, uint32_t* out_type) {
    Hierarchy* h = hierarchy_from_sb(sb->fs_data);
    Cgroup* c = dir_node(dir_ino_v);
    if (!h || !c || !name) return -WENKERNEL_ENOENT;
    for (int i = 0; i < c->nchildren; ++i) {
        Cgroup* ch = node_at(c->children[i]);
        if (ch && same(ch->name, name)) {
            *out_ino = dir_ino(ch);
            *out_type = WENKERNEL_NODE_DIR;
            return 0;
        }
    }
    unsigned count = file_count(h);
    for (unsigned s = 0; s < count; ++s) {
        const char* fn = file_name(h, s);
        if (fn && same(fn, name)) {
            *out_ino = file_ino(c, s);
            *out_type = WENKERNEL_NODE_FILE;
            return 0;
        }
    }
    return -WENKERNEL_ENOENT;
}

int op_getattr(wenkernel_vfs_superblock* sb, uint64_t ino, wenkernel_vfs_attr* out) {
    Hierarchy* h = hierarchy_from_sb(sb->fs_data);
    if (!out || !h) return -WENKERNEL_EINVAL;
    for (unsigned long i = 0; i < sizeof(*out); ++i) reinterpret_cast<unsigned char*>(out)[i] = 0;
    Cgroup* c = dir_node(ino);
    if (c) {
        out->ino = ino;
        out->type = WENKERNEL_NODE_DIR;
        out->mode = 0755;
        out->nlink = 2u + c->nchildren;
        out->size = 0;
        return 0;
    }
    unsigned slot = 0;
    if (!file_split(ino, &c, &slot)) return -WENKERNEL_ENOENT;
    if (!file_name(h, slot)) return -WENKERNEL_ENOENT;
    char tmp[1024];
    long n = file_read(h, c, slot, tmp, sizeof(tmp));
    out->ino = ino;
    out->type = WENKERNEL_NODE_FILE;
    out->mode = file_mode(h, slot);
    out->nlink = 1;
    out->size = n > 0 ? static_cast<u64>(n) : 0;
    return 0;
}

int64_t op_read(wenkernel_vfs_superblock* sb, uint64_t ino, void* buf, uint64_t off,
                uint64_t len) {
    Hierarchy* h = hierarchy_from_sb(sb->fs_data);
    if (!h || !buf) return -WENKERNEL_EINVAL;
    Cgroup* c = nullptr;
    unsigned slot = 0;
    if (!file_split(ino, &c, &slot)) return -WENKERNEL_EISDIR;
    char tmp[1024];
    long n = file_read(h, c, slot, tmp, sizeof(tmp));
    if (n < 0) return n;
    if (off >= static_cast<u64>(n)) return 0;
    u64 avail = static_cast<u64>(n) - off;
    u64 copy = len < avail ? len : avail;
    unsigned char* d = static_cast<unsigned char*>(buf);
    for (u64 i = 0; i < copy; ++i) d[i] = static_cast<unsigned char>(tmp[off + i]);
    return static_cast<int64_t>(copy);
}

int64_t op_write(wenkernel_vfs_superblock* sb, uint64_t ino, const void* buf, uint64_t off,
                 uint64_t len) {
    Hierarchy* h = hierarchy_from_sb(sb->fs_data);
    if (!h || !buf) return -WENKERNEL_EINVAL;
    Cgroup* c = nullptr;
    unsigned slot = 0;
    if (!file_split(ino, &c, &slot)) return -WENKERNEL_EISDIR;
    (void)off;
    long n = file_write(h, c, slot, static_cast<const char*>(buf), len);
    return n < 0 ? n : static_cast<int64_t>(len);
}

int op_readdir(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t index, char* name_out,
               uint64_t* out_ino, uint32_t* out_type) {
    Hierarchy* h = hierarchy_from_sb(sb->fs_data);
    Cgroup* c = dir_node(ino);
    if (!h || !c || !name_out) return -WENKERNEL_ENOENT;
    const unsigned count = file_count(h);
    if (index < count) {
        const char* fn = file_name(h, static_cast<unsigned>(index));
        if (!fn) return 1;
        unsigned i = 0;
        for (; fn[i]; ++i) name_out[i] = fn[i];
        name_out[i] = 0;
        *out_ino = file_ino(c, static_cast<unsigned>(index));
        *out_type = WENKERNEL_NODE_FILE;
        return 0;
    }
    u64 ci = index - count;
    if (ci >= c->nchildren) return 1;
    Cgroup* ch = node_at(c->children[ci]);
    if (!ch) return 1;
    unsigned i = 0;
    for (; ch->name[i]; ++i) name_out[i] = ch->name[i];
    name_out[i] = 0;
    *out_ino = dir_ino(ch);
    *out_type = WENKERNEL_NODE_DIR;
    return 0;
}

int op_create(wenkernel_vfs_superblock* sb, uint64_t dir_ino_v, const char* name, uint32_t type,
              uint64_t* out_ino) {
    Hierarchy* h = hierarchy_from_sb(sb->fs_data);
    Cgroup* c = dir_node(dir_ino_v);
    if (!h || !c || !name) return -WENKERNEL_EINVAL;
    if (type != WENKERNEL_NODE_DIR) return -WENKERNEL_EACCES;
    Cgroup* ch = create_child(h, c, name);
    if (!ch) return -WENKERNEL_ENOSPC;
    *out_ino = dir_ino(ch);
    return 0;
}

int op_unlink(wenkernel_vfs_superblock* sb, uint64_t dir_ino_v, const char* name) {
    Hierarchy* h = hierarchy_from_sb(sb->fs_data);
    Cgroup* c = dir_node(dir_ino_v);
    if (!h || !c || !name) return -WENKERNEL_EINVAL;
    for (int i = 0; i < c->nchildren; ++i) {
        Cgroup* ch = node_at(c->children[i]);
        if (ch && same(ch->name, name)) {
            int rc = remove_child(h, ch);
            return rc == 0 ? 0 : rc;
        }
    }
    return -WENKERNEL_ENOENT;
}

const wenkernel_vfs_inodeops kOps = {
    op_lookup,
    op_getattr,
    op_read,
    op_write,
    op_readdir,
    op_create,
    op_unlink,
    nullptr, /* link */
    nullptr, /* rename */
    nullptr, /* setattr */
};

} // namespace

void* make_sb(int version, const char* controllers) {
    Hierarchy* h = ensure_hierarchy(version, controllers);
    if (!h) return nullptr;
    for (int i = 0; i < 16; ++i) {
        if (!g_sb_used[i]) {
            g_sb_used[i] = true;
            wenkernel_vfs_superblock* sb = &g_sbs[i];
            /* M36：statfs 的 f_type 必须是 Linux 标准值——systemd 用
             * CGROUP2_SUPER_MAGIC 判断 /sys/fs/cgroup 是否已挂成统一层级。 */
            sb->magic = version == 2 ? 0x0000'0000'6367'7270ULL  /* CGROUP2_SUPER_MAGIC */
                                     : 0x0000'0000'0027'e0ebULL; /* CGROUP_SUPER_MAGIC */
            sb->fs_data = h;
            sb->ops = &kOps;
            sb->root_ino = dir_ino(h->root);
            return sb;
        }
    }
    return nullptr;
}

} // namespace wenkernel::cgroup

extern "C" void* wenkernel_cgroup_make_sb(int version, const char* controllers) {
    return wenkernel::cgroup::make_sb(version, controllers);
}


