/* SPDX-License-Identifier: GPL-3.0-or-later */


#include "kernel/fs/overlay.h"

#include "config/serial.h"
#include "kernel/fs/vfs.h"
#include "kernel/lib/kmalloc.h"
#include "kernel/lib/memory.h"

namespace wenkernel::fs::overlay {
namespace {

constexpr unsigned kMaxOverlays = 4;
constexpr unsigned kMaxNodes = 256;
constexpr unsigned kMaxDirNames = 128;
constexpr unsigned kMaxScan = 512;
constexpr unsigned kCopyChunk = 65536;
constexpr unsigned kMaxDepth = 32;
constexpr uint64_t kOvlMagic = 0x4F564C46ull; /* "OVLF" */
constexpr uint64_t kRootIno = 1;
constexpr const char* kWhDir = ".whdir";

struct OvlNode {
    bool used;
    uint8_t type;
    uint64_t ino;
    uint64_t parent;
    uint64_t lower_ino;
    uint64_t upper_ino;
    char name[WENKERNEL_VFS_NAME_MAX];
};

struct OvlSb {
    bool used;
    wenkernel_vfs_superblock sb;
    wenkernel_vfs_superblock* lower;
    wenkernel_vfs_superblock* upper;
    uint64_t next_ino;
    OvlNode nodes[kMaxNodes];
};

OvlSb* g_overlays[kMaxOverlays];

struct DirEntry {
    char name[WENKERNEL_VFS_NAME_MAX];
    uint64_t ino;
    uint32_t type;
};

/* ---- 小工具（内核无 libc，字符串操作在这里就地实现）---- */

unsigned str_len(const char* s) {
    unsigned n = 0;
    while (s != nullptr && s[n] != '\0') n++;
    return n;
}

bool str_eq(const char* a, const char* b) {
    if (a == nullptr || b == nullptr) return false;
    unsigned i = 0;
    for (; a[i] != '\0' && b[i] != '\0'; i++) {
        if (a[i] != b[i]) return false;
    }
    return a[i] == b[i];
}

void copy_name(char* dst, const char* src) {
    unsigned i = 0;
    if (src != nullptr) {
        while (src[i] != '\0' && i + 1 < WENKERNEL_VFS_NAME_MAX) {
            dst[i] = src[i];
            i++;
        }
    }
    dst[i] = '\0';
}

unsigned long long name_key(const char* name) {
    unsigned long long h = 1469598103934665603ull;
    for (unsigned i = 0; name != nullptr && name[i] != '\0'; i++) {
        h ^= static_cast<unsigned char>(name[i]);
        h *= 1099511628211ull;
    }
    return h;
}

OvlSb* ovl(wenkernel_vfs_superblock* sb) {
    if (sb == nullptr) return nullptr;
    return static_cast<OvlSb*>(sb->fs_data);
}

OvlNode* node_find(OvlSb& o, uint64_t ino) {
    for (unsigned i = 0; i < kMaxNodes; i++) {
        if (o.nodes[i].used && o.nodes[i].ino == ino) return &o.nodes[i];
    }
    return nullptr;
}

OvlNode* node_find_child(OvlSb& o, uint64_t parent, const char* name) {
    if (name == nullptr) return nullptr;
    for (unsigned i = 0; i < kMaxNodes; i++) {
        OvlNode& n = o.nodes[i];
        if (n.used && n.parent == parent && str_eq(n.name, name)) return &n;
    }
    return nullptr;
}

OvlNode* node_alloc(OvlSb& o, uint64_t parent, const char* name, uint8_t type,
                    uint64_t lower_ino, uint64_t upper_ino) {
    for (unsigned i = 0; i < kMaxNodes; i++) {
        OvlNode& n = o.nodes[i];
        if (n.used) continue;
        memset(&n, 0, sizeof(n));
        n.used = true;
        n.type = type;
        n.ino = o.next_ino++;
        n.parent = parent;
        n.lower_ino = lower_ino;
        n.upper_ino = upper_ino;
        copy_name(n.name, name);
        return &n;
    }
    return nullptr;
}

/* ---- 单侧转发：下层/上层后端都走各自的 ops 表 ---- */

int side_lookup(wenkernel_vfs_superblock* s, uint64_t dir, const char* name, uint64_t* out_ino,
                uint32_t* out_type) {
    if (s == nullptr || s->ops == nullptr || s->ops->lookup == nullptr) return -WENKERNEL_EIO;
    return s->ops->lookup(s, dir, name, out_ino, out_type);
}

int side_stat(wenkernel_vfs_superblock* s, uint64_t ino, wenkernel_vfs_attr* out) {
    if (s == nullptr || s->ops == nullptr || s->ops->getattr == nullptr) {
        return -WENKERNEL_EOPNOTSUPP;
    }
    memset(out, 0, sizeof(*out));
    return s->ops->getattr(s, ino, out);
}

int side_create(wenkernel_vfs_superblock* s, uint64_t dir, const char* name, uint32_t type,
                uint64_t* out_ino) {
    if (s == nullptr || s->ops == nullptr || s->ops->create == nullptr) return -WENKERNEL_EROFS;
    *out_ino = 0;
    return s->ops->create(s, dir, name, type, out_ino);
}

int side_unlink(wenkernel_vfs_superblock* s, uint64_t dir, const char* name) {
    if (s == nullptr || s->ops == nullptr || s->ops->unlink == nullptr) return -WENKERNEL_EROFS;
    return s->ops->unlink(s, dir, name);
}

int64_t side_read(wenkernel_vfs_superblock* s, uint64_t ino, void* buf, uint64_t off, uint64_t len) {
    if (s == nullptr || s->ops == nullptr || s->ops->read == nullptr) return -WENKERNEL_EIO;
    return s->ops->read(s, ino, buf, off, len);
}

int64_t side_write(wenkernel_vfs_superblock* s, uint64_t ino, const void* buf, uint64_t off,
                   uint64_t len) {
    if (s == nullptr || s->ops == nullptr || s->ops->write == nullptr) return -WENKERNEL_EROFS;
    return s->ops->write(s, ino, buf, off, len);
}

/* ---- 白障：upper 目录里的 `.whdir/<name>` 空文件 ---- */

/* 取（可选创建）upper 目录下的白障目录，返回其 ino。 */
int wh_dir(OvlSb& o, uint64_t upper_dir, bool create, uint64_t* out) {
    *out = 0;
    uint64_t d = 0;
    uint32_t t = 0;
    int rc = side_lookup(o.upper, upper_dir, kWhDir, &d, &t);
    if (rc == 0) {
        if (t != WENKERNEL_NODE_DIR) return -WENKERNEL_EIO;
        *out = d;
        return 0;
    }
    if (rc != -WENKERNEL_ENOENT) return rc;
    if (!create) return -WENKERNEL_ENOENT;
    rc = side_create(o.upper, upper_dir, kWhDir, WENKERNEL_NODE_DIR, &d);
    if (rc == -WENKERNEL_EEXIST) {
        rc = side_lookup(o.upper, upper_dir, kWhDir, &d, &t);
        if (rc != 0) return rc;
        if (t != WENKERNEL_NODE_DIR) return -WENKERNEL_EIO;
        *out = d;
        return 0;
    }
    if (rc != 0) return rc;
    *out = d;
    return 0;
}

/* 该名字是否被 upper 白障遮蔽。1 遮蔽 / 0 未遮蔽 / 负 errno。 */
int wh_hidden(OvlSb& o, uint64_t upper_dir, const char* name) {
    uint64_t d = 0;
    int rc = wh_dir(o, upper_dir, false, &d);
    if (rc == -WENKERNEL_ENOENT) return 0;
    if (rc != 0) return rc;
    uint64_t m = 0;
    uint32_t t = 0;
    rc = side_lookup(o.upper, d, name, &m, &t);
    if (rc == 0) return 1;
    if (rc == -WENKERNEL_ENOENT) return 0;
    return rc;
}

int wh_hide(OvlSb& o, uint64_t upper_dir, const char* name) {
    uint64_t d = 0;
    int rc = wh_dir(o, upper_dir, true, &d);
    if (rc != 0) return rc;
    uint64_t m = 0;
    rc = side_create(o.upper, d, name, WENKERNEL_NODE_FILE, &m);
    if (rc == -WENKERNEL_EEXIST) return 0;
    return rc;
}

int wh_unhide(OvlSb& o, uint64_t upper_dir, const char* name) {
    uint64_t d = 0;
    int rc = wh_dir(o, upper_dir, false, &d);
    if (rc == -WENKERNEL_ENOENT) return 0;
    if (rc != 0) return rc;
    uint64_t m = 0;
    uint32_t t = 0;
    rc = side_lookup(o.upper, d, name, &m, &t);
    if (rc == -WENKERNEL_ENOENT) return 0;
    if (rc != 0) return rc;
    rc = side_unlink(o.upper, d, name);
    return rc == -WENKERNEL_ENOENT ? 0 : rc;
}

/* ---- copy-up ---- */

/* 把下层节点的 mode/uid/gid/时间搬到上层节点。尽力而为，失败不致命。 */
void copy_meta(OvlSb& o, uint64_t lower_ino, uint64_t upper_ino, uint8_t type) {
    if (lower_ino == 0) return;
    if (o.upper->ops == nullptr || o.upper->ops->setattr == nullptr) return;
    wenkernel_vfs_attr a;
    if (side_stat(o.lower, lower_ino, &a) != 0) return;
    struct wenkernel_vfs_setattr req;
    memset(&req, 0, sizeof(req));
    req.valid = WENKERNEL_ATTR_UID | WENKERNEL_ATTR_GID | WENKERNEL_ATTR_ATIME | WENKERNEL_ATTR_MTIME;
    if (type != WENKERNEL_NODE_SYMLINK) req.valid |= WENKERNEL_ATTR_MODE;
    req.mode = a.mode & 07777u;
    req.uid = a.uid;
    req.gid = a.gid;
    req.atime_sec = a.atime_sec;
    req.atime_nsec = a.atime_nsec;
    req.mtime_sec = a.mtime_sec;
    req.mtime_nsec = a.mtime_nsec;
    (void)o.upper->ops->setattr(o.upper, upper_ino, &req);
}

/* 搬文件/符号链接内容。先按 64 KiB 缓冲整体拷贝；符号链接一次读完。 */
int copy_data(OvlSb& o, uint64_t lower_ino, uint64_t upper_ino, uint8_t type) {
    wenkernel_vfs_attr a;
    int rc = side_stat(o.lower, lower_ino, &a);
    if (rc != 0) return rc;
    if (type == WENKERNEL_NODE_SYMLINK) {
        if (a.size == 0 || a.size > 512) return 0;
        char target[513];
        memset(target, 0, sizeof(target));
        int64_t got = side_read(o.lower, lower_ino, target, 0, a.size);
        if (got < 0) return static_cast<int>(got);
        if (got != static_cast<int64_t>(a.size)) return -WENKERNEL_EIO;
        int64_t put = side_write(o.upper, upper_ino, target, 0, static_cast<uint64_t>(got));
        return put == got ? 0 : -WENKERNEL_EIO;
    }
    if (type != WENKERNEL_NODE_FILE) return 0;
    if (a.size == 0) return 0;
    unsigned char* buf = wenkernel_kmalloc(kCopyChunk);
    if (buf == nullptr) return -WENKERNEL_ENOMEM;
    int result = 0;
    for (uint64_t off = 0; off < a.size;) {
        uint64_t want = a.size - off;
        if (want > kCopyChunk) want = kCopyChunk;
        int64_t got = side_read(o.lower, lower_ino, buf, off, want);
        if (got < 0) {
            result = static_cast<int>(got);
            break;
        }
        if (got == 0) break;
        int64_t put = side_write(o.upper, upper_ino, buf, off, static_cast<uint64_t>(got));
        if (put != got) {
            result = put < 0 ? static_cast<int>(put) : -WENKERNEL_EIO;
            break;
        }
        off += static_cast<uint64_t>(got);
    }
    wenkernel_kfree(buf);
    return result;
}

int copy_up_dir(OvlSb& o, uint64_t ino, unsigned depth, uint64_t* out);

/* 保证非目录节点在上层有实体（必要时连父目录链一起 copy-up）。 */
int copy_up_node(OvlSb& o, uint64_t ino) {
    OvlNode* n = node_find(o, ino);
    if (n == nullptr) return -WENKERNEL_ENOENT;
    if (n->upper_ino != 0) return 0;
    if (n->type == WENKERNEL_NODE_DIR) {
        uint64_t u = 0;
        return copy_up_dir(o, ino, 0, &u);
    }
    if (n->lower_ino == 0) return -WENKERNEL_ENOENT;
    if (n->parent == 0) return -WENKERNEL_EINVAL;
    uint64_t parent_up = 0;
    int rc = copy_up_dir(o, n->parent, 0, &parent_up);
    if (rc != 0) return rc;
    uint64_t new_ino = 0;
    rc = side_create(o.upper, parent_up, n->name, n->type, &new_ino);
    if (rc == -WENKERNEL_EEXIST) {
        uint64_t e = 0;
        uint32_t t = 0;
        rc = side_lookup(o.upper, parent_up, n->name, &e, &t);
        if (rc != 0) return rc;
        new_ino = e;
    } else if (rc != 0) {
        return rc;
    }
    rc = copy_data(o, n->lower_ino, new_ino, n->type);
    if (rc != 0) return rc;
    copy_meta(o, n->lower_ino, new_ino, n->type);
    n->upper_ino = new_ino;
    (void)wh_unhide(o, parent_up, n->name);
    return 0;
}

/* 目录链 copy-up：父目录先就位，再建自己。root 的上层根始终存在。 */
int copy_up_dir(OvlSb& o, uint64_t ino, unsigned depth, uint64_t* out) {
    if (depth > kMaxDepth) return -WENKERNEL_ELOOP;
    OvlNode* n = node_find(o, ino);
    if (n == nullptr) return -WENKERNEL_ENOENT;
    if (n->upper_ino != 0) {
        *out = n->upper_ino;
        return 0;
    }
    if (n->parent == 0) return -WENKERNEL_EINVAL;
    uint64_t parent_up = 0;
    int rc = copy_up_dir(o, n->parent, depth + 1, &parent_up);
    if (rc != 0) return rc;
    uint64_t new_ino = 0;
    rc = side_create(o.upper, parent_up, n->name, WENKERNEL_NODE_DIR, &new_ino);
    if (rc == -WENKERNEL_EEXIST) {
        uint64_t e = 0;
        uint32_t t = 0;
        rc = side_lookup(o.upper, parent_up, n->name, &e, &t);
        if (rc != 0) return rc;
        if (t != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;
        new_ino = e;
    } else if (rc != 0) {
        return rc;
    }
    copy_meta(o, n->lower_ino, new_ino, WENKERNEL_NODE_DIR);
    n->upper_ino = new_ino;
    (void)wh_unhide(o, parent_up, n->name);
    *out = new_ino;
    return 0;
}

/* ---- 目录列举 ---- */

int collect_side(wenkernel_vfs_superblock* s, uint64_t dir, DirEntry* out, unsigned cap,
                 unsigned* count) {
    *count = 0;
    if (s == nullptr || s->ops == nullptr || s->ops->readdir == nullptr) return 0;
    unsigned n = 0;
    for (uint64_t idx = 0; idx < kMaxScan; idx++) {
        char name[WENKERNEL_VFS_NAME_MAX];
        memset(name, 0, sizeof(name));
        uint64_t cino = 0;
        uint32_t ctype = 0;
        int rc = s->ops->readdir(s, dir, idx, name, &cino, &ctype);
        if (rc == 1) break;
        if (rc != 0) return rc;
        if (name[0] == '\0') continue;
        if (str_eq(name, kWhDir)) continue;
        if (n < cap) {
            memset(&out[n], 0, sizeof(out[n]));
            copy_name(out[n].name, name);
            out[n].ino = cino;
            out[n].type = ctype;
        }
        n++;
    }
    *count = n < cap ? n : cap;
    return 0;
}

int collect_hidden(wenkernel_vfs_superblock* s, uint64_t upper_dir, DirEntry* out, unsigned cap,
                   unsigned* count) {
    *count = 0;
    uint64_t d = 0;
    uint32_t t = 0;
    int rc = side_lookup(s, upper_dir, kWhDir, &d, &t);
    if (rc == -WENKERNEL_ENOENT) return 0;
    if (rc != 0) return rc;
    if (t != WENKERNEL_NODE_DIR) return 0;
    return collect_side(s, d, out, cap, count);
}

bool name_in(const DirEntry* list, unsigned count, const char* name) {
    for (unsigned i = 0; i < count; i++) {
        if (str_eq(list[i].name, name)) return true;
    }
    return false;
}

/* ---- 回调实现 ---- */

int ovl_lookup(wenkernel_vfs_superblock* sb, uint64_t dir_ino, const char* name, uint64_t* out_ino,
               uint32_t* out_type) {
    OvlSb* o = ovl(sb);
    if (o == nullptr || name == nullptr) return -WENKERNEL_EINVAL;
    if (str_eq(name, kWhDir)) return -WENKERNEL_ENOENT;
    if (name[0] == '\0' || str_len(name) >= WENKERNEL_VFS_NAME_MAX) return -WENKERNEL_EINVAL;
    OvlNode* dn = node_find(*o, dir_ino);
    if (dn == nullptr) return -WENKERNEL_ENOENT;
    if (dn->type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;

    uint64_t u_ino = 0;
    uint32_t u_type = 0;
    bool have_upper = false;
    if (dn->upper_ino != 0) {
        int rc = side_lookup(o->upper, dn->upper_ino, name, &u_ino, &u_type);
        if (rc == 0) {
            have_upper = true;
        } else if (rc != -WENKERNEL_ENOENT) {
            return rc;
        }
    }
    if (!have_upper) {
        if (dn->upper_ino != 0) {
            int h = wh_hidden(*o, dn->upper_ino, name);
            if (h < 0) return h;
            if (h == 1) return -WENKERNEL_ENOENT;
        }
    }

    uint64_t l_ino = 0;
    uint32_t l_type = 0;
    bool have_lower = false;
    if (dn->lower_ino != 0) {
        int rc = side_lookup(o->lower, dn->lower_ino, name, &l_ino, &l_type);
        if (rc == 0) {
            have_lower = true;
        } else if (rc != -WENKERNEL_ENOENT) {
            return rc;
        }
    }
    if (!have_upper && !have_lower) return -WENKERNEL_ENOENT;

    OvlNode* child = node_find_child(*o, dir_ino, name);
    if (child == nullptr) {
        child = node_alloc(*o, dir_ino, name, static_cast<uint8_t>(have_upper ? u_type : l_type),
                           have_lower ? l_ino : 0, have_upper ? u_ino : 0);
        if (child == nullptr) return -WENKERNEL_ENOMEM;
    } else {
        if (have_upper) {
            child->upper_ino = u_ino;
            child->type = static_cast<uint8_t>(u_type);
        }
        if (have_lower) child->lower_ino = l_ino;
    }
    *out_ino = child->ino;
    *out_type = child->type;
    return 0;
}

int ovl_getattr(wenkernel_vfs_superblock* sb, uint64_t ino, wenkernel_vfs_attr* out) {
    OvlSb* o = ovl(sb);
    if (o == nullptr || out == nullptr) return -WENKERNEL_EINVAL;
    OvlNode* n = node_find(*o, ino);
    if (n == nullptr) return -WENKERNEL_ENOENT;
    int rc = -WENKERNEL_ENOENT;
    if (n->upper_ino != 0) {
        rc = side_stat(o->upper, n->upper_ino, out);
        if (rc != 0) rc = -WENKERNEL_ENOENT;
    }
    if (rc != 0 && n->lower_ino != 0) {
        rc = side_stat(o->lower, n->lower_ino, out);
    }
    if (rc != 0) return rc;
    out->ino = n->ino;
    out->type = n->type;
    return 0;
}

int64_t ovl_read(wenkernel_vfs_superblock* sb, uint64_t ino, void* buf, uint64_t off, uint64_t len) {
    OvlSb* o = ovl(sb);
    if (o == nullptr) return -WENKERNEL_EINVAL;
    OvlNode* n = node_find(*o, ino);
    if (n == nullptr) return -WENKERNEL_ENOENT;
    if (n->type == WENKERNEL_NODE_DIR) return -WENKERNEL_EISDIR;
    if (n->upper_ino != 0) return side_read(o->upper, n->upper_ino, buf, off, len);
    if (n->lower_ino != 0) return side_read(o->lower, n->lower_ino, buf, off, len);
    return -WENKERNEL_ENOENT;
}

int64_t ovl_write(wenkernel_vfs_superblock* sb, uint64_t ino, const void* buf, uint64_t off,
                  uint64_t len) {
    OvlSb* o = ovl(sb);
    if (o == nullptr || buf == nullptr) return -WENKERNEL_EINVAL;
    OvlNode* n = node_find(*o, ino);
    if (n == nullptr) return -WENKERNEL_ENOENT;
    if (n->type == WENKERNEL_NODE_DIR) return -WENKERNEL_EISDIR;
    int rc = copy_up_node(*o, ino);
    if (rc != 0) return rc;
    return side_write(o->upper, n->upper_ino, buf, off, len);
}

int ovl_readdir(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t index, char* name_out,
                uint64_t* out_ino, uint32_t* out_type) {
    OvlSb* o = ovl(sb);
    if (o == nullptr || name_out == nullptr) return -WENKERNEL_EINVAL;
    OvlNode* n = node_find(*o, ino);
    if (n == nullptr) return -WENKERNEL_ENOENT;
    if (n->type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;

    const unsigned bytes = kMaxDirNames * sizeof(DirEntry);
    unsigned char* mem = wenkernel_kmalloc(bytes * 4);
    if (mem == nullptr) return -WENKERNEL_ENOMEM;
    DirEntry* ups = reinterpret_cast<DirEntry*>(mem);
    DirEntry* lows = ups + kMaxDirNames;
    DirEntry* hid = lows + kMaxDirNames;
    DirEntry* raw = hid + kMaxDirNames;
    unsigned nup = 0;
    unsigned nlow = 0;
    unsigned nhid = 0;

    int rc = 0;
    if (n->upper_ino != 0) {
        rc = collect_side(o->upper, n->upper_ino, ups, kMaxDirNames, &nup);
        if (rc == 0) rc = collect_hidden(o->upper, n->upper_ino, hid, kMaxDirNames, &nhid);
    }
    if (rc != 0) {
        wenkernel_kfree(mem);
        return rc;
    }
    if (n->lower_ino != 0) {
        unsigned nraw = 0;
        rc = collect_side(o->lower, n->lower_ino, raw, kMaxDirNames, &nraw);
        if (rc != 0) {
            wenkernel_kfree(mem);
            return rc;
        }
        /* 下层条目要被上层同名单与白障遮挡。 */
        for (unsigned i = 0; i < nraw; i++) {
            if (name_in(ups, nup, raw[i].name)) continue;
            if (name_in(hid, nhid, raw[i].name)) continue;
            if (nlow < kMaxDirNames) lows[nlow++] = raw[i];
        }
    }

    int result = 1;
    if (index < nup) {
        copy_name(name_out, ups[index].name);
        *out_ino = ups[index].ino;
        *out_type = ups[index].type;
        result = 0;
    } else if (index < static_cast<uint64_t>(nup) + nlow) {
        const DirEntry& e = lows[index - nup];
        copy_name(name_out, e.name);
        *out_ino = e.ino;
        *out_type = e.type;
        result = 0;
    }
    wenkernel_kfree(mem);
    return result;
}

int ovl_create(wenkernel_vfs_superblock* sb, uint64_t dir_ino, const char* name, uint32_t type,
               uint64_t* out_ino) {
    OvlSb* o = ovl(sb);
    if (o == nullptr || name == nullptr || name[0] == '\0') return -WENKERNEL_EINVAL;
    if (str_eq(name, kWhDir)) return -WENKERNEL_EEXIST;
    OvlNode* dn = node_find(*o, dir_ino);
    if (dn == nullptr) return -WENKERNEL_ENOENT;
    if (dn->type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;
    uint64_t parent_up = 0;
    int rc = copy_up_dir(*o, dir_ino, 0, &parent_up);
    if (rc != 0) return rc;
    uint64_t new_ino = 0;
    rc = side_create(o->upper, parent_up, name, type, &new_ino);
    if (rc != 0) return rc;
    (void)wh_unhide(*o, parent_up, name);
    OvlNode* child = node_find_child(*o, dir_ino, name);
    if (child == nullptr) {
        child = node_alloc(*o, dir_ino, name, static_cast<uint8_t>(type), 0, new_ino);
    } else {
        child->upper_ino = new_ino;
        child->type = static_cast<uint8_t>(type);
    }
    if (child == nullptr) return -WENKERNEL_ENOMEM;
    *out_ino = child->ino;
    return 0;
}

int ovl_unlink(wenkernel_vfs_superblock* sb, uint64_t dir_ino, const char* name) {
    OvlSb* o = ovl(sb);
    if (o == nullptr || name == nullptr) return -WENKERNEL_EINVAL;
    OvlNode* dn = node_find(*o, dir_ino);
    if (dn == nullptr) return -WENKERNEL_ENOENT;
    OvlNode* child = node_find_child(*o, dir_ino, name);
    if (child == nullptr) return -WENKERNEL_ENOENT;
    if (child->upper_ino == 0 && child->lower_ino == 0) return -WENKERNEL_ENOENT;

    /* 上层目录还没 copy-up 时也要建出来——白障必须落在 upper 里。 */
    uint64_t updir = dn->upper_ino;
    int rc = 0;
    if (updir == 0) {
        rc = copy_up_dir(*o, dir_ino, 0, &updir);
        if (rc != 0) return rc;
    }
    if (child->upper_ino != 0) {
        rc = side_unlink(o->upper, updir, name);
        if (rc != 0 && rc != -WENKERNEL_ENOENT) return rc;
        child->upper_ino = 0;
    }
    if (child->lower_ino != 0) {
        rc = wh_hide(*o, updir, name);
        if (rc != 0) return rc;
    }
    child->used = false;
    return 0;
}

int ovl_link(wenkernel_vfs_superblock* sb, uint64_t dir_ino, const char* name, uint64_t src_ino) {
    OvlSb* o = ovl(sb);
    if (o == nullptr || name == nullptr) return -WENKERNEL_EINVAL;
    if (o->upper->ops == nullptr || o->upper->ops->link == nullptr) return -WENKERNEL_EOPNOTSUPP;
    OvlNode* dn = node_find(*o, dir_ino);
    if (dn == nullptr) return -WENKERNEL_ENOENT;
    if (dn->type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;
    OvlNode* src = node_find(*o, src_ino);
    if (src == nullptr) return -WENKERNEL_ENOENT;
    if (src->type == WENKERNEL_NODE_DIR) return -WENKERNEL_EPERM;
    int rc = copy_up_node(*o, src_ino);
    if (rc != 0) return rc;
    uint64_t parent_up = 0;
    rc = copy_up_dir(*o, dir_ino, 0, &parent_up);
    if (rc != 0) return rc;
    rc = o->upper->ops->link(o->upper, parent_up, name, src->upper_ino);
    if (rc != 0) return rc;
    (void)wh_unhide(*o, parent_up, name);
    OvlNode* child = node_find_child(*o, dir_ino, name);
    if (child == nullptr) {
        child = node_alloc(*o, dir_ino, name, src->type, 0, src->upper_ino);
    } else {
        child->upper_ino = src->upper_ino;
        child->lower_ino = 0;
        child->type = src->type;
    }
    return child == nullptr ? -WENKERNEL_ENOMEM : 0;
}

int ovl_rename(wenkernel_vfs_superblock* sb, uint64_t olddir_ino, const char* oldname,
               uint64_t newdir_ino, const char* newname, uint32_t flags) {
    OvlSb* o = ovl(sb);
    if (o == nullptr || oldname == nullptr || newname == nullptr) return -WENKERNEL_EINVAL;
    if (o->upper->ops == nullptr || o->upper->ops->rename == nullptr) return -WENKERNEL_EOPNOTSUPP;
    OvlNode* od = node_find(*o, olddir_ino);
    OvlNode* nd = node_find(*o, newdir_ino);
    if (od == nullptr || nd == nullptr) return -WENKERNEL_ENOENT;
    if (od->type != WENKERNEL_NODE_DIR || nd->type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;
    OvlNode* src = node_find_child(*o, olddir_ino, oldname);
    if (src == nullptr) return -WENKERNEL_ENOENT;

    int rc = copy_up_node(*o, src->ino);
    if (rc != 0) return rc;
    uint64_t olddir_up = 0;
    uint64_t newdir_up = 0;
    rc = copy_up_dir(*o, olddir_ino, 0, &olddir_up);
    if (rc != 0) return rc;
    rc = copy_up_dir(*o, newdir_ino, 0, &newdir_up);
    if (rc != 0) return rc;
    rc = o->upper->ops->rename(o->upper, olddir_up, oldname, newdir_up, newname, flags);
    if (rc != 0) return rc;

    OvlNode* victim = node_find_child(*o, newdir_ino, newname);
    if (victim != nullptr) victim->used = false;
    if (src->lower_ino != 0) {
        rc = wh_hide(*o, olddir_up, oldname);
        if (rc != 0) return rc;
    }
    src->parent = newdir_ino;
    copy_name(src->name, newname);
    src->lower_ino = 0;
    (void)wh_unhide(*o, newdir_up, newname);
    return 0;
}

int ovl_setattr(wenkernel_vfs_superblock* sb, uint64_t ino, const struct wenkernel_vfs_setattr* req) {
    OvlSb* o = ovl(sb);
    if (o == nullptr || req == nullptr) return -WENKERNEL_EINVAL;
    if (o->upper->ops == nullptr || o->upper->ops->setattr == nullptr) return -WENKERNEL_EROFS;
    OvlNode* n = node_find(*o, ino);
    if (n == nullptr) return -WENKERNEL_ENOENT;
    int rc = copy_up_node(*o, ino);
    if (rc != 0) return rc;
    return o->upper->ops->setattr(o->upper, n->upper_ino, req);
}

/* xattr：读走当前可见侧，写先 copy-up 再落到 upper。 */
int64_t ovl_getxattr(wenkernel_vfs_superblock* sb, uint64_t ino, const char* name, void* value,
                     uint64_t size) {
    OvlSb* o = ovl(sb);
    if (o == nullptr || name == nullptr) return -WENKERNEL_EINVAL;
    OvlNode* n = node_find(*o, ino);
    if (n == nullptr) return -WENKERNEL_ENOENT;
    wenkernel_vfs_superblock* s = n->upper_ino != 0 ? o->upper : o->lower;
    uint64_t i = n->upper_ino != 0 ? n->upper_ino : n->lower_ino;
    if (s == nullptr || s->ops == nullptr || s->ops->getxattr == nullptr) return -WENKERNEL_EOPNOTSUPP;
    return s->ops->getxattr(s, i, name, value, size);
}

int64_t ovl_listxattr(wenkernel_vfs_superblock* sb, uint64_t ino, char* out, uint64_t size) {
    OvlSb* o = ovl(sb);
    if (o == nullptr) return -WENKERNEL_EINVAL;
    OvlNode* n = node_find(*o, ino);
    if (n == nullptr) return -WENKERNEL_ENOENT;
    wenkernel_vfs_superblock* s = n->upper_ino != 0 ? o->upper : o->lower;
    uint64_t i = n->upper_ino != 0 ? n->upper_ino : n->lower_ino;
    if (s == nullptr || s->ops == nullptr || s->ops->listxattr == nullptr) return -WENKERNEL_EOPNOTSUPP;
    return s->ops->listxattr(s, i, out, size);
}

int ovl_setxattr(wenkernel_vfs_superblock* sb, uint64_t ino, const char* name, const void* value,
                 uint64_t size, uint32_t flags) {
    OvlSb* o = ovl(sb);
    if (o == nullptr || name == nullptr) return -WENKERNEL_EINVAL;
    if (o->upper->ops == nullptr || o->upper->ops->setxattr == nullptr) return -WENKERNEL_EOPNOTSUPP;
    OvlNode* n = node_find(*o, ino);
    if (n == nullptr) return -WENKERNEL_ENOENT;
    int rc = copy_up_node(*o, ino);
    if (rc != 0) return rc;
    return o->upper->ops->setxattr(o->upper, n->upper_ino, name, value, size, flags);
}

int ovl_removexattr(wenkernel_vfs_superblock* sb, uint64_t ino, const char* name) {
    OvlSb* o = ovl(sb);
    if (o == nullptr || name == nullptr) return -WENKERNEL_EINVAL;
    if (o->upper->ops == nullptr || o->upper->ops->removexattr == nullptr) {
        return -WENKERNEL_EOPNOTSUPP;
    }
    OvlNode* n = node_find(*o, ino);
    if (n == nullptr) return -WENKERNEL_ENOENT;
    int rc = copy_up_node(*o, ino);
    if (rc != 0) return rc;
    return o->upper->ops->removexattr(o->upper, n->upper_ino, name);
}

const wenkernel_vfs_inodeops g_ops = {
    ovl_lookup,      ovl_getattr,     ovl_read,        ovl_write,       ovl_readdir,
    ovl_create,      ovl_unlink,      ovl_link,        ovl_rename,      ovl_setattr,
    ovl_getxattr,    ovl_setxattr,    ovl_listxattr,   ovl_removexattr,
};

/* 判断 sb 是不是本实现的 overlay（禁止叠加）。 */
bool is_overlay(wenkernel_vfs_superblock* sb) { return sb != nullptr && sb->ops == &g_ops; }

void log_prefix(const char* what, const char* detail) {
    serial_write_str("[overlay] ");
    serial_write_str(what);
    serial_write_str(detail);
    serial_puts_line("");
}

} // namespace

void* build_sb(const char* lower_path, const char* upper_path, const char* work_path,
               int* out_err) {
    if (out_err != nullptr) *out_err = -WENKERNEL_EINVAL;
    if (lower_path == nullptr || upper_path == nullptr) return nullptr;

    vfs::Inode lo;
    vfs::Inode up;
    int rc = vfs::vfs_resolve(lower_path, &lo);
    if (rc != 0) {
        if (out_err != nullptr) *out_err = rc;
        return nullptr;
    }
    rc = vfs::vfs_resolve(upper_path, &up);
    if (rc != 0) {
        if (out_err != nullptr) *out_err = rc;
        return nullptr;
    }
    if (lo.type != WENKERNEL_NODE_DIR || up.type != WENKERNEL_NODE_DIR) {
        if (out_err != nullptr) *out_err = -WENKERNEL_ENOTDIR;
        return nullptr;
    }
    if (is_overlay(lo.sb) || is_overlay(up.sb)) {
        /* 叠加挂载不做：白障目录会被下层当成真实目录，语义会静默走偏。 */
        if (out_err != nullptr) *out_err = -WENKERNEL_EINVAL;
        return nullptr;
    }
    if (up.sb->ops == nullptr || up.sb->ops->create == nullptr || up.sb->ops->write == nullptr) {
        if (out_err != nullptr) *out_err = -WENKERNEL_EROFS;
        return nullptr;
    }
    if (work_path != nullptr && work_path[0] != '\0') {
        vfs::Inode wk;
        rc = vfs::vfs_resolve(work_path, &wk);
        if (rc != 0) {
            if (out_err != nullptr) *out_err = rc;
            return nullptr;
        }
        if (wk.type != WENKERNEL_NODE_DIR) {
            if (out_err != nullptr) *out_err = -WENKERNEL_ENOTDIR;
            return nullptr;
        }
        if (wk.sb != up.sb) {
            /* Linux 要求 workdir 与 upperdir 同卷；不同卷时上层改名不是原子的。 */
            if (out_err != nullptr) *out_err = -WENKERNEL_EXDEV;
            return nullptr;
        }
    }

    unsigned slot = kMaxOverlays;
    for (unsigned i = 0; i < kMaxOverlays; i++) {
        if (g_overlays[i] == nullptr || !g_overlays[i]->used) {
            slot = i;
            break;
        }
    }
    if (slot == kMaxOverlays) {
        if (out_err != nullptr) *out_err = -WENKERNEL_ENOSPC;
        return nullptr;
    }

    OvlSb* o = g_overlays[slot];
    if (o == nullptr) {
        o = static_cast<OvlSb*>(static_cast<void*>(wenkernel_kcalloc(1, sizeof(OvlSb))));
        if (o == nullptr) {
            if (out_err != nullptr) *out_err = -WENKERNEL_ENOMEM;
            return nullptr;
        }
        g_overlays[slot] = o;
    }
    memset(o, 0, sizeof(*o));
    o->used = true;
    o->lower = lo.sb;
    o->upper = up.sb;
    o->next_ino = 2;
    o->sb.magic = kOvlMagic;
    o->sb.fs_data = o;
    o->sb.ops = &g_ops;
    o->sb.root_ino = kRootIno;

    OvlNode* root = &o->nodes[0];
    root->used = true;
    root->type = WENKERNEL_NODE_DIR;
    root->ino = kRootIno;
    root->parent = 0;
    /* 联合根对应的是 lowerdir/upperdir **目录本身**，不是所在超级块的根：
     * 两个目录常常在同一个卷上（tmpfs 自测就是如此），用 sb->root_ino 会把
     * 整个卷当成 lower，联合视图立刻错到卷根。 */
    root->lower_ino = lo.ino;
    root->upper_ino = up.ino;
    root->name[0] = '\0';

    if (out_err != nullptr) *out_err = 0;
    return o;
}

int mount_at(const char* lower_path, const char* upper_path, const char* work_path,
             const char* target) {
    if (target == nullptr) return -WENKERNEL_EINVAL;
    int err = 0;
    OvlSb* o = static_cast<OvlSb*>(build_sb(lower_path, upper_path, work_path, &err));
    if (o == nullptr) return err != 0 ? err : -WENKERNEL_EINVAL;
    int rc = vfs::vfs_mount(target, &o->sb);
    if (rc != 0) {
        o->used = false;
        return rc;
    }
    return 0;
}

/* ---- 启动自测 ---- */

namespace {

bool g_selftest_ready = false;

int expect_resolve(const char* path, int want_err) {
    vfs::Inode in;
    int rc = vfs::vfs_resolve(path, &in);
    if (want_err == 0) return rc == 0 ? 0 : -1;
    return rc == want_err ? 0 : -1;
}

} // namespace

int selftest_result() {
    /* 只用 tmpfs 根上的三个空目录：lower 放一个文件，upper 留空，
     * 挂载点 /ovl_m 也建在 tmpfs 上。没有 tmpfs 根（磁盘根时）直接 SKIP。 */
    const char* lower = "/ovl_l";
    const char* upper = "/ovl_u";
    const char* target = "/ovl_m";

    int rc = vfs::vfs_mkdir_mode(lower, 0755);
    if (rc != 0 && rc != -WENKERNEL_EEXIST) return -1;
    rc = vfs::vfs_mkdir_mode(upper, 0755);
    if (rc != 0 && rc != -WENKERNEL_EEXIST) return -1;
    rc = vfs::vfs_mkdir_mode(target, 0755);
    if (rc != 0 && rc != -WENKERNEL_EEXIST) return -1;

    rc = wenkernel::vfs::vfs_create("/ovl_l/a.txt", WENKERNEL_NODE_FILE);
    if (rc != 0 && rc != -WENKERNEL_EEXIST) return 0;
    int fd = -1;
    rc = vfs::vfs_open("/ovl_l/a.txt", WENKERNEL_O_WRONLY | WENKERNEL_O_TRUNC, &fd);
    if (rc != 0) return 0;
    const char* payload = "lower-a";
    if (vfs::vfs_write(fd, payload, 7) != 7) {
        vfs::vfs_close(fd);
        return 0;
    }
    vfs::vfs_close(fd);

    bool ok = true;
    g_selftest_ready = false;
    rc = mount_at(lower, upper, nullptr, target);
    if (rc != 0) {
        log_prefix("mount ", "-> FAIL");
        return 0;
    }

    /* 1. 只读遮蔽：/ovl_m/a.txt 应读到下层内容。 */
    {
        char buf[16];
        memset(buf, 0, sizeof(buf));
        rc = vfs::vfs_open("/ovl_m/a.txt", WENKERNEL_O_RDONLY, &fd);
        int64_t got = rc == 0 ? vfs::vfs_read(fd, buf, sizeof(buf)) : rc;
        if (fd >= 0) vfs::vfs_close(fd);
        bool pass = rc == 0 && got == 7 && buf[0] == 'l' && buf[4] == 'r';
        serial_puts_line(pass ? "[overlay] read lower mask -> PASS"
                              : "[overlay] read lower mask -> FAIL");
        ok = ok && pass;
    }

    /* 2. 写入触发 copy-up：改 /ovl_m/a.txt，上层应出现实体、下层不变。 */
    {
        rc = vfs::vfs_open("/ovl_m/a.txt", WENKERNEL_O_WRONLY | WENKERNEL_O_TRUNC, &fd);
        bool pass = rc == 0 && vfs::vfs_write(fd, "upper-a", 7) == 7;
        if (fd >= 0) vfs::vfs_close(fd);
        pass = pass && expect_resolve("/ovl_u/a.txt", 0) == 0;
        pass = pass && expect_resolve("/ovl_l/a.txt", 0) == 0;
        serial_puts_line(pass ? "[overlay] copy-up on write -> PASS"
                              : "[overlay] copy-up on write -> FAIL");
        ok = ok && pass;
    }

    /* 3. 新建文件落在 upper。 */
    {
        rc = vfs::vfs_create("/ovl_m/b.txt", WENKERNEL_NODE_FILE);
        bool pass = rc == 0 && expect_resolve("/ovl_u/b.txt", 0) == 0;
        serial_puts_line(pass ? "[overlay] create in upper -> PASS"
                              : "[overlay] create in upper -> FAIL");
        ok = ok && pass;
    }

    /* 4. 删除下层条目要落白障：/ovl_m/a.txt 消失，upper 里出现 .whdir/a.txt。 */
    {
        rc = vfs::vfs_unlink("/ovl_m/a.txt");
        bool pass = rc == 0;
        pass = pass && expect_resolve("/ovl_m/a.txt", -WENKERNEL_ENOENT) == 0;
        pass = pass && expect_resolve("/ovl_u/.whdir/a.txt", 0) == 0;
        serial_puts_line(pass ? "[overlay] whiteout on unlink -> PASS"
                              : "[overlay] whiteout on unlink -> FAIL");
        ok = ok && pass;
    }

    rc = vfs::vfs_umount(target);
    if (rc != 0) {
        serial_puts_line("[overlay] umount -> FAIL");
        ok = false;
    }
    g_selftest_ready = true;

    /* 清场：把自测用的文件与目录删掉，避免污染后续用例 */
    (void)vfs::vfs_unlink("/ovl_u/b.txt");
    (void)vfs::vfs_unlink("/ovl_u/a.txt");
    (void)vfs::vfs_unlink("/ovl_u/.whdir/a.txt");
    (void)vfs::vfs_unlink("/ovl_l/a.txt");
    (void)vfs::vfs_rmdir("/ovl_u/.whdir");
    (void)vfs::vfs_rmdir("/ovl_u");
    (void)vfs::vfs_rmdir("/ovl_l");
    (void)vfs::vfs_rmdir(target);

    return ok ? 1 : 0;
}

} // namespace wenkernel::fs::overlay

extern "C" void* wenkernel_overlay_build_sb(const char* lower, const char* upper, const char* work,
                                        int* out_err) {
    return wenkernel::fs::overlay::build_sb(lower, upper, work, out_err);
}

extern "C" int wenkernel_overlay_mount(const char* lower, const char* upper, const char* work,
                                  const char* target) {
    return wenkernel::fs::overlay::mount_at(lower, upper, work, target);
}

extern "C" int wenkernel_overlay_selftest(void) { return wenkernel::fs::overlay::selftest_result(); }


