/* SPDX-License-Identifier: GPL-3.0-or-later */
/* M15 第十四批：新 mount API 的上下文与分离挂载记账（实装未验）。 */
#include "config/build.h"
#include "kernel/fs/fscontext.h"

#include "kernel/fs/vfs.h"
#include "kernel/lib/memory.h"

namespace wenkernel::vfs {
namespace {

/* 与 Linux uapi 对齐的 fsconfig 命令号。 */
constexpr int kFsconfigSetFlag = 0;
constexpr int kFsconfigSetString = 1;
constexpr int kFsconfigSetBinary = 2;
constexpr int kFsconfigSetPath = 3;
constexpr int kFsconfigSetPathEmpty = 4;
constexpr int kFsconfigSetFd = 5;
constexpr int kFsconfigCmdCreate = 6;
constexpr int kFsconfigCmdReconfigure = 7;

struct FsContext {
    bool used;
    uint32_t flags;
    bool created;
    bool reconfigure;
    char type[kFsTypeMax];
    char source[kFsSourceMax];
    char opts[kFsOptsMax];
};

struct DetachedMount {
    bool used;
    bool attached;
    uint32_t attr_set;
    wenkernel_vfs_superblock* sb;
    /* M30：挂载点路径（attached 后被 vfs_mount 记下来；open_tree 时是源路径）。
     * mount_setattr 改传播属性要靠它找回挂载点。 */
    char path[kMntPathMax];
};

FsContext g_ctx[kMaxFsContexts];
DetachedMount g_mnt[kMaxDetachedMounts];

unsigned long long irq_save_flags() {
    unsigned long long f = 0;
    __asm__ volatile("pushfq; popq %0; cli" : "=r"(f) :: "memory");
    return f;
}

void irq_restore_flags(unsigned long long f) {
    if ((f & (1ULL << 9)) != 0) __asm__ volatile("sti" ::: "memory");
}

class IrqGuard {
public:
    IrqGuard() : flags_(irq_save_flags()) {}
    ~IrqGuard() { irq_restore_flags(flags_); }
    IrqGuard(const IrqGuard&) = delete;
    IrqGuard& operator=(const IrqGuard&) = delete;

private:
    unsigned long long flags_;
};

unsigned long long str_len(const char* s) {
    unsigned long long n = 0;
    if (s == nullptr) return 0;
    while (s[n] != '\0') n++;
    return n;
}

bool str_eq(const char* a, const char* b) {
    if (a == nullptr || b == nullptr) return false;
    while (*a != '\0' && *b != '\0') {
        if (*a != *b) return false;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

/* 拷贝并在 cap 内补 NUL；超长返回 -ERANGE，不静默截断。 */
int copy_str(const char* src, char* out, int cap) {
    if (out == nullptr || cap <= 0) return -WENKERNEL_EINVAL;
    const unsigned long long n = str_len(src);
    if (n + 1 > (unsigned long long)cap) return -WENKERNEL_ERANGE;
    memcpy(out, src, n);
    out[n] = '\0';
    return 0;
}

bool ctx_valid(int slot) {
    return slot >= 0 && slot < kMaxFsContexts && g_ctx[slot].used;
}

bool mnt_valid(int slot) {
    return slot >= 0 && slot < kMaxDetachedMounts && g_mnt[slot].used;
}

/* 往 opts 串尾部追加 "key" 或 "key=value"（逗号分隔）。 */
int append_opt(FsContext& c, const char* key, const char* value) {
    unsigned long long used = str_len(c.opts);
    const unsigned long long klen = str_len(key);
    const unsigned long long vlen = (value != nullptr) ? str_len(value) : 0;
    /* 已有内容时先占一个逗号；再算 key(=value) 与结尾 NUL。 */
    const unsigned long long need = used + (used > 0 ? 1 : 0) + klen +
                                    (value != nullptr ? 1 + vlen : 0) + 1;
    if (need > (unsigned long long)kFsOptsMax) return -WENKERNEL_ENOSPC;
    if (used > 0 && used + 1 < (unsigned long long)kFsOptsMax) {
        c.opts[used] = ',';
        used++;
        c.opts[used] = '\0';
    }
    for (unsigned long long i = 0; i < klen; i++) c.opts[used++] = key[i];
    if (value != nullptr) {
        c.opts[used++] = '=';
        for (unsigned long long i = 0; i < vlen; i++) c.opts[used++] = value[i];
    }
    c.opts[used] = '\0';
    return 0;
}

/* 本内核能「先造 sb 再决定挂哪儿」的类型；fuse 与 loop 等按路径直挂的除外。 */
bool type_detachable(const char* t) {
    return str_eq(t, "proc") || str_eq(t, "sysfs") || str_eq(t, "cgroup") ||
           str_eq(t, "cgroup2") || str_eq(t, "ext2") || str_eq(t, "ext3") ||
           str_eq(t, "ext4") || str_eq(t, "vfat") || str_eq(t, "fat") ||
           str_eq(t, "msdos") || str_eq(t, "tmpfs") || str_eq(t, "devtmpfs") ||
           str_eq(t, "ramfs");
}

}  // namespace

int fsctx_create(const char* fstype, uint32_t flags, int* out_slot) {
    if (fstype == nullptr || out_slot == nullptr) return -WENKERNEL_EINVAL;
    if (!type_detachable(fstype)) return -WENKERNEL_ENODEV;
    IrqGuard g;
    for (int i = 0; i < kMaxFsContexts; i++) {
        if (g_ctx[i].used) continue;
        const int rc = copy_str(fstype, g_ctx[i].type, kFsTypeMax);
        if (rc < 0) return rc;
        g_ctx[i].used = true;
        g_ctx[i].flags = flags;
        g_ctx[i].created = false;
        g_ctx[i].reconfigure = false;
        g_ctx[i].source[0] = '\0';
        g_ctx[i].opts[0] = '\0';
        *out_slot = i;
        return 0;
    }
    return -WENKERNEL_ENOSPC;
}

int fsctx_set(int slot, int cmd, const char* key, const char* value) {
    IrqGuard g;
    if (!ctx_valid(slot)) return -WENKERNEL_EBADF;
    FsContext& c = g_ctx[slot];
    switch (cmd) {
        case kFsconfigSetFlag:
            if (key == nullptr) return -WENKERNEL_EINVAL;
            return append_opt(c, key, nullptr);
        case kFsconfigSetString:
        case kFsconfigSetBinary:
        case kFsconfigSetPath:
        case kFsconfigSetFd:
        case kFsconfigSetPathEmpty: {
            if (key == nullptr || value == nullptr) return -WENKERNEL_EINVAL;
            /* source 单独存：造 sb 时要直接拿到它，不从选项串里再解析一遍。 */
            if (str_eq(key, "source")) {
                return copy_str(value, c.source, kFsSourceMax);
            }
            return append_opt(c, key, value);
        }
        case kFsconfigCmdCreate:
        case kFsconfigCmdReconfigure:
            /* Linux 在这里校验全部参数；本内核把校验推迟到造 sb 那一步。 */
            if (cmd == kFsconfigCmdCreate) {
                c.created = true;
            } else {
                c.reconfigure = true;
            }
            return 0;
        default:
            return -WENKERNEL_EINVAL;
    }
}

int fsctx_type(int slot, char* out, int cap) {
    if (!ctx_valid(slot)) return -WENKERNEL_EBADF;
    return copy_str(g_ctx[slot].type, out, cap);
}

int fsctx_source(int slot, char* out, int cap) {
    if (!ctx_valid(slot)) return -WENKERNEL_EBADF;
    return copy_str(g_ctx[slot].source, out, cap);
}

int fsctx_opts(int slot, char* out, int cap) {
    if (!ctx_valid(slot)) return -WENKERNEL_EBADF;
    return copy_str(g_ctx[slot].opts, out, cap);
}

uint32_t fsctx_flags(int slot) {
    if (!ctx_valid(slot)) return 0;
    return g_ctx[slot].flags;
}

bool fsctx_created(int slot) {
    if (!ctx_valid(slot)) return false;
    return g_ctx[slot].created;
}

int fsctx_release(int slot) {
    IrqGuard g;
    if (!ctx_valid(slot)) return -WENKERNEL_EBADF;
    g_ctx[slot].used = false;
    g_ctx[slot].type[0] = '\0';
    g_ctx[slot].source[0] = '\0';
    g_ctx[slot].opts[0] = '\0';
    g_ctx[slot].created = false;
    g_ctx[slot].reconfigure = false;
    return 0;
}

int mountfd_alloc(wenkernel_vfs_superblock* sb, uint32_t attr_set, int* out_slot) {
    if (sb == nullptr || out_slot == nullptr) return -WENKERNEL_EINVAL;
    IrqGuard g;
    for (int i = 0; i < kMaxDetachedMounts; i++) {
        if (g_mnt[i].used) continue;
        g_mnt[i].used = true;
        g_mnt[i].attached = false;
        g_mnt[i].attr_set = attr_set;
        g_mnt[i].sb = sb;
        g_mnt[i].path[0] = '\0';
        *out_slot = i;
        return 0;
    }
    return -WENKERNEL_ENOSPC;
}

int mountfd_attach(int slot, const char* target) {
    if (target == nullptr) return -WENKERNEL_EINVAL;
    IrqGuard g;
    if (!mnt_valid(slot)) return -WENKERNEL_EBADF;
    DetachedMount& d = g_mnt[slot];
    if (d.attached) return -WENKERNEL_EBUSY;
    const int rc = vfs_mount(target, d.sb);
    if (rc < 0) return rc;
    d.attached = true;
    /* M30：记下挂载点路径，mount_setattr(2) 改传播属性时要按路径找回去。 */
    unsigned long long tl = (unsigned long long)str_len(target);
    if (tl + 1 <= (unsigned long long)sizeof(d.path)) {
        for (unsigned long long i = 0; i < tl; ++i) d.path[i] = target[i];
        d.path[tl] = '\0';
    } else {
        d.path[0] = '\0';
    }
    return 0;
}

/* M30：取分离挂载记录里的路径。 */
int mountfd_path(int slot, char* out, int cap) {
    if (out == nullptr || cap <= 0) return -WENKERNEL_EINVAL;
    IrqGuard g;
    if (!mnt_valid(slot)) return -WENKERNEL_EBADF;
    const char* p = g_mnt[slot].path;
    int n = 0;
    while (p[n]) ++n;
    if (n + 1 > cap) return -WENKERNEL_ERANGE;
    for (int i = 0; i <= n; ++i) out[i] = p[i];
    return 0;
}

bool mountfd_used(int slot) {
    return mnt_valid(slot);
}

int mountfd_release(int slot) {
    IrqGuard g;
    if (!mnt_valid(slot)) return -WENKERNEL_EBADF;
    /* 已挂上去的分离挂载由挂载表持有，不能在这里直接丢掉 sb。 */
    g_mnt[slot].used = false;
    g_mnt[slot].attached = false;
    g_mnt[slot].sb = nullptr;
    g_mnt[slot].path[0] = '\0';
    return 0;
}

int mountfd_probe(const char* path, int clone, int* out_slot) {
    if (path == nullptr || out_slot == nullptr) return -WENKERNEL_EINVAL;
    Inode in{};
    const int rc = vfs_resolve(path, &in);
    if (rc < 0) return rc;
    if (in.sb == nullptr) return -WENKERNEL_ENOENT;
    /* 本内核没有 per-mount 实例状态，clone 与否都只是同一 sb 的一条记录。 */
    (void)clone;
    const int rc2 = mountfd_alloc(in.sb, 0, out_slot);
    if (rc2 < 0) return rc2;
    /* M30：open_tree 的源路径也记下来（它本身就是一个「挂载点候选」）。 */
    IrqGuard g;
    if (mnt_valid(*out_slot)) {
        int n = 0;
        while (path[n] && n + 1 < kMntPathMax) {
            g_mnt[*out_slot].path[n] = path[n];
            ++n;
        }
        g_mnt[*out_slot].path[n] = '\0';
    }
    return 0;
}

#if WENKERNEL_SELFTEST
bool fscontext_selftest() {
    int slot = -1;
    if (fsctx_create("ext4", 0, &slot) != 0) return false;
    if (slot < 0) return false;
    char buf[kFsTypeMax];
    if (fsctx_type(slot, buf, (int)sizeof(buf)) != 0) return false;
    if (!str_eq(buf, "ext4")) return false;
    /* vfat 之类只是别名，不该被 type_detachable 拒掉。 */
    if (fsctx_set(slot, kFsconfigSetString, "source", "/dev/vdb") != 0) return false;
    if (fsctx_source(slot, buf, (int)sizeof(buf)) != 0) return false;
    if (!str_eq(buf, "/dev/vdb")) return false;
    if (fsctx_set(slot, kFsconfigSetString, "nodev", nullptr) == 0) {
        return false; /* SET_STRING 不给 value 必须被拒 */
    }
    if (fsctx_set(slot, kFsconfigSetFlag, "nodev", nullptr) != 0) return false;
    char opts[kFsOptsMax];
    if (fsctx_opts(slot, opts, (int)sizeof(opts)) != 0) return false;
    if (!str_eq(opts, "nodev")) return false;
    if (fsctx_created(slot)) return false; /* 还没 CMD_CREATE */
    /* CMD_CREATE 不带 key/value（Linux 允许），成功后上下文标记为已创建。 */
    if (fsctx_set(slot, kFsconfigCmdCreate, nullptr, nullptr) != 0) return false;
    if (!fsctx_created(slot)) return false;
    if (fsctx_release(slot) != 0) return false;
    /* 释放后再读必须失败，防止槽位复用读到上一任内容。 */
    if (fsctx_type(slot, buf, (int)sizeof(buf)) == 0) return false;
    /* 不认识的类型必须 -ENODEV。 */
    int dummy = -1;
    if (fsctx_create("btrfs", 0, &dummy) != -WENKERNEL_ENODEV) return false;
    return true;
}
#endif /* WENKERNEL_SELFTEST */

}  // namespace wenkernel::vfs

/* 槽级只读存取桥：内核内部诊断与自测用。
 * 对外 syscall 面（428-433/442）的 fd 级桥都在 kernel/fs/vfs.cpp ——
 * 那组 API 暴露 fd，而 FileObj 属于 vfs.cpp。 */
extern "C" int wenkernel_vfs_fsctx_type(int slot, char* out, int cap) {
    return wenkernel::vfs::fsctx_type(slot, out, cap);
}

extern "C" int wenkernel_vfs_fsctx_source(int slot, char* out, int cap) {
    return wenkernel::vfs::fsctx_source(slot, out, cap);
}

extern "C" int wenkernel_vfs_fsctx_opts(int slot, char* out, int cap) {
    return wenkernel::vfs::fsctx_opts(slot, out, cap);
}

extern "C" int wenkernel_vfs_fsctx_created(int slot) {
    return wenkernel::vfs::fsctx_created(slot) ? 1 : 0;
}


#if WENKERNEL_SELFTEST
extern "C" bool wenkernel_fscontext_selftest(void) {
    return wenkernel::vfs::fscontext_selftest();
}
#endif /* WENKERNEL_SELFTEST */


