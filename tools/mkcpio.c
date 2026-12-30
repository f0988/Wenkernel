/* SPDX-License-Identifier: GPL-3.0-or-later */


#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static FILE* g_out;
static unsigned int g_ino = 1;
static int g_error;

/* 统计，用于收尾打印与调用方交叉校验 */
static unsigned long g_dirs;
static unsigned long g_files;
static unsigned long g_links;
static unsigned long g_specials;
static unsigned long g_skipped;

static void fail(const char* op, const char* path) {
    fprintf(stderr, "mkcpio: %s '%s' 失败: %s\n", op, path, strerror(errno));
    g_error = 1;
}

static void fail_msg(const char* fmt, const char* path) {
    fprintf(stderr, "mkcpio: ");
    fprintf(stderr, fmt, path);
    fprintf(stderr, "\n");
    g_error = 1;
}

static int write_all(const void* p, size_t n) {
    if (n == 0) {
        return 0;
    }
    if (fwrite(p, 1, n, g_out) != n) {
        fail("写入归档", "<output>");
        return -1;
    }
    return 0;
}

static int pad4(void) {
    long pos = ftell(g_out);
    if (pos < 0) {
        fail("ftell", "<output>");
        return -1;
    }
    size_t pad = (size_t)((4 - (pos & 3)) & 3);
    static const char zeros[4] = {0, 0, 0, 0};
    return write_all(zeros, pad);
}

static int put_hex8(unsigned int v) {
    char buf[8];
    static const char digits[] = "0123456789abcdef";
    for (int i = 7; i >= 0; --i) {
        buf[i] = digits[v & 0xfu];
        v >>= 4;
    }
    return write_all(buf, sizeof(buf));
}

typedef struct {
    const char* name;
    unsigned int mode;
    unsigned int uid;
    unsigned int gid;
    unsigned int nlink;
    unsigned int mtime;
    unsigned int filesize;
    unsigned int rdevmajor;
    unsigned int rdevminor;
} CpioEntry;

static int put_header(const CpioEntry* e) {
    unsigned int namesize = (unsigned int)strlen(e->name) + 1;
    if (write_all("070701", 6) != 0) {
        return -1;
    }
    put_hex8(g_ino);            /* ino：顺序分配，保证可复现 */
    put_hex8(e->mode);
    put_hex8(e->uid);
    put_hex8(e->gid);
    put_hex8(e->nlink);
    put_hex8(e->mtime);
    put_hex8(e->filesize);
    put_hex8(0);                /* devmajor */
    put_hex8(0);                /* devminor */
    put_hex8(e->rdevmajor);
    put_hex8(e->rdevminor);
    put_hex8(namesize);
    put_hex8(0);                /* check：newc 不用 CRC */
    if (write_all(e->name, namesize) != 0) {
        return -1;
    }
    g_ino++;
    return pad4();
}

static void entry_from_stat(CpioEntry* e, const char* rel, const struct stat* st,
                            unsigned int type, unsigned int filesize) {
    e->name = rel;
    e->mode = type | ((unsigned int)st->st_mode & 07777u);
    e->uid = (unsigned int)st->st_uid;
    e->gid = (unsigned int)st->st_gid;
    e->nlink = (unsigned int)(st->st_nlink > 0 ? st->st_nlink : 1);
    e->mtime = st->st_mtime > 0 ? (unsigned int)st->st_mtime : 0u;
    e->filesize = filesize;
    e->rdevmajor = 0;
    e->rdevminor = 0;
    if (type == S_IFCHR || type == S_IFBLK) {
        e->rdevmajor = (unsigned int)major(st->st_rdev);
        e->rdevminor = (unsigned int)minor(st->st_rdev);
    }
}

static int cmp_name(const void* a, const void* b) {
    return strcmp(*(const char* const*)a, *(const char* const*)b);
}

/* 目录名列表：按需增长，不设固定上限 */
typedef struct {
    char** v;
    size_t n;
    size_t cap;
} Names;

static void names_free(Names* ns) {
    for (size_t i = 0; i < ns->n; ++i) {
        free(ns->v[i]);
    }
    free(ns->v);
    ns->v = NULL;
    ns->n = 0;
    ns->cap = 0;
}

static int names_push(Names* ns, const char* name) {
    if (ns->n == ns->cap) {
        size_t cap = ns->cap ? ns->cap * 2 : 64;
        char** v = realloc(ns->v, cap * sizeof(*v));
        if (!v) {
            errno = ENOMEM;
            fail("分配目录名列表", name);
            return -1;
        }
        ns->v = v;
        ns->cap = cap;
    }
    ns->v[ns->n] = strdup(name);
    if (!ns->v[ns->n]) {
        errno = ENOMEM;
        fail("复制目录项名", name);
        return -1;
    }
    ns->n++;
    return 0;
}

/* 读取目录并按名称排序，返回 0 表示成功 */
static int list_dir(const char* path, Names* out) {
    DIR* d = opendir(path);
    if (!d) {
        fail("opendir", path);
        return -1;
    }
    struct dirent* e;
    while (1) {
        errno = 0;
        e = readdir(d);
        if (e == NULL) {
            break;
        }
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) {
            continue;
        }
        if (names_push(out, e->d_name) != 0) {
            closedir(d);
            return -1;
        }
    }
    if (errno != 0) {
        /* readdir 以 errno 区分「目录读完」与「读取出错」，出错时不能静默截断 */
        fail("readdir", path);
        closedir(d);
        return -1;
    }
    closedir(d);
    qsort(out->v, out->n, sizeof(char*), cmp_name);
    return 0;
}

static char* join_path(const char* a, const char* b) {
    size_t la = strlen(a);
    size_t lb = strlen(b);
    char* s = malloc(la + lb + 2);
    if (!s) {
        errno = ENOMEM;
        fail("分配路径", b);
        return NULL;
    }
    memcpy(s, a, la);
    s[la] = '/';
    memcpy(s + la + 1, b, lb + 1);
    return s;
}

static int add_regular(const char* full, const char* rel, const struct stat* st) {
    if (st->st_size < 0 || (unsigned long long)st->st_size > 0xffffffffull) {
        fail_msg("文件超出 newc 归档 4 GiB 上限: '%s'", full);
        return -1;
    }
    unsigned int size = (unsigned int)st->st_size;
    FILE* f = fopen(full, "rb");
    if (!f) {
        fail("fopen", full);
        return -1;
    }
    CpioEntry e;
    entry_from_stat(&e, rel, st, S_IFREG, size);
    if (put_header(&e) != 0) {
        fclose(f);
        return -1;
    }
    char buf[8192];
    unsigned int written = 0;
    int rc = 0;
    while (written < size) {
        size_t want = (size - written) < sizeof(buf) ? (size - written) : sizeof(buf);
        clearerr(f);
        size_t got = fread(buf, 1, want, f);
        if (got == 0) {
            if (ferror(f)) {
                fail("fread", full);
                rc = -1;
            }
            break;
        }
        if (write_all(buf, got) != 0) {
            rc = -1;
            break;
        }
        written += (unsigned int)got;
    }
    fclose(f);
    if (rc != 0) {
        return -1;
    }
    if (written < size) {
        /* stat 之后文件被截短：按头部声明的长度补零，保证归档结构自洽 */
        fprintf(stderr, "mkcpio: 警告: '%s' 只读到 %u/%u 字节，已补零\n", full, written, size);
        static const char zeros[512] = {0};
        while (written < size) {
            size_t chunk = (size - written) < sizeof(zeros) ? (size - written) : sizeof(zeros);
            if (write_all(zeros, chunk) != 0) {
                return -1;
            }
            written += (unsigned int)chunk;
        }
    }
    g_files++;
    return pad4();
}

static int add_symlink(const char* full, const char* rel, const struct stat* st) {
    if (st->st_size <= 0 || (unsigned long long)st->st_size > 0xffffffffull) {
        fail_msg("符号链接目标长度异常: '%s'", full);
        return -1;
    }
    size_t cap = (size_t)st->st_size + 1;
    char* target = malloc(cap);
    if (!target) {
        errno = ENOMEM;
        fail("分配符号链接目标", full);
        return -1;
    }
    ssize_t n = readlink(full, target, cap);
    if (n < 0) {
        fail("readlink", full);
        free(target);
        return -1;
    }
    if ((size_t)n >= cap) {
        /* stat 与 readlink 之间目标变长：以实际读到的长度为准 */
        n = (ssize_t)(cap - 1);
    }
    target[n] = '\0';
    CpioEntry e;
    entry_from_stat(&e, rel, st, S_IFLNK, (unsigned int)n);
    int rc = put_header(&e);
    if (rc == 0 && write_all(target, (size_t)n) != 0) {
        rc = -1;
    }
    free(target);
    if (rc != 0) {
        return rc;
    }
    g_links++;
    return pad4();
}

/* 设备节点与 FIFO：无数据，仅头部（rdev 由 entry_from_stat 填） */
static int add_special(const char* full, const char* rel, const struct stat* st,
                       unsigned int type) {
    (void)full;
    CpioEntry e;
    entry_from_stat(&e, rel, st, type, 0);
    int rc = put_header(&e);
    if (rc == 0) {
        g_specials++;
    }
    return rc;
}

static int add_path(const char* full, const char* rel);

static int add_dir(const char* full, const char* rel, const struct stat* st) {
    CpioEntry e;
    entry_from_stat(&e, rel, st, S_IFDIR, 0);
    if (e.nlink < 2) {
        e.nlink = 2;
    }
    if (put_header(&e) != 0) {
        return -1;
    }
    g_dirs++;

    Names ns = {NULL, 0, 0};
    if (list_dir(full, &ns) != 0) {
        names_free(&ns);
        return -1;
    }
    int rc = 0;
    for (size_t i = 0; i < ns.n; ++i) {
        char* cf = join_path(full, ns.v[i]);
        char* cr = join_path(rel, ns.v[i]);
        if (!cf || !cr) {
            rc = -1;
        } else if (add_path(cf, cr) != 0) {
            rc = -1;
        }
        free(cf);
        free(cr);
        if (rc != 0) {
            break;
        }
    }
    names_free(&ns);
    return rc;
}

static int add_path(const char* full, const char* rel) {
    struct stat st;
    if (lstat(full, &st) != 0) {
        fail("lstat", full);
        return -1;
    }
    if (S_ISDIR(st.st_mode)) {
        return add_dir(full, rel, &st);
    }
    if (S_ISREG(st.st_mode)) {
        return add_regular(full, rel, &st);
    }
    if (S_ISLNK(st.st_mode)) {
        return add_symlink(full, rel, &st);
    }
    if (S_ISCHR(st.st_mode)) {
        return add_special(full, rel, &st, S_IFCHR);
    }
    if (S_ISBLK(st.st_mode)) {
        return add_special(full, rel, &st, S_IFBLK);
    }
    if (S_ISFIFO(st.st_mode)) {
        return add_special(full, rel, &st, S_IFIFO);
    }
    if (S_ISSOCK(st.st_mode)) {
        fprintf(stderr, "mkcpio: 警告: 跳过无法归档的 socket '%s'\n", full);
        g_skipped++;
        return 0;
    }
    fail_msg("未知文件类型，已跳过: '%s'", full);
    g_skipped++;
    return 0;
}

int main(int argc, char** argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: mkcpio <input_dir> <output.cpio>\n");
        return 1;
    }
    struct stat root_st;
    if (stat(argv[1], &root_st) != 0 || !S_ISDIR(root_st.st_mode)) {
        fprintf(stderr, "mkcpio: 输入不是目录: '%s'\n", argv[1]);
        return 1;
    }
    g_out = fopen(argv[2], "wb");
    if (!g_out) {
        fail("fopen", argv[2]);
        return 1;
    }

    Names ns = {NULL, 0, 0};
    if (list_dir(argv[1], &ns) != 0) {
        names_free(&ns);
        fclose(g_out);
        return 1;
    }
    for (size_t i = 0; i < ns.n; ++i) {
        char* cf = join_path(argv[1], ns.v[i]);
        if (!cf) {
            g_error = 1;
        } else if (add_path(cf, ns.v[i]) != 0) {
            g_error = 1;
        }
        free(cf);
        if (g_error) {
            break;
        }
    }
    names_free(&ns);

    if (!g_error) {
        CpioEntry tr;
        memset(&tr, 0, sizeof(tr));
        tr.name = "TRAILER!!!";
        tr.nlink = 1;
        if (put_header(&tr) != 0) {
            g_error = 1;
        }
    }
    if (!g_error) {
        long pos = ftell(g_out);
        if (pos < 0) {
            fail("ftell", argv[2]);
            g_error = 1;
        } else {
            long pad = (512 - (pos % 512)) % 512;
            static const char zeros[512] = {0};
            while (pad > 0 && !g_error) {
                long chunk = pad < (long)sizeof(zeros) ? pad : (long)sizeof(zeros);
                if (write_all(zeros, (size_t)chunk) != 0) {
                    g_error = 1;
                    break;
                }
                pad -= chunk;
            }
        }
    }

    if (fclose(g_out) != 0) {
        fail("fclose", argv[2]);
    }
    if (g_error) {
        fprintf(stderr, "mkcpio: 打包失败，'%s' 不完整\n", argv[2]);
        remove(argv[2]);
        return 1;
    }
    printf("mkcpio: %s -> %s: %lu 条目（目录 %lu / 文件 %lu / 符号链接 %lu / 特殊 %lu / 跳过 %lu）\n",
           argv[1], argv[2], g_dirs + g_files + g_links + g_specials, g_dirs, g_files,
           g_links, g_specials, g_skipped);
    return 0;
}
