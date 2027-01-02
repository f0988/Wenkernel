/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "arch/x86_64/mm/uspace.h"
#include "kernel/lib/memory.h"

#include "arch/x86_64/cpu/msr.h"
#include "arch/x86_64/fpu/fpu.h"
#include "arch/x86_64/mm/pagetable.h"
#include "config/serial.h"
#include "kernel/fs/vfs.h"
#include "kernel/fs/pagecache.h"
#include "kernel/mm/huge.h"
#include "kernel/mm/mmrange.h"
#include "kernel/mm/pgref.h"
#include "kernel/mm/pmm.h"
#include "kernel/mm/swap.h"
#include "kernel/sched/signal.h"
#include "kernel/sched/task.h"
#include "kernel/time/timer.h"
#include "kernel/security/caps.h"
#include "drivers/drm/drm.h"

/* Fault-recoverable user-memory copy helpers from syscall_entry.asm. */
extern "C" unsigned long long wenkernel_copy_from_user_asm(void* dst, const void* src, unsigned long long len);

/* M12.2：cgroup memory 控制器记账（kernel/cgroup/cgroup.cpp）。必须写在文件
 * 作用域——C++ 不允许在块作用域内写 extern "C" 链接说明。 */
extern "C" int wenkernel_cgroup_mem_check(unsigned long long bytes);
extern "C" int wenkernel_cgroup_mem_charge(unsigned long long bytes);
extern "C" void wenkernel_cgroup_mem_uncharge(unsigned long long bytes);
/* M36 诊断：打开用户 syscall trace（定义在 rust/wenkernel-sys/src/syscall.rs）。 */
extern "C" void wenkernel_usys_trace_enable(void);
/* Linux execve 语义：关闭带 FD_CLOEXEC 的 fd（定义在 kernel/fs/vfs.cpp）。 */
extern "C" int wenkernel_vfs_close_cloexec(void);
extern "C" int wenkernel_vfs_fb_mmap_resolve(long fd,
                                            unsigned long long offset,
                                            unsigned long long size,
                                            unsigned long long* out_pa);

/* 构建期 objcopy 嵌入的用户程序 ELF（见 wbuild.toml）。 */
extern "C" {
extern const uint8_t _binary_init_elf_start[];
extern const uint8_t _binary_init_elf_end[];
extern const uint8_t _binary_linux_elf_start[];
extern const uint8_t _binary_linux_elf_end[];
}

namespace wenkernel::arch {

namespace {

constexpr uint64_t PAGE = 4096;
constexpr uint64_t USER_PAGE_STACK = 16; /* 64 KiB */

/* M10.11 双重分配诊断：刚从 pmm 拿到的页若仍在页表账本上，说明它正
 * 充当某进程的活动页表页——数据一旦写入会摧毁该进程地址空间（实测
 * 正是 busybox ELF 段覆盖表页导致 init SIGSEGV + destroy 脏表项）。 */
void check_data_page(uint64_t phys, const char* where) {
    if (pagetable_is_table_page(phys)) {
        serial_write_str("[pg] OVERLAP: user data page 0x");
        serial_write_hex(phys);
        serial_write_str(" is an active table page (");
        serial_write_str(where);
        serial_puts_line(")");
    }
}

/* Linux errno 子集 */
constexpr int64_t EPERM = 1;
constexpr int64_t ENOENT = 2;
constexpr int64_t ESRCH = 3;
constexpr int64_t E2BIG = 7;
constexpr int64_t ENOEXEC = 8;
constexpr int64_t EACCES = 13;
constexpr int64_t EFAULT = 14;
constexpr int64_t ENOMEM = 12;
constexpr int64_t EEXIST = 17;
constexpr int64_t EINVAL = 22;
constexpr int64_t ELOOP = 40;

/* mmap 标志 */
constexpr uint64_t MAP_FIXED = 0x10;
constexpr uint64_t MAP_ANONYMOUS = 0x20;

/* 段权限位（ELF p_flags） */
constexpr uint32_t PF_X = 1;
constexpr uint32_t PF_W = 2;

/* ELF64 */
struct __attribute__((packed)) Elf64Ehdr {
    uint8_t  e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
};
struct __attribute__((packed)) Elf64Phdr {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
};

constexpr uint32_t PT_LOAD = 1;
constexpr uint32_t PT_NOTE = 4;
constexpr uint32_t PT_INTERP = 3;
constexpr uint32_t PT_TLS = 7;
constexpr uint16_t ET_EXEC = 2;
constexpr uint16_t ET_DYN = 3;
constexpr uint64_t EM_X86_64_M = 62;

/* ET_DYN（static-pie）程序的载入基址：位于 USER_BASE 之上、TLS 区之下。 */
constexpr uint64_t USER_ELF_BASE = USER_BASE + 0x0000000010000000ULL; /* +256 MiB */

/* 动态链接器（PT_INTERP，经 ld.so 路径）载入基址：
 * 位于 TLS 区（+1GiB）与 mmap 区（+2GiB）之间，避开主程序与 brk 增长区。 */
constexpr uint64_t USER_INTERP_BASE = USER_BASE + 0x0000000060000000ULL; /* +1.5 GiB */

/* AT_* auxv 键 */
constexpr uint64_t AT_NULL = 0;
constexpr uint64_t AT_PHDR = 3;
constexpr uint64_t AT_PHENT = 4;
constexpr uint64_t AT_PHNUM = 5;
constexpr uint64_t AT_PAGESZ = 6;
constexpr uint64_t AT_BASE = 7;
constexpr uint64_t AT_ENTRY = 9;
constexpr uint64_t AT_UID = 11;
constexpr uint64_t AT_EUID = 12;
constexpr uint64_t AT_GID = 13;
constexpr uint64_t AT_EGID = 14;
constexpr uint64_t AT_HWCAP = 16;
constexpr uint64_t AT_CLKTCK = 17;
constexpr uint64_t AT_SECURE = 23;
constexpr uint64_t AT_RANDOM = 25;
constexpr uint64_t AT_EXECFN = 31;

/* --- 状态 --- */
/* 类型与 wenkernel::sched::Task::u64 保持一致，便于在任务字段与 __后备全局__ 间共享引用。 */
unsigned long long s_brk = 0;
unsigned long long s_brk_start = 0;
unsigned long long s_mmap_next = 0;
uint64_t s_fs_base = 0;
uint64_t s_entry = 0;
uint64_t s_stack = 0;
int64_t  s_exit_code = -1;
bool     s_entered = false;

/* M8 阶段二：待载入程序（由 bootstrap 任务入口读取）。 */
const char* g_prog_path = nullptr;
const char* const* g_argv = nullptr;
int g_argc = 0;

inline uint64_t align_up(uint64_t v, uint64_t a) {
    if (a == 0 || (a & (a - 1)) != 0 || v > UINT64_MAX - (a - 1)) {
        return 0;
    }
    return (v + a - 1) & ~(a - 1);
}
inline uint64_t align_down(uint64_t v, uint64_t a) { return v & ~(a - 1); }

/* User mappings must never alias low identity mappings or the kernel direct map. */
inline bool user_range_valid(uint64_t start, uint64_t size, uint64_t limit = USER_MMAP_LIMIT) {
    if (size == 0 || start < USER_BASE || start >= limit || size > UINT64_MAX - start) {
        return false;
    }
    const uint64_t end = start + size;
    return end > start && end <= limit;
}

/* Low ET_EXEC mapping range (e.g. 0x400000) is allowed only for ELF image loading
 * after PML4[0] has been privatized for the process. */
inline bool user_elf_image_range_valid(uint64_t start, uint64_t size) {
    if (size == 0 || size > UINT64_MAX - start) return false;
    const uint64_t end = start + size;
    if (end <= start) return false;
    if (start >= USER_BASE) {
        return end <= USER_MMAP_BASE;
    }
    /* Traditional ET_EXEC load area; never allow NULL/low MMIO page. */
    return start >= 0x0000000000400000ULL && end <= USER_BASE;
}

/* Validate user mappings before the kernel dereferences a user-supplied pointer. */
bool user_readable_range(uint64_t start, uint64_t size) {
    if (!user_range_valid(start, size)) return false;
    const uint64_t end = start + size;
    for (uint64_t page = align_down(start, PAGE); page < end; page += PAGE) {
        uint64_t flags = 0;
        if (!pagetable_get(page, nullptr, &flags) || !(flags & PTE_USER)) return false;
    }
    return true;
}

/* Copy a bounded NUL-terminated user string in page-sized chunks.
 * Keep each assembly copy within one page so a bad mapping is recoverable and
 * avoid doing a page-table walk plus an assembly call for every character. */
bool copy_user_string_checked(const char* user, char* kernel, uint64_t capacity,
                              bool* too_long);

bool copy_user_string(const char* user, char* kernel, uint64_t capacity) {
    return copy_user_string_checked(user, kernel, capacity, nullptr);
}

/* 与 copy_user_string 相同，但用 *too_long 区分「缓冲区放不下」与
 * 「用户地址不可读」：execve 对前者必须返回 -E2BIG（Linux 语义），
 * 对后者返回 -EFAULT/-EINVAL。 */
bool copy_user_string_checked(const char* user, char* kernel, uint64_t capacity,
                              bool* too_long) {
    if (too_long != nullptr) *too_long = false;
    if (user == nullptr || kernel == nullptr || capacity == 0) return false;
    const uint64_t src = reinterpret_cast<uint64_t>(user);
    uint64_t copied = 0;
    while (copied < capacity) {
        if (src > UINT64_MAX - copied) return false;
        const uint64_t addr = src + copied;
        const uint64_t page_remaining = PAGE - (addr & (PAGE - 1));
        const uint64_t remaining = capacity - copied;
        const uint64_t chunk = remaining < page_remaining ? remaining : page_remaining;
        if (!user_readable_range(addr, chunk)) return false;

        /*
         * The page-table preflight is a fast rejection check: if it fails,
         * return EFAULT without calling the copy helper. If it succeeds,
         * another thread may still unmap or reprotect the page before the
         * load; the fault-recoverable helper closes that race window.
         */
        if (wenkernel_copy_from_user_asm(kernel + copied,
                                     reinterpret_cast<const void*>(addr), chunk) != 0) {
            return false;
        }
        for (uint64_t i = 0; i < chunk; ++i) {
            if (kernel[copied + i] == '\0') return true;
        }
        copied += chunk;
    }
    kernel[capacity - 1] = '\0';
    if (too_long != nullptr) *too_long = true;
    return false;
}


uint64_t prot_to_flags(uint64_t prot) {
    uint64_t f = PTE_USER;
    if (prot & 0x2) f |= PTE_WRITE;       /* PROT_WRITE */
    if (!(prot & 0x4)) f |= PTE_NX;       /* 非 PROT_EXEC -> NX */
    return f;
}

/* M13.1：解除用户映射对物理页的一条引用。
 *  - 页缓存页：交还映射引用（缓存自身那一份保留，脏页由 kflushd/fsync 处理）；
 *  - PTE_SHARED 的 SysV 段页、DRM dumb 页：不归本进程，什么都不做；
 *  - 其余（私有匿名页、COW 副本）：共享时只减引用，独占时归还 PMM。
 * va 必须正是要解除（或刚刚解除）映射的那个地址——DRM 记账按 va 查。 */
void release_user_page(uint64_t va, uint64_t phys, uint64_t flags, const char* tag) {
    if (phys == 0) return;
    if (wenkernel_pagecache_owns(phys)) {
        wenkernel_pagecache_unmap_page(phys);
        return;
    }
    if ((flags & PTE_SHARED) != 0) return;
    if (wenkernel_drm_mapped_page(va) == 1) return;
    wenkernel::mm::pgref_release(phys, tag);
}

/* M15：当前任务若设置了 mlockall(MCL_FUTURE)，新建映射的页必须直接带
 * PTE_LOCKED，否则新页一进来就可被 swap 换出（Linux 的 MCL_FUTURE 语义）。 */
uint64_t locked_flags() {
    wenkernel::sched::Task* t = wenkernel::sched::current();
    return (t && t->mlock_future) ? PTE_LOCKED : 0;
}

/* 分配并映射 [va, va+len) 用户页，映射前清零物理页。
 * M17：遇到 2 MiB 对齐且整段落在本次请求内的区间，先尝试建立一个 2 MiB
 * 大页（策略由 huge.h 决定，默认仅 MADV_HUGEPAGE 区间）；失败退回 4 KiB。 */
bool map_pages(uint64_t va, uint64_t len, uint64_t flags) {
    if (len == 0 || (va & (PAGE - 1)) != 0 || (len & (PAGE - 1)) != 0 ||
        !user_range_valid(va, len)) {
        return false;
    }

    const uint64_t root = pagetable_current_root();
    uint64_t a = va;
    const uint64_t end = va + len; /* proven non-overflowing by user_range_valid */
    for (; a < end;) {
        /* Do not silently replace an existing mapping or free memory we do not own. */
        if (pagetable_get(a, nullptr, nullptr)) {
            break;
        }
        if ((a & (PAGE_SIZE_2M - 1)) == 0 && (end - a) >= PAGE_SIZE_2M &&
            wenkernel::mm::huge_range_allowed(root, a) &&
            wenkernel::mm::huge_try_map(root, a, flags | PTE_USER | locked_flags())) {
            a += PAGE_SIZE_2M;
            continue;
        }
        uint64_t phys = wenkernel::mm::pmm_alloc_pages_tag(0, "us:map-page");
        if (phys == 0) {
            /* M11.4：PMM 耗尽先换出冷页再重试（无 swap 时 reclaim 为 0）。 */
            wenkernel::mm::swap_reclaim(32);
            phys = wenkernel::mm::pmm_alloc_pages_tag(0, "us:map-page");
            if (phys == 0) {
                break;
            }
        }
        check_data_page(phys, "map_pages");
        uint64_t* p = reinterpret_cast<uint64_t*>(direct_map(phys));
        for (int i = 0; i < 512; ++i) {
            p[i] = 0;
        }
        if (!pagetable_map(a, phys, flags | PTE_USER | locked_flags())) {
            wenkernel::mm::pmm_release_pages_tag(phys, 0, "us:map-undo");
            break;
        }
        a += PAGE;
    }
    if (a == end) {
        return true;
    }

    /* Roll back only the pages created by this invocation.  A 2 MiB huge page
     * created above is split first so every child page is released through the
     * usual path; the huge block bookkeeping then frees the order-9 allocation
     * once its last child goes away. */
    for (uint64_t undo = va; undo < a; undo += PAGE) {
        if (pagetable_huge_query_in(root, undo, nullptr, nullptr)) {
            if (!pagetable_split_huge_in(root, undo)) {
                continue;
            }
        }
        uint64_t phys = 0;
        uint64_t pflags = 0;
        if (pagetable_get(undo, &phys, &pflags) && (pflags & PTE_USER)) {
            pagetable_unmap(undo);
            release_user_page(undo, phys, pflags, "us:map-undo");
        }
    }
    return false;
}

extern "C" void uspace_enter_asm(uint64_t entry, uint64_t stack, uint64_t fs_base)
    __attribute__((noreturn));

/* 构建初始栈 + auxv；返回初始 rsp，失败返回 0。
 * argv/envp 由调用方提供（bootstrap 全局或 execve 内核缓冲）；argv 缺省为 ["init"]。
 * 栈布局与 Linux 一致：argc / argv[ argc-1..0 ] / NULL / envp[n-1..0] / NULL / auxv。 */
constexpr int MAX_ARGV = 64;
constexpr int MAX_ENVP = 64;
/* 单个 argv/env 字符串的内核暂存上限；64 KiB 用户栈按总量另行约束。 */
constexpr int EXEC_STR_MAX = 512;
/* argv+envp 字符串总预算（留出指针表、auxv 与 16 字节对齐的余量）。 */
constexpr uint64_t EXEC_STR_BUDGET = 48 * 1024;

uint64_t build_initial_stack(uint64_t entry, uint64_t phdr, uint64_t phnum, uint64_t at_base,
                             const char* const* argv, int argv_count,
                             const char* const* envp, int envp_count,
                             uint32_t ruid, uint32_t euid, uint32_t rgid, uint32_t egid,
                             bool secure) {
    uint64_t top = USER_STACK_TOP;
    if (!map_pages(top - USER_PAGE_STACK * PAGE, USER_PAGE_STACK * PAGE, prot_to_flags(0x3))) {
        return 0;
    }
    const uint64_t stack_low = top - USER_PAGE_STACK * PAGE;
    /* 指针表、auxv 与对齐填充的预留；字符串区不得压到它。 */
    constexpr uint64_t kStackReserve = 1024;
    /* 修复（M16 补丁三）：栈页必须可写、不可 COW。pagetable_clear_user 可能在
     * 同一页表项残留 PTE_COW，导致后续 mprotect 误判为 COW 而去写保护。
     * 这里显式清零栈区域所有叶子的 PTE_COW。 */
    for (uint64_t va = top - USER_PAGE_STACK * PAGE; va < top; va += PAGE) {
        uint64_t old_flags = 0;
        if (pagetable_get(va, nullptr, &old_flags)) {
            if ((old_flags & PTE_COW) != 0) {
                uint64_t nf = old_flags & ~PTE_COW;
                (void)pagetable_set_flags(va, nf);
            }
        }
    }
    uint64_t sp = align_down(top, 16);

    /* 字符串区（位于高地址）：16 字节随机数 + 各 argv 字符串。 */
    sp -= 16;
    uint64_t random_addr = sp;
    uint64_t tsc;
    __asm__ volatile("rdtsc" : "=a"(tsc) :: "edx");
    uint64_t* rnd = reinterpret_cast<uint64_t*>(random_addr);
    rnd[0] = tsc * 0x9E3779B97F4A7C15ULL;
    rnd[1] = (tsc ^ 0xDEADBEEFCAFEBABEULL) * 0x2545F4914F6CDD1DULL;

    uint64_t argv_addr[MAX_ARGV];
    uint64_t envp_addr[MAX_ENVP];
    int argc;
    if (argv_count > MAX_ARGV) return 0; /* 调用方应先返回 -E2BIG */
    if (argv != nullptr && argv_count > 0) {
        argc = argv_count;
        for (int i = 0; i < argc; ++i) {
            const char* s = argv[i];
            int len = 0;
            while (len < EXEC_STR_MAX - 1 && s[len] != '\0') {
                ++len;
            }
            if (len >= EXEC_STR_MAX - 1 && s[len] != '\0') return 0;
            if (sp < stack_low + kStackReserve + static_cast<uint64_t>(len) + 1) return 0;
            sp -= static_cast<uint64_t>(len) + 1;
            for (int k = 0; k <= len; ++k) {
                reinterpret_cast<char*>(sp)[k] = s[k];
            }
            argv_addr[i] = sp;
        }
    } else {
        argc = 1;
        if (sp < stack_low + kStackReserve + 5) return 0;
        sp -= 5;
        const char* nm = "init";
        for (int i = 0; i < 5; ++i) {
            reinterpret_cast<char*>(sp)[i] = nm[i];
        }
        argv_addr[0] = sp;
    }

    /* 环境字符串区；每串上限 EXEC_STR_MAX，数量上限 MAX_ENVP。 */
    int envc = 0;
    if (envp_count > MAX_ENVP) return 0;
    if (envp != nullptr && envp_count > 0) {
        envc = envp_count;
        for (int i = 0; i < envc; ++i) {
            const char* s = envp[i];
            int len = 0;
            while (len < EXEC_STR_MAX - 1 && s[len] != '\0') {
                ++len;
            }
            if (len >= EXEC_STR_MAX - 1 && s[len] != '\0') return 0;
            if (sp < stack_low + kStackReserve + static_cast<uint64_t>(len) + 1) return 0;
            sp -= static_cast<uint64_t>(len) + 1;
            for (int k = 0; k <= len; ++k) {
                reinterpret_cast<char*>(sp)[k] = s[k];
            }
            envp_addr[i] = sp;
        }
    }
    /* envc==0 时不额外压 envp 指针（与 Linux envp={} 与 envp=NULL 的差异一致：空表为 NULL）。 */

    sp = align_down(sp, 16);

    uint64_t aux[] = {
        AT_ENTRY, entry,
        AT_PHDR, phdr,
        AT_PHNUM, phnum,
        AT_PHENT, 56,
        AT_PAGESZ, PAGE,
        AT_BASE, at_base,
        AT_RANDOM, random_addr,
        AT_EXECFN, argv_addr[0],
        AT_HWCAP, 0,
        AT_CLKTCK, 100,
        /* 必须是本次 exec 之后的真实凭证；旧实现硬编码 0，让所有进程
         * 都以为自己以 root 运行，并让 setuid 程序看不到 AT_SECURE。 */
        AT_UID, ruid,
        AT_EUID, euid,
        AT_GID, rgid,
        AT_EGID, egid,
        AT_SECURE, secure ? 1ULL : 0ULL,
        AT_NULL, 0,
    };
    const uint64_t aux_words = sizeof(aux) / sizeof(aux[0]);

    auto push = [&sp](uint64_t v) {
        sp -= 8;
        *reinterpret_cast<uint64_t*>(sp) = v;
    };

    if (((argc + envc) & 1) == 0) {
        push(0); /* 对齐填充：保证最终 rsp % 16 == 0；置于 auxv 之前（AT_NULL 之后），
                    不可插在 argv/envp/auxv 之间——musl 从 envp 终止 NULL 后一项定位 auxv */
    }
    for (uint64_t i = aux_words; i-- > 0;) {
        push(aux[i]);
    }
    push(0); /* envp NULL */
    for (int i = envc; i-- > 0;) {
        push(envp_addr[i]);
    }
    push(0); /* argv NULL */
    for (int i = argc; i-- > 0;) {
        push(argv_addr[i]);
    }
    push(static_cast<uint64_t>(argc)); /* argc */

    return sp;
}

/* PT_TLS 装配：在 USER_TLS_BASE 处建立 TLS 块 + TCB，返回 FS 基址。 */
uint64_t setup_tls(const uint8_t* image, uint64_t tls_off, uint64_t filesz, uint64_t memsz,
                   uint64_t align) {
    if (image == nullptr || filesz > memsz || tls_off > UINT64_MAX - filesz ||
        (align != 0 && ((align & (align - 1)) != 0)) ||
        (align != 0 && memsz > UINT64_MAX - (align - 1))) {
        return 0;
    }
    if (align == 0) align = 16;
    /* TLS variant II：TCB 紧跟在按 p_align 对齐的 TLS 块之后，
     * 变量位于 FS 的负偏移（TPOFF = 偏移 - tls_size），须与链接器的
     * 假设一致，故此处不得擅自放大 p_align。 */
    uint64_t tls_size = align_up(memsz, align);
    if (tls_size == 0 || tls_size > USER_MMAP_BASE - USER_TLS_BASE - 16) {
        return 0;
    }
    uint64_t block = USER_TLS_BASE;          /* TLS 数据块 */
    uint64_t tcb = block + tls_size;         /* FS 指向 TCB */
    if (tcb > UINT64_MAX - 16) return 0;
    uint64_t rounded_end = align_up(tcb + 16, PAGE);
    if (rounded_end == 0 || rounded_end <= block) return 0;
    uint64_t span = rounded_end - align_down(block, PAGE);
    if (!map_pages(align_down(block, PAGE), span, prot_to_flags(0x3))) {
        return 0;
    }
    uint8_t* dst = reinterpret_cast<uint8_t*>(block);
    memset(dst, 0, memsz);
    const uint8_t* src = image + tls_off;
    memcpy(dst, src, filesz);
    return tcb;
}

} // namespace

/* M10.11：用户栈按需增长上限（Linux 默认 8 MiB 同量级）。 */
constexpr uint64_t USER_STACK_GROW_LIMIT = 8ULL * 1024 * 1024;

/* M10.11：栈按需增长（#PF 处理器调用，近似 Linux 扩展栈语义）：
 *  - 出错地址必须落在 [USER_STACK_TOP - 8 MiB, USER_STACK_TOP)；
 *  - 且不低于 rsp 下方 64 KiB（容 alloca/深递归；更远的按野指针处理，
 *    不静默映射，交回 SIGSEGV 路径）。
 * 初始 64 KiB 栈仍由 build_initial_stack 预映射，超出部分由本函数补。
 * 放在匿名 namespace 之外：uspace.h 以 namespace wenkernel::arch 导出，链接符号必须匹配。 */
bool uspace_stack_grow(uint64_t addr, uint64_t rsp) {
    if (addr >= USER_STACK_TOP || addr < USER_STACK_TOP - USER_STACK_GROW_LIMIT) {
        return false;
    }
    if (addr + 64ULL * 1024 < rsp) { /* addr < rsp - 64 KiB（防回绕写法） */
        return false;
    }
    const uint64_t page = addr & ~static_cast<uint64_t>(PAGE - 1);
    return map_pages(page, PAGE, prot_to_flags(0x3));
}

void uspace_init() {
    s_brk = 0;
    s_brk_start = 0;
    s_mmap_next = USER_MMAP_BASE;
    s_fs_base = 0;
    s_entry = 0;
    s_stack = 0;
    s_exit_code = -1;
    s_entered = false;
}

struct ElfImage {
    uint64_t base;       /* 实际载入基址（ET_DYN=load_base；ET_EXEC=map_base） */
    uint64_t entry;      /* 绝对入口 */
    uint64_t phdr;       /* 绝对 PHDR 虚拟地址 */
    uint64_t phnum;
    uint64_t max_end;
    bool have_tls;
    uint64_t tls_off;
    uint64_t tls_filesz;
    uint64_t tls_memsz;
    uint64_t tls_align;
    char interp[128];    /* PT_INTERP 路径（空串=静态） */
    bool is_native;      /* 命中 WenKernel 原生标记（PT_NOTE name="WenKernel", type=1） */
};

/* WenKernel 原生 ELF 注记的 note 内 type。 */
constexpr uint32_t WN_ELF_NOTE_WENKERNEL = 1;

/* 读取镜像内小端 32 位（freestanding，无 libc 字序假设）。 */
uint32_t elf_read32le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

/* 扫描一段 PT_NOTE，判断是否命中 WenKernel 原生标记
 * （note 名 "WenKernel"、namesz=9、type=WN_ELF_NOTE_WENKERNEL）。入界由调用方预检。 */
bool elf_note_is_native(const uint8_t* image, const Elf64Phdr* ph) {
    uint64_t off = ph->p_offset;
    const uint64_t end = ph->p_offset + ph->p_filesz;
    while (end - off >= 3 * sizeof(uint32_t)) {
        const uint32_t nsz = elf_read32le(image + off);
        const uint32_t dsz = elf_read32le(image + off + 4);
        const uint32_t ntype = elf_read32le(image + off + 8);
        uint64_t pos = off + 3 * sizeof(uint32_t);
        if (nsz > end - pos) {
            return false;
        }
        const bool native = nsz == 9 && ntype == WN_ELF_NOTE_WENKERNEL &&
                            image[pos] == 'W' && image[pos + 1] == 'e' &&
                            image[pos + 2] == 'n' && image[pos + 3] == 'K' &&
                            image[pos + 4] == 'e' && image[pos + 5] == 'r' &&
                            image[pos + 6] == 'n' && image[pos + 7] == 'e' &&
                            image[pos + 8] == 'l';
        pos += nsz;
        pos = (pos + 3) & ~3ULL;
        if (pos > end || dsz > end - pos) {
            return false;
        }
        if (native) {
            return true;
        }
        pos += dsz;
        pos = (pos + 3) & ~3ULL;
        if (pos <= off) {
            return false;
        }
        off = pos;
    }
    return false;
}

/* 映射 ELF 镜像（主程序或 PT_INTERP 动态链接器）到用户地址空间，
 * 输出入口/PHDR 等信息；不触碰 brk/TLS/栈等进程级状态。 */
bool map_elf_image(const uint8_t* image, uint64_t len, uint64_t load_base, ElfImage* out) {
    out->interp[0] = '\0';
    out->is_native = false;
    if (image == nullptr || len < sizeof(Elf64Ehdr)) {
        return false;
    }
    const Elf64Ehdr* eh = reinterpret_cast<const Elf64Ehdr*>(image);
    if (!(eh->e_ident[0] == 0x7F && eh->e_ident[1] == 'E' && eh->e_ident[2] == 'L' &&
          eh->e_ident[3] == 'F')) {
        return false;
    }
    /* Validate all ELF header/program-header arithmetic before the first PHDR dereference. */
    if (out == nullptr || eh->e_ident[4] != 2 /* ELFCLASS64 */ ||
        eh->e_ident[5] != 1 /* ELFDATA2LSB */ || eh->e_ident[6] != 1 ||
        eh->e_version != 1 || eh->e_ehsize < sizeof(Elf64Ehdr) ||
        eh->e_phentsize != sizeof(Elf64Phdr) || eh->e_phnum == 0 || eh->e_phnum > 1024 ||
        eh->e_phoff > len || eh->e_phnum > (len - eh->e_phoff) / sizeof(Elf64Phdr)) {
        return false;
    }
    const bool is_dyn = (eh->e_type == ET_DYN);
    if ((!is_dyn && eh->e_type != ET_EXEC) || eh->e_machine != EM_X86_64_M) {
        return false;
    }
    /* ET_EXEC 通常链接在 0x400000（低于 USER_BASE）。不能简单重定位（代码内含绝对地址），
     * 也不能直接映射到共享的 PML4[0] identity-map 子表（会泄露内核映射）。
     * 做法：保持原始地址加载，但先把 PML4[0] 子树私有化，再映射用户页。 */
    uint64_t map_base;
    bool needs_low_priv = false;
    if (is_dyn) {
        load_base = align_down(load_base, PAGE);
        map_base = load_base;
    } else {
        map_base = 0;
        for (uint16_t i = 0; i < eh->e_phnum; ++i) {
            const Elf64Phdr* ph =
                reinterpret_cast<const Elf64Phdr*>(image + eh->e_phoff + i * eh->e_phentsize);
            if (ph->p_type == PT_LOAD && ph->p_memsz > 0 && ph->p_vaddr < USER_BASE) {
                needs_low_priv = true;
                break;
            }
        }
    }

    if (needs_low_priv) {
        if (!pagetable_privatize_low_user(pagetable_current_root())) {
            return false;
        }
    }

    /* Preflight every program header before mapping anything. */
    bool entry_in_exec_segment = false;
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        const Elf64Phdr* ph = reinterpret_cast<const Elf64Phdr*>(
            image + eh->e_phoff + static_cast<uint64_t>(i) * sizeof(Elf64Phdr));
        if (ph->p_type == PT_LOAD) {
            if (ph->p_filesz > ph->p_memsz || ph->p_offset > len ||
                ph->p_filesz > len - ph->p_offset ||
                ph->p_vaddr > UINT64_MAX - ph->p_memsz) {
                return false;
            }
            const uint64_t seg_start = (is_dyn ? load_base : map_base) + ph->p_vaddr;
            if (seg_start < (is_dyn ? load_base : map_base) ||
                ph->p_memsz > UINT64_MAX - seg_start) {
                return false;
            }
            const uint64_t seg_end = seg_start + ph->p_memsz;
            const uint64_t map_start = align_down(seg_start, PAGE);
            const uint64_t map_end = align_up(seg_end, PAGE);
            if (map_end == 0 || map_end <= map_start ||
                !user_elf_image_range_valid(map_start, map_end - map_start)) {
                return false;
            }
            const uint64_t entry = (is_dyn ? load_base : map_base) + eh->e_entry;
            if ((ph->p_flags & PF_X) && eh->e_entry >= ph->p_vaddr &&
                eh->e_entry - ph->p_vaddr < ph->p_memsz &&
                entry >= seg_start && entry < seg_end) {
                entry_in_exec_segment = true;
            }
        } else if (ph->p_type == PT_INTERP) {
            if (ph->p_filesz < 2 || ph->p_filesz > sizeof(out->interp) ||
                ph->p_offset > len || ph->p_filesz > len - ph->p_offset ||
                image[ph->p_offset + ph->p_filesz - 1] != '\0') {
                return false;
            }
        } else if (ph->p_type == PT_NOTE) {
            if (ph->p_offset > len || ph->p_filesz > len - ph->p_offset) {
                return false;
            }
            if (elf_note_is_native(image, ph)) {
                out->is_native = true;
            }
        } else if (ph->p_type == PT_TLS) {
            if (ph->p_filesz > ph->p_memsz || ph->p_offset > len ||
                ph->p_filesz > len - ph->p_offset ||
                (ph->p_align > 1 && (ph->p_align & (ph->p_align - 1)) != 0)) {
                return false;
            }
        }
    }
    if (!entry_in_exec_segment) {
        return false;
    }

    /* No target page may already be mapped before this ELF transaction starts. */
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        const Elf64Phdr* ph = reinterpret_cast<const Elf64Phdr*>(
            image + eh->e_phoff + static_cast<uint64_t>(i) * sizeof(Elf64Phdr));
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
        const uint64_t start = (is_dyn ? load_base : map_base) + ph->p_vaddr;
        const uint64_t first = align_down(start, PAGE);
        const uint64_t end = align_up(start + ph->p_memsz, PAGE);
        if (end == 0 || end <= first) return false;
        if (needs_low_priv) {
            /* Low identity-map region may be covered by 2MiB huge leaves.
             * Split them so 4KiB user mappings can be installed. */
            const uint64_t huge = PAGE_SIZE_2M;
            for (uint64_t va = align_down(first, huge); va < end; va += huge) {
                if (!pagetable_split_huge_in(pagetable_current_root(), va)) return false;
            }
        }
        for (uint64_t va = first; va < end; va += PAGE) {
            if (pagetable_get(va, nullptr, nullptr)) {
                /* For low ET_EXEC we just split identity huge pages; old mappings
                 * in that range are kernel identity mappings and must be replaced.
                 * For normal user-range loads, any existing mapping is an error. */
                if (!needs_low_priv || va >= USER_BASE) return false;
            }
        }
    }

    /* Used only after the preflight above, so every user leaf in these ranges
     * was absent before this call and can safely be rolled back on allocation failure. */
    auto cleanup_partial = [&]() {
        for (uint16_t i = 0; i < eh->e_phnum; ++i) {
            const Elf64Phdr* ph = reinterpret_cast<const Elf64Phdr*>(
                image + eh->e_phoff + static_cast<uint64_t>(i) * sizeof(Elf64Phdr));
            if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
            const uint64_t start = (is_dyn ? load_base : map_base) + ph->p_vaddr;
            const uint64_t first = align_down(start, PAGE);
            const uint64_t end = align_up(start + ph->p_memsz, PAGE);
            for (uint64_t va = first; end != 0 && va < end; va += PAGE) {
                uint64_t phys = 0, flags = 0;
                if (pagetable_get(va, &phys, &flags) && (flags & PTE_USER)) {
                    pagetable_unmap(va);
                    wenkernel::mm::pmm_release_pages_tag(phys, 0, "us:elf-undo");
                }
            }
        }
    };

    uint64_t max_end = 0;
    uint64_t bias = is_dyn ? load_base : 0; /* ET_EXEC 时由首个 LOAD 算出 */
    bool bias_set = is_dyn;
    uint64_t tls_off = 0, tls_filesz = 0, tls_memsz = 0, tls_align = 16;
    bool have_tls = false;

    const uint8_t* phbase = image + eh->e_phoff;
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        const Elf64Phdr* ph = reinterpret_cast<const Elf64Phdr*>(phbase + i * eh->e_phentsize);
        if (ph->p_type == PT_LOAD && ph->p_memsz > 0) {
            uint64_t pv = map_base + ph->p_vaddr;
            uint64_t poff = ph->p_offset;
            uint64_t page_v = align_down(pv, PAGE);
            uint64_t page_o = align_down(poff, PAGE);
            uint64_t delta = pv - page_v;
            /* p_filesz <= len-p_offset was preflighted; adding the page delta is safe. */
            uint64_t filesz = ph->p_filesz + delta;
            uint64_t memsz = ph->p_memsz + delta;
            if (filesz < ph->p_filesz || memsz < ph->p_memsz ||
                memsz > UINT64_MAX - page_v || filesz > len - page_o) {
                return false;
            }

            uint64_t flags = PTE_USER;
            if (ph->p_flags & PF_W) flags |= PTE_WRITE;
            if (!(ph->p_flags & PF_X)) flags |= PTE_NX;

            if (!bias_set) {
                bias = page_v - page_o;
                bias_set = true;
            }

            for (uint64_t o = 0; o < memsz; o += PAGE) {
                uint64_t va = page_v + o;
                uint64_t phys = wenkernel::mm::pmm_alloc_pages_tag(0, "us:elf-page");
                if (phys == 0) {
                    /* M11.4：PMM 耗尽先换出冷页再重试。 */
                    wenkernel::mm::swap_reclaim(32);
                    phys = wenkernel::mm::pmm_alloc_pages_tag(0, "us:elf-page");
                    if (phys == 0) {
                        cleanup_partial();
                        return false;
                    }
                }
                check_data_page(phys, "elf segment");
                uint8_t* dst = reinterpret_cast<uint8_t*>(direct_map(phys));
                for (int k = 0; k < 512; ++k) {
                    reinterpret_cast<uint64_t*>(dst)[k] = 0;
                }
                if (o < filesz) {
                    uint64_t n = filesz - o;
                    if (n > PAGE) n = PAGE;
                    uint64_t foff = page_o + o;
                    if (foff > len || n > len - foff) {
                        wenkernel::mm::pmm_release_pages_tag(phys, 0, "us:elf-undo");
                        cleanup_partial();
                        return false;
                    }
                    for (uint64_t b = 0; b < n; ++b) {
                        dst[b] = image[foff + b];
                    }
                }
                if (!pagetable_map(va, phys, flags)) {
                    wenkernel::mm::pmm_release_pages_tag(phys, 0, "us:elf-undo");
                    cleanup_partial();
                    return false;
                }
            }
            uint64_t end = pv + ph->p_memsz;
            if (end > max_end) max_end = end;
        } else if (ph->p_type == PT_INTERP) {
            /* The complete, NUL-terminated path was validated in the preflight pass. */
            const uint64_t n = ph->p_filesz - 1;
            for (uint64_t b = 0; b < n; ++b) {
                out->interp[b] = static_cast<char>(image[ph->p_offset + b]);
            }
            out->interp[n] = '\0';
        } else if (ph->p_type == PT_TLS) {
            have_tls = true;
            tls_off = ph->p_offset;
            tls_filesz = ph->p_filesz;
            tls_memsz = ph->p_memsz;
            tls_align = ph->p_align ? ph->p_align : 16;
        }
    }

    if (max_end == 0) {
        return false;
    }

    out->base = is_dyn ? load_base : map_base;
    out->entry = out->base + eh->e_entry;
    out->phdr = bias + eh->e_phoff;
    out->phnum = eh->e_phnum;
    out->max_end = max_end;
    out->have_tls = have_tls;
    out->tls_off = tls_off;
    out->tls_filesz = tls_filesz;
    out->tls_memsz = tls_memsz;
    out->tls_align = tls_align;
    return true;
}

/* 载入内嵌镜像（init.elf / linux.elf）；动态链接（PT_INTERP）仅走 VFS 路径。 */
bool uspace_load_elf(const uint8_t* image, uint64_t len, uint64_t load_base) {
    /* M8.8 修复：bootstrap 加载 = 全新用户地址空间；必须先清空上一个用户程序
     * 残留的映像/栈/TLS 映射，否则 ET_DYN 的"目标页未映射"前置检查与栈区
     * 映射（build_initial_stack）会与残留撞车而失败。execve 路径已有同样清理。 */
    wenkernel::arch::pagetable_clear_user(wenkernel::arch::pagetable_current_root());
    ElfImage m;
    if (!map_elf_image(image, len, load_base, &m)) {
        return false;
    }
    s_brk_start = align_up(m.max_end, PAGE);
    s_brk = s_brk_start;
    if (m.have_tls && m.tls_memsz > 0) {
        uint64_t tcb = setup_tls(image, m.tls_off, m.tls_filesz, m.tls_memsz, m.tls_align);
        if (tcb == 0) {
            return false;
        }
        s_fs_base = tcb;
    }
    uint64_t sp = build_initial_stack(m.entry, m.phdr, m.phnum, 0, g_argv, g_argc, nullptr, 0,
                                      0, 0, 0, 0, false);
    if (sp == 0) {
        return false;
    }
    s_entry = m.entry;
    s_stack = sp;

    serial_write_str("[user] ELF loaded: entry=");
    serial_write_hex(m.entry);
    serial_write_str(" brk=");
    serial_write_hex(s_brk_start);
    serial_write_str(" stack=");
    serial_write_hex(sp);
    serial_write_str(" tls_fs=");
    serial_write_hex(s_fs_base);
    serial_write_str("\r\n");
    return true;
}

bool uspace_enter() {
    if (s_entry == 0 || s_stack == 0) {
        return false;
    }
    /* M8.6：进入用户态前把加载期全局状态灌入任务（此后 brk/mmap/fs 走任务字段）。 */
    wenkernel::sched::Task* t = wenkernel::sched::current();
    if (t) {
        t->is_user = true;
        t->user_brk_start = s_brk_start;
        t->user_brk = s_brk;
        t->user_mmap_next = s_mmap_next;
        t->user_fs_base = s_fs_base;
    }
    s_entered = true;
    /* 默认关闭 usys 逐条追踪/看门狗刷屏；需要定位问题时再手动启用。 */
    (void)wenkernel_usys_trace_enable; /* 保留符号，便于调试时临时打开 */
    serial_write_str("[user] iret to Ring3 (cs=0x23 ss=0x1B) ...\r\n");
    uspace_enter_asm(s_entry, s_stack, s_fs_base);
}

int64_t uspace_brk(uint64_t newbrk) {
    /* M11.4：低水位（空闲 < 5%）时同步换出冷页，把 anon 分配的 OOM
     * 兜底从 map_pages 的失败重试提前到入口（无 swap 时为空操作）。 */
    if (wenkernel::mm::swap_low_memory()) {
        wenkernel::mm::swap_reclaim(16);
    }
    /* M8.6：运行时按任务字段记账（加载期全局仅作后备）。 */
    wenkernel::sched::Task* t = wenkernel::sched::current();
    unsigned long long& brk = (t && t->is_user) ? t->user_brk : s_brk;
    unsigned long long& brk_start = (t && t->is_user) ? t->user_brk_start : s_brk_start;
    if (newbrk == 0) {
        return static_cast<int64_t>(brk);
    }
    if (newbrk < brk_start) {
        newbrk = brk_start;
    }
    if (newbrk >= USER_MMAP_BASE) {
        return static_cast<int64_t>(brk);
    }
    uint64_t old_page = align_up(brk, PAGE);
    uint64_t new_page = align_up(newbrk, PAGE);
    if (new_page > old_page) {
        /* M12.2：memory.max 在映射增长前检查；记账按映射区间长度（偏差已记）。 */
        if (wenkernel_cgroup_mem_check(new_page - old_page) != 0) {
            return static_cast<int64_t>(brk);
        }
        if (!map_pages(old_page, new_page - old_page, PTE_USER | PTE_WRITE)) {
            return static_cast<int64_t>(brk);
        }
        (void)wenkernel_cgroup_mem_charge(new_page - old_page);
    } else if (new_page < old_page) {
        wenkernel_cgroup_mem_uncharge(old_page - new_page);
        for (uint64_t a = new_page; a < old_page; a += PAGE) {
            uint64_t phys = 0, pflags = 0;
            if (pagetable_get(a, &phys, &pflags)) {
                pagetable_unmap(a);
                /* M13.1：brk 缩回的页也可能因 fork 而处于 COW 共享态。 */
                release_user_page(a, phys, pflags, "us:brk-shrink");
            }
        }
    }
    brk = newbrk;
    return static_cast<int64_t>(brk);
}

int64_t uspace_mmap(uint64_t addr, uint64_t len, uint64_t prot, uint64_t flags, uint64_t fd,
                    uint64_t offset) {
    /* M36 诊断开关：默认关闭。整文件映射一次要打几百行 [mmap]，串口日志
     * 会被刷到数 MB，排障时再打开。 */
    constexpr bool kMmapLog = false;
    if (kMmapLog) {
        /* usys trace 只记前三个参数，这里补全 mmap 的真实 prot/flags/fd/offset。 */
        serial_write_str("[mmap] fd=");
        serial_write_hex(fd);
        serial_write_str(" addr=");
        serial_write_hex(addr);
        serial_write_str(" len=");
        serial_write_hex(len);
        serial_write_str(" prot=");
        serial_write_hex(prot);
        serial_write_str(" flags=");
        serial_write_hex(flags);
        serial_write_str(" off=");
        serial_write_hex(offset);
        serial_write_str("\r\n");
    }
    /* M11.4：低水位预回收（同 brk）。 */
    if (wenkernel::mm::swap_low_memory()) {
        wenkernel::mm::swap_reclaim(16);
    }
    if (len == 0) {
        return -EINVAL;
    }
    /* Aligning an attacker-controlled length must not wrap to a small mapping. */
    const uint64_t size = align_up(len, PAGE);
    if (size == 0) {
        return -EINVAL;
    }
    {
        /* M12.2：memory.max 预检（记账在映射成功后进行）。 */
        if (wenkernel_cgroup_mem_check(size) != 0) {
            return -ENOMEM;
        }
    }

    /* M8.6：分配游标按任务记账。 */
    wenkernel::sched::Task* t = wenkernel::sched::current();
    unsigned long long& mmap_next = (t && t->is_user) ? t->user_mmap_next : s_mmap_next;
    uint64_t base = 0;
    const bool fixed = (flags & MAP_FIXED) != 0;
    if (fixed) {
        /* MAP_FIXED is destructive: reject misalignment and validate the whole range first. */
        if ((addr & (PAGE - 1)) != 0) {
            return -EINVAL;
        }
        base = addr;
    } else if (addr != 0) {
        base = align_up(addr, PAGE);
        if (base == 0) {
            return -EINVAL;
        }
    } else {
        base = mmap_next;
    }

    /* Validate before any unmap/free operation. mmap is confined to its reserved region. */
    if (!user_range_valid(base, size, USER_MMAP_LIMIT) ||
        base < USER_MMAP_BASE || base + size > USER_MMAP_LIMIT) {
        return -ENOMEM;
    }

    const bool anon = (flags & MAP_ANONYMOUS) != 0 || static_cast<int64_t>(fd) < 0;
    /* Reject invalid file offsets before MAP_FIXED can modify existing mappings. */
    if (!anon && ((offset & (PAGE - 1)) != 0 || offset > UINT64_MAX - size ||
                  offset + size > static_cast<uint64_t>(INT64_MAX))) {
        return -EINVAL;
    }

    /* Linux 语义（M10 首次 QEMU 实测修复）：musl ldso 的 map_library 先把整个
     * DSO span 用一次 mmap 保留（PROT_NONE），再逐段用 MAP_FIXED 重映到保留
     * 区内——任何「重叠即 -ENOMEM」都会让第一个加载 DSO 的程序（apk：
     * libapk/libssl/libcrypto/libz）必然 ENOMEM（busybox/sh 的 NEEDED 只有
     * ldso 自身，所以不触发）。因此：
     *   MAP_FIXED → 无声替换已存在的用户页（先释放旧页再重建）；
     *   非 FIXED 的 hint 与已有映射重叠 → 放弃 hint 改用游标分配（Linux 亦
     *   如此，地址探测式 mmap 不应报错）。撞内核（非 USER）映射仍拒绝。 */
    if (!fixed && base != mmap_next) {
        bool hint_busy = false;
        for (uint64_t a = base; a < base + size; a += PAGE) {
            uint64_t pflags = 0;
            if (pagetable_get(a, nullptr, &pflags)) {
                hint_busy = true;
                break;
            }
        }
        if (hint_busy) {
            base = mmap_next;
        }
    }
    if (!user_range_valid(base, size, USER_MMAP_LIMIT) ||
        base + size > USER_MMAP_LIMIT) {
        return -ENOMEM;
    }
    if (fixed) {
        for (uint64_t a = base; a < base + size; a += PAGE) {
            uint64_t pflags = 0;
            if (pagetable_get(a, nullptr, &pflags) && !(pflags & PTE_USER)) {
                return -EINVAL; /* 撞内核映射，不能替换 */
            }
        }
        for (uint64_t a = base; a < base + size; a += PAGE) {
            uint64_t old_pa = 0, old_flags = 0;
            if (pagetable_get(a, &old_pa, &old_flags)) {
                pagetable_unmap(a);
                /* M11.2/M13.1：被替换的页可能是 DRM dumb 页、SysV 段页或
                 * 页缓存页，归属由 release_user_page 统一判定。 */
                release_user_page(a, old_pa, old_flags, "us:mmap-repl");
            }
        }
        /* 清除被替换区间上的 DRM 映射记账（映射那份 GEM 引用在此归还）。 */
        wenkernel_drm_munmap_range(base, size);
    }

    if (anon) {
        if (!map_pages(base, size, prot_to_flags(prot))) {
            return -ENOMEM;
        }
    } else {
        /* M15 第十五批：io_uring 的 ring 页共享映射。offset 命中 ring 的三个
         * 区域时由 iouring 模块给出物理页——这些页归 ring 所有，这里只建别名，
         * 叶项打 PTE_SHARED，让 unmap / fork / 换出都不去动它们。 */
        {
            /* 桥的 out_pages 是 unsigned long long*（与 uint64_t 在 x86_64 上
             * 不同类型的等价宽度），出参按桥的类型声明，避免指针类型不匹配。 */
            unsigned long long ring_pages[4] = {0, 0, 0, 0};
            const int ring_r = wenkernel_vfs_iouring_mmap_resolve(
                static_cast<long>(fd), offset, size, ring_pages, 4);
            if (ring_r < 0) {
                return ring_r;
            }
            if (ring_r == 1) {
                const uint64_t pflags = prot_to_flags(prot) | PTE_SHARED;
                for (uint64_t off = 0; off < size; off += PAGE) {
                    if (!pagetable_map(base + off, ring_pages[off / PAGE],
                                       pflags)) {
                        for (uint64_t undo = base; undo < base + off;
                             undo += PAGE) {
                            pagetable_unmap(undo);
                        }
                        return -ENOMEM;
                    }
                }
                if (!(flags & MAP_FIXED)) {
                    mmap_next = base + size;
                }
                return static_cast<int64_t>(base);
            }
        }
        /* M11.2：DRM dumb-buffer 映射。MAP_DUMB 发出的伪 offset 命中时直接
         * 映射 dumb 的 DMA 物理页（所有权归 DRM，不分配/归还 PMM）；
         * 未命中按普通文件映射处理；参数非法返回负 errno。 */
        unsigned long long drm_pa = 0;
        const int drm_r = wenkernel_drm_mmap_resolve(fd, offset, size, base, &drm_pa);
        if (drm_r < 0) {
            return drm_r;
        }
        if (drm_r == 1) {
            /* 映射那份 GEM 引用在 wenkernel_drm_mmap_resolve 成功时已 +1；失败
             * 回滚时由下面的 wenkernel_drm_munmap_range 冲销记账并归还它。 */
            const uint64_t pflags = prot_to_flags(prot);
            for (uint64_t off = 0; off < size; off += PAGE) {
                if (!pagetable_map(base + off, drm_pa + off, pflags)) {
                    for (uint64_t undo = base; undo < base + off; undo += PAGE) {
                        /* 只撤本区间新映射的页；MAP_FIXED 覆盖掉的前映页
                         * 已被替换、不能再动（物理页可能属于别的映射）。 */
                        pagetable_unmap(undo);
                    }
                    wenkernel_drm_munmap_range(base, size);
                    return -ENOMEM;
                }
            }
            if (!(flags & MAP_FIXED)) {
                mmap_next = base + size;
            }
            return static_cast<int64_t>(base);
        }
        /* /dev/fb0 linear framebuffer mapping. PTE_SHARED keeps
         * release_user_page from returning framebuffer MMIO to the PMM. */
        unsigned long long fb_pa = 0;
        const int fb_r = wenkernel_vfs_fb_mmap_resolve(fd, offset, size, &fb_pa);
        if (fb_r < 0) {
            return fb_r;
        }
        if (fb_r == 1) {
            const uint64_t fb_flags = prot_to_flags(prot) | PTE_SHARED;
            for (uint64_t off = 0; off < size; off += PAGE) {
                if (!pagetable_map(base + off, fb_pa + off, fb_flags)) {
                    for (uint64_t undo = base; undo < base + off; undo += PAGE) {
                        pagetable_unmap(undo);
                    }
                    return -ENOMEM;
                }
            }
            if (!(flags & MAP_FIXED)) {
                mmap_next = base + size;
            }
            return static_cast<int64_t>(base);
        }
        /* M13.1：有页缓存的文件映射直接别名缓存页——fd 读写、mmap 与 fsync
         * 从此共享同一份数据，不再逐页拷贝出一份脱钩的私有副本。
         *   MAP_SHARED      → 叶项打 PTE_SHARED（页归缓存；fork 时 clone_user
         *                     原样别名，父子改动彼此可见，脏位由回写线程收割）；
         *   MAP_PRIVATE     → 可写时打 PTE_COW 并去掉 WRITE（写时复制出私有页，
         *                     与 Linux 的私有文件映射语义一致）；
         *   后端没接页缓存（-EOPNOTSUPP，如 tmpfs/devfs）→ 退回下面的逐页拷贝。 */
        const bool shared_map = (flags & 0x1ULL) != 0; /* MAP_SHARED */
        const bool file_write = (prot & 0x2ULL) != 0;
        uint64_t pflags = prot_to_flags(prot);
        if (shared_map) {
            pflags |= PTE_SHARED;
        } else if ((pflags & PTE_WRITE) != 0) {
            pflags = (pflags & ~PTE_WRITE) | PTE_COW;
        }
        bool cached = true;
        const uint64_t total_pages = size / PAGE;
        const uint64_t mmap_t0 = wenkernel::time::timer_ticks();
        const uint64_t mmap_hz = wenkernel::time::timer_frequency();
        for (uint64_t off = 0; off < size; off += PAGE) {
            /* M36 诊断：整文件映射进度（kMmapLog 打开时才输出）。 */
            if (kMmapLog && (off / PAGE) != 0 && (off / PAGE) % 64 == 0) {
                serial_write_str("[mmap] page ");
                serial_write_dec(off / PAGE);
                serial_write_str("/");
                serial_write_dec(total_pages);
                serial_write_str(" t=");
                serial_write_dec(mmap_hz != 0
                                     ? (wenkernel::time::timer_ticks() - mmap_t0) * 1000 / mmap_hz
                                     : 0);
                serial_write_str("ms\r\n");
            }
            unsigned long long pa = 0; /* 桥出参类型，见 wenkernel_vfs_mmap_page */
            const int prc = wenkernel_vfs_mmap_page(static_cast<long>(fd), (offset + off) / PAGE,
                                                shared_map && file_write, &pa);
            if (prc == -WENKERNEL_EOPNOTSUPP) {
                cached = false;
                break;
            }
            if (prc != 0 || pa == 0) {
                for (uint64_t undo = base; undo < base + off; undo += PAGE) {
                    uint64_t old_pa = 0, old_flags = 0;
                    if (pagetable_get(undo, &old_pa, &old_flags) && (old_flags & PTE_USER)) {
                        pagetable_unmap(undo);
                        release_user_page(undo, old_pa, old_flags, "us:mmap-undo");
                    }
                }
                return prc != 0 ? prc : -ENOMEM;
            }
            if (!pagetable_map(base + off, pa, pflags)) {
                wenkernel_pagecache_unmap_page(pa);
                for (uint64_t undo = base; undo < base + off; undo += PAGE) {
                    uint64_t old_pa = 0, old_flags = 0;
                    if (pagetable_get(undo, &old_pa, &old_flags) && (old_flags & PTE_USER)) {
                        pagetable_unmap(undo);
                        release_user_page(undo, old_pa, old_flags, "us:mmap-undo");
                    }
                }
                return -ENOMEM;
            }
        }
        if (cached && kMmapLog) {
            serial_write_str("[mmap] cached pages=");
            serial_write_dec(total_pages);
            serial_write_str(" t=");
            serial_write_dec(mmap_hz != 0
                                 ? (wenkernel::time::timer_ticks() - mmap_t0) * 1000 / mmap_hz
                                 : 0);
            serial_write_str("ms\r\n");
        }
        if (!cached) {
        /* 文件映射：逐页从 fd 读取（短读/文件尾/BSS 保持零页）；
         * 保存并恢复 file.offset——mmap 语义不改动文件位置。 */
        uint64_t saved = wenkernel_vfs_file_getoff(static_cast<long>(fd));
        uint64_t pflags = prot_to_flags(prot);
        for (uint64_t off = 0; off < size; off += PAGE) {
            uint64_t pa = wenkernel::mm::pmm_alloc_pages_tag(0, "us:mmap-page");
            if (pa == 0) {
                /* M11.4：PMM 耗尽先换出冷页再重试。 */
                wenkernel::mm::swap_reclaim(32);
                pa = wenkernel::mm::pmm_alloc_pages_tag(0, "us:mmap-page");
            }
            if (pa == 0) {
                for (uint64_t undo = base; undo < base + off; undo += PAGE) {
                    uint64_t old_pa = 0, old_flags = 0;
                    if (pagetable_get(undo, &old_pa, &old_flags) && (old_flags & PTE_USER)) {
                        pagetable_unmap(undo);
                        wenkernel::mm::pmm_release_pages_tag(old_pa, 0, "us:mmap-repl");
                    }
                }
                wenkernel_vfs_file_setoff(static_cast<long>(fd), saved);
                return -ENOMEM;
            }
            check_data_page(pa, "mmap file page");
            uint8_t* dst = reinterpret_cast<uint8_t*>(direct_map(pa));
            for (int k = 0; k < 512; ++k) {
                reinterpret_cast<uint64_t*>(dst)[k] = 0;
            }
            if (wenkernel_vfs_lseek(static_cast<long>(fd), static_cast<long>(offset + off), 0) >= 0) {
                wenkernel_vfs_read(static_cast<long>(fd), dst, PAGE); /* 短读/EOF 余零 */
            }
            if (!pagetable_map(base + off, pa, pflags | locked_flags())) {
                wenkernel::mm::pmm_release_pages_tag(pa, 0, "us:mmap-undo");
                for (uint64_t undo = base; undo < base + off; undo += PAGE) {
                    uint64_t old_pa = 0, old_flags = 0;
                    if (pagetable_get(undo, &old_pa, &old_flags) && (old_flags & PTE_USER)) {
                        pagetable_unmap(undo);
                        wenkernel::mm::pmm_release_pages_tag(old_pa, 0, "us:mmap-repl");
                    }
                }
                wenkernel_vfs_file_setoff(static_cast<long>(fd), saved);
                return -ENOMEM;
            }
        }
        wenkernel_vfs_file_setoff(static_cast<long>(fd), saved);
        } /* !cached */
    }
    if (!(flags & MAP_FIXED)) {
        mmap_next = base + size;
    }
    {
        (void)wenkernel_cgroup_mem_charge(size);
    }
    return static_cast<int64_t>(base);
}

/* ---- M15：SysV 共享内存段的用户映射（物理页由 IPC 段对象持有） ----
 * 与 uspace_mmap 的匿名/文件路径不同，这里不分配任何页：把段持有的物理页
 * 逐个别名映射进调用进程，叶项打 PTE_SHARED，让 fork/unmap/进程退出/swap
 * 都知道「页不归这个进程所有」。addr 为 0 走任务游标；否则按页对齐使用给定
 * 地址，已被占用返回 -EEXIST（Linux shmat 也不复用已有映射）。 */
extern "C" int64_t wenkernel_uspace_map_shared(uint64_t addr, uint64_t len, uint64_t prot,
                                           const uint64_t* pages, uint64_t npages) {
    const uint64_t size = align_up(len, PAGE);
    if (len == 0 || size == 0 || pages == nullptr || npages != size / PAGE) {
        return -EINVAL;
    }
    if (addr != 0 && (addr & (PAGE - 1)) != 0) {
        return -EINVAL;
    }
    wenkernel::sched::Task* t = wenkernel::sched::current();
    unsigned long long& mmap_next = (t && t->is_user) ? t->user_mmap_next : s_mmap_next;
    const uint64_t base = addr != 0 ? addr : align_up(mmap_next, PAGE);
    if (base == 0 || base < USER_MMAP_BASE || base + size > USER_MMAP_LIMIT ||
        !user_range_valid(base, size, USER_MMAP_LIMIT)) {
        return -ENOMEM;
    }
    for (uint64_t a = base; a < base + size; a += PAGE) {
        if (pagetable_get(a, nullptr, nullptr)) {
            return -EEXIST;
        }
    }
    const uint64_t flags = prot_to_flags(prot) | PTE_SHARED;
    uint64_t off = 0;
    for (; off < size; off += PAGE) {
        const uint64_t pa = pages[off / PAGE];
        if (pa == 0 || !pagetable_map(base + off, pa, flags)) {
            break;
        }
    }
    if (off != size) {
        /* 只撤本调用建立的别名映射；物理页仍归段对象。 */
        for (uint64_t undo = base; undo < base + off; undo += PAGE) {
            pagetable_unmap(undo);
        }
        return -ENOMEM;
    }
    if (addr == 0) {
        mmap_next = base + size;
    }
    (void)wenkernel_cgroup_mem_charge(size);
    return static_cast<int64_t>(base);
}

int64_t uspace_munmap(uint64_t addr, uint64_t len) {

    if (len == 0 || (addr & (PAGE - 1)) != 0) {
        return -EINVAL;
    }
    const uint64_t size = align_up(len, PAGE);
    if (size == 0 || !user_range_valid(addr, size)) {
        return -EINVAL;
    }

    const uint64_t end = addr + size;
    /* Preflight the entire interval so invalid ranges cannot cause partial destruction. */
    for (uint64_t a = addr; a < end; a += PAGE) {
        uint64_t flags = 0;
        if (pagetable_get(a, nullptr, &flags) && !(flags & PTE_USER)) {
            return -EINVAL;
        }
    }
    for (uint64_t a = addr; a < end; a += PAGE) {
        uint64_t phys = 0, flags = 0;
        if (pagetable_get(a, &phys, &flags) && (flags & PTE_USER)) {
            /* M13.1：页归属由 release_user_page 统一判定——页缓存页交还映射
             * 引用（含收割 PTE_DIRTY），共享段/DRM 页不动，私有页按引用计数
             * 归还或减引用（fork 后父子共享的 COW 页不能直接还给 PMM）。 */
            pagetable_unmap(a);
            release_user_page(a, phys, flags, "us:munmap");
        }
    }
    /* 清除该区间上的 DRM 映射记账（内部自行判断是否交叠）。 */
    wenkernel_drm_munmap_range(addr, size);
    wenkernel_cgroup_mem_uncharge(size);
    return 0;
}

/* mremap 的原地扩展：只接受「纯匿名私有」映射。所有旧页必须存在、
 * 带 PTE_USER、非 PTE_SHARED、不归页缓存、无 DRM 记账；新区间必须
 * 整段未映射（原始 PTE 为 0，含 swap 项）。满足这些条件时，新增页
 * 按匿名零页建立，与 Linux 对匿名映射 grow 的语义一致；文件/共享
 * 映射返回 -ENOMEM，让调用方回退 mmap+copy。 */
int64_t uspace_mremap_extend(uint64_t old_addr, uint64_t old_size,
                             uint64_t new_size) {
    if (old_size == 0 || new_size <= old_size ||
        (old_addr & (PAGE - 1)) != 0 ||
        (old_size & (PAGE - 1)) != 0 ||
        (new_size & (PAGE - 1)) != 0) {
        return -EINVAL;
    }
    if (!user_range_valid(old_addr, new_size)) return -ENOMEM;

    const uint64_t old_end = old_addr + old_size;
    const uint64_t new_end = old_addr + new_size;
    uint64_t prot = 0x1; /* PROT_READ */
    bool first = true;
    for (uint64_t a = old_addr; a < old_end; a += PAGE) {
        uint64_t phys = 0;
        uint64_t flags = 0;
        if (!pagetable_get(a, &phys, &flags) || !(flags & PTE_USER)) {
            return -ENOMEM;
        }
        if ((flags & PTE_SHARED) != 0) return -ENOMEM;
        if (phys == 0 || wenkernel_pagecache_owns(phys)) return -ENOMEM;
        if (wenkernel_drm_mapped_page(a) == 1) return -ENOMEM;
        /* COW 页的 WRITE 位被清掉，但原 VMA 仍可写；按 COW 还原可写性。 */
        const bool writable = (flags & (PTE_WRITE | PTE_COW)) != 0;
        const bool executable = (flags & PTE_NX) == 0;
        if (first) {
            if (writable) prot |= 0x2;
            if (executable) prot |= 0x4;
            first = false;
        } else {
            /* 段内权限不一致时不做扩展，避免把只读页变成可写。 */
            if (writable != ((prot & 0x2) != 0)) return -ENOMEM;
            if (executable != ((prot & 0x4) != 0)) return -ENOMEM;
        }
    }
    for (uint64_t a = old_end; a < new_end; a += PAGE) {
        /* 用原始 PTE 判断：pagetable_get 对 swap 项（present=0）返回
         * false，直接覆盖会泄漏 swap 槽位。 */
        if (pagetable_read_pte_in(0, a) != 0) return -ENOMEM;
    }

    const uint64_t delta = new_size - old_size;
    if (wenkernel_cgroup_mem_check(delta) != 0) return -ENOMEM;
    if (!map_pages(old_end, delta, prot_to_flags(prot))) {
        for (uint64_t a = old_end; a < new_end; a += PAGE) {
            uint64_t phys = 0, flags = 0;
            if (pagetable_get(a, &phys, &flags) && (flags & PTE_USER)) {
                pagetable_unmap(a);
                release_user_page(a, phys, flags, "us:mremap-undo");
            }
        }
        return -ENOMEM;
    }
    (void)wenkernel_cgroup_mem_charge(delta);
    return 0;
}

int64_t uspace_mprotect(uint64_t addr, uint64_t len, uint64_t prot) {
    /* Linux x86_64 defines only PROT_READ/WRITE/EXEC in this ABI subset. */
    if ((prot & ~0x7ULL) != 0) {
        return -EINVAL;
    }
    if (len == 0 || len > UINT64_MAX - addr) {
        return -EINVAL;
    }
    const uint64_t raw_end = addr + len;
    const uint64_t base = align_down(addr, PAGE);
    const uint64_t end = align_up(raw_end, PAGE);
    if (end == 0 || end <= base) {
        return -EINVAL;
    }
    if (!user_range_valid(base, end - base)) {
        /* Allow mprotect on low ET_EXEC mappings already present in user space. */
        if (!(base >= 0x0000000000400000ULL && end <= USER_BASE)) {
            return -EINVAL;
        }
    }

    /* Preflight before changing permissions to avoid partial updates. */
    for (uint64_t a = base; a < end; a += PAGE) {
        uint64_t flags = 0;
        uint64_t phys = 0;
        if (pagetable_get(a, &phys, &flags) && (flags & PTE_USER)) continue;
        /* M13.1：换出页的 PTE 是 present=0，pagetable_get 读不到。先按 #PF
         * 的换回路径把它换进来再判权限，否则 mprotect 一个被换出的区间会
         * 误报 -ENOMEM（Linux 里这是合法操作）。 */
        if (wenkernel::mm::swap_try_page_in(a) && pagetable_get(a, &phys, &flags) &&
            (flags & PTE_USER)) {
            continue;
        }
        return -ENOMEM;
    }
    /* M11.2：DRM 映射页由内核以 USER|WRITE 建立。mprotect 把它改成只读会让
     * 用户态写帧缓冲直接 #PF，故一律重按 PROT_READ|WRITE 建立（Linux 的
     * dma-buf/GEM mmap 同样拒绝降权与 PROT_EXEC）。 */
    bool touches_drm = false;
    for (uint64_t a = base; a < end && !touches_drm; a += PAGE) {
        touches_drm = wenkernel_drm_mapped_page(a) == 1;
    }
    const uint64_t prot_mask = touches_drm ? 0x3ULL : 0x7ULL;
    if (touches_drm && (prot & ~prot_mask) != 0) {
        return -EACCES;
    }
    const uint64_t flags = prot_to_flags(touches_drm ? (prot | 0x2ULL) & 0x3ULL
                                                     : prot);
    for (uint64_t a = base; a < end; a += PAGE) {
        /* M15/M13.1：改权限必须保留软件位（PTE_SHARED 决定页归属，PTE_COW
         * 表示这一页仍与别的地址空间共享），并保留硬件 LRU 位，否则一次
         * mprotect 就能让共享段页被当成私有页归还、或让 COW 页变成直接写
         * 共享物理页。COW 页即使要求 PROT_WRITE 也不给 PTE_WRITE——真正的
         * 可写性在下次写故障里由 uspace_cow_fault 复制出来后授予。 */
        uint64_t old_flags = 0;
        if (!pagetable_get(a, nullptr, &old_flags)) {
            return -ENOMEM;
        }
        const uint64_t keep =
            old_flags & (PTE_SHARED | PTE_ACCESSED | PTE_DIRTY | PTE_COW | PTE_LOCKED);
        uint64_t nf = flags | keep;
        /* 栈区域永远私有、不可 COW：若页在栈范围内，忽略 PTE_COW，直接给写权限。
         * 栈范围 = [USER_STACK_TOP - USER_STACK_GROW_LIMIT, USER_STACK_TOP)。 */
        bool in_stack = (a >= USER_STACK_TOP - USER_STACK_GROW_LIMIT) && (a < USER_STACK_TOP);
        if (!in_stack && (keep & PTE_COW) != 0) nf &= ~PTE_WRITE;
        if (!pagetable_set_flags(a, nf)) {
            /* Preflight makes this unexpected; callers must not assume success on failure. */
            return -ENOMEM;
        }
    }
    return 0;
}

bool uspace_set_fs(uint64_t base) {
    /* Reject non-user/canonical bases before WRMSR; a non-canonical FS base can #GP in ring 0. */
    if (base == 0 || base < USER_BASE || base >= USER_MMAP_LIMIT) {
        return false;
    }
    /* M8.6：FS 基址按任务记账（调度切换时灌 MSR）。 */
    wenkernel::sched::Task* t = wenkernel::sched::current();
    if (t) {
        t->user_fs_base = base;
    } else {
        s_fs_base = base;
    }
    write_msr(0xC0000100, base); /* IA32_FS_BASE */
    return true;
}

uint64_t uspace_get_fs() {
    wenkernel::sched::Task* t = wenkernel::sched::current();
    if (t) {
        return t->user_fs_base;
    }
    return s_fs_base;
}

/* 前向声明：execve 需要先于其定义使用（定义在 load_elf_vfs 之前）。 */
bool read_vfs_whole(const char* path, uint64_t* phys_out, unsigned* order_out, uint64_t* size_out);

/* ---- M10.5：脚本（shebang）执行 ---- */

/* Linux binfmt_script 的递归上限（BINPRM_MAX_RECURSION=4）。 */
constexpr int EXEC_SHEBANG_MAX_DEPTH = 4;
constexpr int EXEC_PATH_MAX = 256;
constexpr int EXEC_SCRIPT_ARG_MAX = 128;
/* 每个脚本层最多前置「解释器 + 可选参数」两项，另加脚本路径本身。 */
constexpr int EXEC_ARGV_MAX = MAX_ARGV + 2 * EXEC_SHEBANG_MAX_DEPTH + 2;

/* 解释器路径与可选参数存到静态区：argv 指针在映射完成前必须一直有效。 */
char g_exec_interp[EXEC_SHEBANG_MAX_DEPTH][EXEC_PATH_MAX];
char g_exec_opt[EXEC_SHEBANG_MAX_DEPTH][EXEC_SCRIPT_ARG_MAX];
const char* g_exec_argv[EXEC_ARGV_MAX];

/* M10.21 / M13：execve 的凭证信息。resolve_exec_image 在 ELF 主程序命中时
 * 按映像的 st_mode/属主与 security.capability 快照填这些全局，execve 载入
 * 成功后由调用方交给 security::cap_on_execve 重算。
 * shebang 脚本不参与提权——只在最终 ELF 主程序命中时填（与 Linux 一致）。 */
static unsigned s_exec_file_mode;
static unsigned s_exec_file_uid;
static unsigned s_exec_file_gid;
static unsigned char s_exec_cap_bytes[64];
static uint64_t s_exec_cap_len;

/* 解析映像头部的 "#!" 行。规则按 Linux binfmt_script：
 * - "#!" 之后跳过空格/制表符，取到下一段空白为解释器路径；
 * - 其后的可选参数取到行尾，整段（含内部空格）作为**一个** argv 项传入，
 *   去掉行尾的 '\r' 与空白；不做 shell 分词；
 * - 解释器路径为空或不是 "#!" 开头返回 false。
 * 返回 false 时调用方按 -ENOEXEC 处理（与 Linux 对坏脚本的语义一致）。 */
bool parse_shebang(const uint8_t* img, uint64_t size, char* interp, uint64_t interp_cap,
                   char* arg, uint64_t arg_cap) {
    if (img == nullptr || size < 2 || img[0] != '#' || img[1] != '!') return false;
    if (interp_cap < 2 || arg_cap < 1) return false;
    uint64_t i = 2;
    while (i < size && (img[i] == ' ' || img[i] == '\t')) ++i;
    const uint64_t istart = i;
    while (i < size && img[i] != ' ' && img[i] != '\t' && img[i] != '\n' && img[i] != '\r') ++i;
    uint64_t ilen = i - istart;
    if (ilen == 0) return false;
    if (ilen > interp_cap - 1) ilen = static_cast<uint64_t>(interp_cap - 1);
    for (uint64_t k = 0; k < ilen; ++k) interp[k] = static_cast<char>(img[istart + k]);
    interp[ilen] = '\0';
    while (i < size && (img[i] == ' ' || img[i] == '\t')) ++i;
    const uint64_t astart = i;
    while (i < size && img[i] != '\n') ++i;
    uint64_t alen = i - astart;
    while (alen > 0) {
        const char c = static_cast<char>(img[astart + alen - 1]);
        if (c != '\r' && c != ' ' && c != '\t') break;
        --alen;
    }
    if (alen > arg_cap - 1) alen = static_cast<uint64_t>(arg_cap - 1);
    for (uint64_t k = 0; k < alen; ++k) arg[k] = static_cast<char>(img[astart + k]);
    arg[alen] = '\0';
    return true;
}

/* 读取 path 并把 shebang 链解析到最终 ELF 映像（最多 4 层）。
 *
 * argv 采用 Linux execve 语义：每解析一层脚本，把 [解释器, 可选参数, 脚本路径]
 * 前置到 argv，原 argv[0] 被丢弃；因此在脚本里看到的是
 *   argv[0]=解释器, argv[1]=脚本路径, argv[2..]=原 argv[1..]。
 * 解释器路径是相对路径时按调用任务 cwd 解析（Linux 同样走 open_exec 的
 * 相对路径语义）。
 *
 * 成功返回 0，phys/order/size 为最终 ELF 的内核连续缓冲区（调用方负责
 * pmm_release_pages），argv_out/argc_out 为最终应装入初始栈的 argv，
 * image_path_out 为真正被执行的 ELF 路径（脚本时是解释器，供 /proc/self/exe）。
 * 失败返回负 errno，且不触碰调用方地址空间、不泄漏缓冲区。
 *
 * 已知语义偏差：非 ELF 且无 "#!" 时返回 -ENOEXEC（Linux 同），但读取失败一律
 * 归一为 -ENOENT（不区分 -EACCES/-EISDIR）；本实现按文件大小无上限地读入整个
 * 文件；解释器路径上限 255B（Linux 为 256B 缓冲）；参数整段上限 127B。 */
int64_t resolve_exec_image(const char* path, const char* const* argv, int argc,
                           uint64_t* phys_out, unsigned* order_out, uint64_t* size_out,
                           const char* const** argv_out, int* argc_out,
                           const char** image_path_out) {
    if (path == nullptr || phys_out == nullptr || order_out == nullptr || size_out == nullptr ||
        argv_out == nullptr || argc_out == nullptr) {
        return -EINVAL;
    }
    int largc = 0;
    if (argv != nullptr && argc > 0) {
        largc = (argc <= MAX_ARGV) ? argc : MAX_ARGV;
        for (int i = 0; i < largc; ++i) g_exec_argv[i] = argv[i];
    }
    const char* cur = path;
    bool rewritten = false;
    for (int depth = 0;; ++depth) {
        uint64_t phys = 0;
        unsigned order = 0;
        uint64_t size = 0;
        if (!read_vfs_whole(cur, &phys, &order, &size)) return -ENOENT;
        const uint8_t* kva = reinterpret_cast<const uint8_t*>(direct_map(phys));
        const bool is_elf = size >= 4 && kva[0] == 0x7f && kva[1] == 'E' &&
                            kva[2] == 'L' && kva[3] == 'F';
        if (is_elf) {
            *phys_out = phys;
            *order_out = order;
            *size_out = size;
            *argv_out = rewritten ? static_cast<const char* const*>(g_exec_argv) : argv;
            *argc_out = rewritten ? largc : argc;
            if (image_path_out != nullptr) *image_path_out = cur;
            /* M13：ELF 主程序命中时快照凭证——权限位、属主与 file caps
             * （security.capability）。-stat 失败视为无位（不阻断执行）。 */
            s_exec_file_mode = 0;
            s_exec_file_uid = 0;
            s_exec_file_gid = 0;
            s_exec_cap_len = 0;
            (void)wenkernel_vfs_exec_creds(cur, &s_exec_file_mode, &s_exec_file_uid,
                                       &s_exec_file_gid, s_exec_cap_bytes,
                                       sizeof(s_exec_cap_bytes), &s_exec_cap_len);
            return 0;
        }
        char ipath[EXEC_PATH_MAX];
        char iopt[EXEC_SCRIPT_ARG_MAX];
        if (depth >= EXEC_SHEBANG_MAX_DEPTH) {
            wenkernel::mm::pmm_release_pages_tag(phys, order, "us:file-buf-rel");
            return -ELOOP;
        }
        if (!parse_shebang(kva, size, ipath, sizeof(ipath), iopt, sizeof(iopt))) {
            wenkernel::mm::pmm_release_pages_tag(phys, order, "us:file-buf-rel");
            return -ENOEXEC;
        }
        /* 复制解释器串到静态区（g_exec_argv 一直引用到映射完成）。 */
        int n = 0;
        while (n < EXEC_PATH_MAX - 1 && ipath[n] != '\0') {
            g_exec_interp[depth][n] = ipath[n];
            ++n;
        }
        g_exec_interp[depth][n] = '\0';
        n = 0;
        while (n < EXEC_SCRIPT_ARG_MAX - 1 && iopt[n] != '\0') {
            g_exec_opt[depth][n] = iopt[n];
            ++n;
        }
        g_exec_opt[depth][n] = '\0';
        const bool has_opt = g_exec_opt[depth][0] != '\0';
        const int npre = has_opt ? 2 : 1;
        const int tail = (largc > 0) ? largc - 1 : 0;
        const int total = npre + 1 + tail;
        if (total > MAX_ARGV) {
            wenkernel::mm::pmm_release_pages_tag(phys, order, "us:file-buf-rel");
            return -E2BIG;
        }
        /* 尾部原样右移（逆序搬移避免覆盖），再填 [解释器, 参数?, 脚本路径]。 */
        for (int i = tail; i > 0; --i) g_exec_argv[npre + i] = g_exec_argv[i];
        g_exec_argv[0] = g_exec_interp[depth];
        if (has_opt) g_exec_argv[1] = g_exec_opt[depth];
        g_exec_argv[npre] = cur;
        largc = total;
        rewritten = true;
        wenkernel::mm::pmm_release_pages_tag(phys, order, "us:file-buf-rel");
        cur = g_exec_interp[depth];
    }
}

/* 供 kmain 调用的解析器自测（不需要 rootfs/用户态）。返回 0 表示全部通过。 */
int shebang_selftest_cases() {
    struct Case {
        const char* text;
        const char* want_interp;
        const char* want_arg;
        bool want_ok;
    };
    static const Case cases[] = {
        {"#!/bin/sh\n", "/bin/sh", "", true},
        {"#! /bin/sh\n", "/bin/sh", "", true},
        {"#!/bin/sh -e\n", "/bin/sh", "-e", true},
        {"#!/bin/sh -e -x \r\n", "/bin/sh", "-e -x", true},
        {"#!\t/bin/busybox\tsh\t-e\n", "/bin/busybox", "sh\t-e", true},
        {"#!   \n", "", "", false},
        {"#!\n", "", "", false},
        {"plain text\n", "", "", false},
        {"#!/bin/sh", "/bin/sh", "", true},
    };
    int fails = 0;
    for (const Case& c : cases) {
        uint64_t size = 0;
        while (c.text[size] != '\0') ++size;
        char interp[EXEC_PATH_MAX];
        char arg[EXEC_SCRIPT_ARG_MAX];
        interp[0] = '\0';
        arg[0] = '\0';
        const bool ok = parse_shebang(reinterpret_cast<const uint8_t*>(c.text), size,
                                      interp, sizeof(interp), arg, sizeof(arg));
        bool match = (ok == c.want_ok);
        if (ok) {
            int i = 0;
            while (interp[i] != '\0' && c.want_interp[i] != '\0' && interp[i] == c.want_interp[i]) ++i;
            if (interp[i] != c.want_interp[i]) match = false;
            int k = 0;
            while (arg[k] != '\0' && c.want_arg[k] != '\0' && arg[k] == c.want_arg[k]) ++k;
            if (arg[k] != c.want_arg[k]) match = false;
        }
        if (!match) ++fails;
    }
    return fails;
}

/* M8.6：execve —— 用 path 的 ELF 映像替换当前进程（保持 pid 与 fd 表）。
 * frame10 为当前 syscall 帧：rax,rdi,rsi,rdx,r10,r8,r9,rcx(rip),r11(rflags),rsp。
 * 成功返回 0（帧已改为新 entry/新栈）；失败返回负 errno（映像未动）。
 * 注意：清空用户映射后的失败将直接终止进程（user_exit(-8)）。 */
int64_t uspace_execve_impl(const char* kernel_path, const char* const* argv,
                           const char* const* envp, unsigned long long* frame10) {
    wenkernel::sched::Task* t = wenkernel::sched::current();
    if (!t || !kernel_path || !frame10) return -EINVAL;
    /* kernel_path 已是内核内 NUL 结尾路径（<=255B），无需再拷贝。 */
    /* 1) 把 argv/envp 拷到内核缓冲（清映射后无法再读用户内存）。
     * 单串上限 EXEC_STR_MAX，总预算 EXEC_STR_BUDGET；超限按 Linux 语义
     * 返回 -E2BIG，而不是静默截断/丢弃。 */
    static char argbuf[MAX_ARGV][EXEC_STR_MAX];
    const char* kargv[MAX_ARGV + 1];
    int kargc = 0;
    uint64_t str_total = 0;
    if (argv != nullptr) {
        const uint64_t argv_base = reinterpret_cast<uint64_t>(argv);
        for (;;) {
            if (kargc >= MAX_ARGV) return -E2BIG;
            if (argv_base > UINT64_MAX - static_cast<uint64_t>(kargc) * sizeof(const char*) ||
                !user_readable_range(argv_base + static_cast<uint64_t>(kargc) * sizeof(const char*),
                                     sizeof(const char*))) return -EINVAL;
            const uint64_t slot = argv_base + static_cast<uint64_t>(kargc) * sizeof(const char*);
            const char* s = nullptr;
            /* The preflight can race with munmap/mprotect; copy the pointer
             * through the fault-recoverable helper instead of dereferencing it. */
            if (wenkernel_copy_from_user_asm(&s, reinterpret_cast<const void*>(slot),
                                         sizeof(s)) != 0) return -EINVAL;
            if (s == nullptr) break;
            bool too_long = false;
            if (!copy_user_string_checked(s, argbuf[kargc], sizeof(argbuf[kargc]), &too_long)) {
                return too_long ? -E2BIG : -EINVAL;
            }
            uint64_t slen = 0;
            while (argbuf[kargc][slen] != '\0') ++slen;
            str_total += slen + 1;
            if (str_total > EXEC_STR_BUDGET) return -E2BIG;
            kargv[kargc] = argbuf[kargc];
            ++kargc;
        }
    }
    if (kargc == 0) {
        argbuf[0][0] = '\0';
        kargv[0] = argbuf[0];
        kargc = 1;
    }
    kargv[kargc] = nullptr;
    static char envbuf[MAX_ENVP][EXEC_STR_MAX];
    const char* kenvp[MAX_ENVP + 1];
    int kenvc = 0;
    if (envp != nullptr) {
        const uint64_t envp_base = reinterpret_cast<uint64_t>(envp);
        for (;;) {
            if (kenvc >= MAX_ENVP) return -E2BIG;
            if (envp_base > UINT64_MAX - static_cast<uint64_t>(kenvc) * sizeof(const char*) ||
                !user_readable_range(envp_base + static_cast<uint64_t>(kenvc) * sizeof(const char*),
                                     sizeof(const char*))) return -EINVAL;
            const uint64_t slot = envp_base + static_cast<uint64_t>(kenvc) * sizeof(const char*);
            const char* s = nullptr;
            /* Use the same recoverable copy path for envp pointer slots. */
            if (wenkernel_copy_from_user_asm(&s, reinterpret_cast<const void*>(slot),
                                         sizeof(s)) != 0) return -EINVAL;
            if (s == nullptr) break;
            bool too_long = false;
            if (!copy_user_string_checked(s, envbuf[kenvc], sizeof(envbuf[kenvc]), &too_long)) {
                return too_long ? -E2BIG : -EINVAL;
            }
            uint64_t slen = 0;
            while (envbuf[kenvc][slen] != '\0') ++slen;
            str_total += slen + 1;
            if (str_total > EXEC_STR_BUDGET) return -E2BIG;
            kenvp[kenvc] = envbuf[kenvc];
            ++kenvc;
        }
    }
    kenvp[kenvc] = nullptr;
    /* 2) 读入新映像并解析 shebang 链（旧地址空间仍可用；失败不动映像、
     *    不丢缓冲区）。非 ELF 且无 "#!" 时按 Linux 语义返回 -ENOEXEC。 */
    uint64_t phys = 0;
    unsigned order = 0;
    uint64_t size = 0;
    const char* const* eargv = kargv;
    int eargc = kargc;
    const char* image_path = kernel_path;
    const int64_t erc = resolve_exec_image(kernel_path, kargv, kargc, &phys, &order, &size,
                                           &eargv, &eargc, &image_path);
    if (erc != 0) return erc;
    /* 3) 清空旧用户映射（保留内核部分）。 */
    wenkernel::arch::pagetable_clear_user(wenkernel::arch::pagetable_current_root());
    /* 4) 映射新映像。 */
    const uint8_t* kva = reinterpret_cast<const uint8_t*>(direct_map(phys));
    ElfImage m;
    if (!map_elf_image(kva, size, USER_ELF_BASE, &m)) {
        wenkernel::mm::pmm_release_pages_tag(phys, order, "us:exec-buf-rel");
        user_exit(-8);
    }
    uint64_t entry = m.entry;
    uint64_t at_base = 0;
    if (m.interp[0] != '\0') {
        uint64_t iphys = 0;
        unsigned iorder = 0;
        uint64_t isize = 0;
        if (!read_vfs_whole(m.interp, &iphys, &iorder, &isize)) {
            wenkernel::mm::pmm_release_pages_tag(phys, order, "us:exec-buf-rel");
            user_exit(-8);
        }
        const uint8_t* ikva = reinterpret_cast<const uint8_t*>(direct_map(iphys));
        ElfImage im;
        if (!map_elf_image(ikva, isize, USER_INTERP_BASE, &im)) {
            wenkernel::mm::pmm_release_pages_tag(iphys, iorder, "us:ldso-buf-rel");
            wenkernel::mm::pmm_release_pages_tag(phys, order, "us:exec-buf-rel");
            user_exit(-8);
        }
        wenkernel::mm::pmm_release_pages_tag(iphys, iorder, "us:ldso-buf-rel");
        entry = im.entry;
        at_base = im.base;
    }
    uint64_t fs = 0;
    if (m.have_tls && m.tls_memsz > 0) {
        uint64_t tcb = setup_tls(kva, m.tls_off, m.tls_filesz, m.tls_memsz, m.tls_align);
        if (tcb == 0) {
            wenkernel::mm::pmm_release_pages_tag(phys, order, "us:exec-buf-rel");
            user_exit(-8);
        }
        fs = tcb;
    }
    wenkernel::mm::pmm_release_pages_tag(phys, order, "us:exec-buf-rel");
    /* 5) 构建新初始栈。AT_ENTRY 必须是主程序入口（m.entry）：musl ldso 完成
     * 全部加载/重定位后按 auxv 的 AT_ENTRY 跳转。M10.5 修复：此前这里传的是
     * entry（PT_INTERP 的入口），ldso 跳回自己的入口把 _dlstart_c 重跑第二遍，
     * 第二遍 RELR 循环 *addr += base 写入已被 __dls3 挂链重定位（reloc_all）
     * 后 RELRO mprotect 成只读的 ldso .data.rel.ro -> SIGSEGV。
     * bootstrap 路径（uspace_load_elf_vfs 1484 行）一直传 m.entry，故同二进制 PASS。
     * entry（ldso 入口）仅用于下方 frame10[7] 的内核 iret。 */
    /* 先算出 exec 之后的凭证，供 auxv 的 AT_UID/AT_EUID/AT_SECURE 使用。
     * 真正的 creds 提交仍在下方 cap_on_execve，这里只做同口径的预计算。 */
    uint32_t new_euid = t->euid;
    uint32_t new_egid = t->egid;
    bool secure = false;
    {
        security::FileCaps fc0;
        fc0.present = false;
        fc0.permitted = 0;
        fc0.inheritable = 0;
        fc0.effective = false;
        fc0.rootid = 0;
        fc0.rootid_ok = true;
        if (s_exec_cap_len > 0) {
            (void)security::parse_file_caps(s_exec_cap_bytes, s_exec_cap_len, &fc0);
        }
        const bool setuid = (s_exec_file_mode & 04000u) != 0 &&
                            s_exec_file_uid != t->uid && !t->no_new_privs;
        const bool setgid = (s_exec_file_mode & 02000u) != 0 &&
                            s_exec_file_gid != t->gid && !t->no_new_privs;
        if (setuid) new_euid = s_exec_file_uid;
        if (setgid) new_egid = s_exec_file_gid;
        secure = setuid || setgid || (fc0.present && fc0.effective);
    }
    uint64_t sp = build_initial_stack(m.entry, m.phdr, m.phnum, at_base, eargv, eargc, kenvp, kenvc,
                                      t->uid, new_euid, t->gid, new_egid, secure);
    if (sp == 0) user_exit(-8);
    /* 6) 改写返回帧。 */
    frame10[7] = entry; /* 用户 RIP */
    frame10[9] = sp;    /* 用户 RSP */
    frame10[0] = 0;     /* rax=0 */
    /* 7) 任务状态重置（fd 表保留）；M8.8：被捕获信号复位为默认处置。 */
    t->user_brk_start = align_up(m.max_end, PAGE);
    t->user_brk = t->user_brk_start;
    t->user_mmap_next = USER_MMAP_BASE;
    t->user_fs_base = fs;
    write_msr(0xC0000100, fs);
    wenkernel::sched::signal_execve_reset(t);
    /* M9.3：新程序从 ABI 默认 FPU 环境开始（不继承旧进程的 x87/MXCSR）。 */
    wenkernel::arch::fpu::reset_live();
    /* M10.3：记录本次映像的绝对路径，供 /proc/self/exe 的 readlink 使用。
     * 存的是主程序，不是 PT_INTERP（ld-musl 自身）。M10.5：脚本执行时
     * image_path 是真正被执行的解释器（Linux 的 /proc/self/exe 同样指向
     * 解释器，而不是脚本）。规范化失败（超长）时退回原样字符串，仍比留空可用。 */
    char exe_abs[256];
    if (wenkernel_vfs_normalize(image_path, exe_abs, sizeof(exe_abs)) != 0) {
        for (int i = 0; i < 255; ++i) {
            exe_abs[i] = image_path[i];
            if (!image_path[i]) break;
        }
        exe_abs[255] = 0;
    }
    wenkernel::sched::wenkernel_task_set_exe(exe_abs);
    /* M10.18：记录 argv 供 /proc/<pid>/cmdline 回放（NUL 分隔 blob）。 */
    wenkernel::sched::wenkernel_task_set_argv(eargv, eargc);
    /* M13：按映像的 setuid/setgid 位与 file capabilities 重算凭证。
     * 真实 uid/gid 不变，只换 euid/egid/fsuid/fsgid 与五组能力集；
     * no_new_privs 置位时 setuid 位与 file caps 都被忽略（Linux 语义）。 */
    {
        security::FileCaps fc;
        fc.present = false;
        fc.permitted = 0;
        fc.inheritable = 0;
        fc.effective = false;
        fc.rootid = 0;
        fc.rootid_ok = true;
        if (s_exec_cap_len > 0) {
            (void)security::parse_file_caps(s_exec_cap_bytes, s_exec_cap_len, &fc);
        }
        security::cap_on_execve(t, (s_exec_file_mode & 04000u) != 0, s_exec_file_uid,
                                (s_exec_file_mode & 02000u) != 0, s_exec_file_gid, &fc);
    }
    /* Linux execve 语义：关闭带 FD_CLOEXEC 的 fd（成功 exec 后保留其余 fd）。 */
    (void)wenkernel_vfs_close_cloexec();
    return 0;
}

int64_t uspace_execve(const char* path, const char* const* argv,
                      const char* const* envp, unsigned long long* frame10) {
    if (!path || !frame10) return -EINVAL;
    /* Validate/copy path before VFS code follows the user pointer. */
    char kernel_path[256];
    if (!copy_user_string(path, kernel_path, sizeof(kernel_path))) return -EINVAL;
    return uspace_execve_impl(kernel_path, argv, envp, frame10);
}

/* M10.23：execveat(322) 的内核路径形态（见 uspace.h 注释）。 */
int64_t uspace_execve_kpath(const char* kernel_path, const char* const* argv,
                            const char* const* envp, unsigned long long* frame10) {
    if (!kernel_path || !frame10) return -EINVAL;
    size_t n = 0;
    while (n < 256 && kernel_path[n] != '\0') ++n;
    if (n >= 256 || kernel_path[n] != '\0') return -EINVAL;
    return uspace_execve_impl(kernel_path, argv, envp, frame10);
}

/* 待载入程序（由 bootstrap 设置，任务入口读取）。 */
const uint8_t* g_img = nullptr;
uint64_t g_img_len = 0;
uint64_t g_load_base = 0;
const char* g_img_name = "";

/* 需容纳 bytes 字节的 buddy 阶数（上限 WENKERNEL_PMM_MAX_ORDER）。 */
unsigned order_for_bytes(uint64_t bytes) {
    unsigned order = 0;
    while (order < WENKERNEL_PMM_MAX_ORDER && (WENKERNEL_PAGE_SIZE << order) < bytes) {
        ++order;
    }
    return order;
}

/* 读取 VFS 整文件到内核连续缓冲区；返回 direct_map 可用的物理页。 */
bool read_vfs_whole(const char* path, uint64_t* phys_out, unsigned* order_out, uint64_t* size_out) {
    long fd = wenkernel_vfs_open(path, 0 /* O_RDONLY */, 0);
    if (fd < 0) {
        /* -ENOENT 不打印：execvp 靠"逐个 PATH 目录试"工作，busybox init 跑
         * inittab 的 `echo`、mount 找 `mount.tmpfs` 助手时每次都会先撞上
         * 两三个不存在的候选路径。把 ENOENT 也当错误打出来，日志里全是
         * 假失败（`/sbin/echo FAILED`、`/sbin/mount.tmpfs FAILED`），真正
         * 的 EACCES/EIO/ENOEXEC 反而被淹掉。 */
        if (fd != -2 /* -ENOENT */) {
            serial_write_str("[user] open ");
            serial_write_str(path);
            serial_puts_line(" FAILED (VFS)");
        }
        return false;
    }
    wenkernel_vfs_attr attr = {};
    if (wenkernel_vfs_fstat(fd, &attr) != 0) {
        serial_puts_line("[user] fstat FAILED");
        wenkernel_vfs_close(fd);
        return false;
    }
    uint64_t size = attr.size;
    unsigned order = order_for_bytes(size);
    uint64_t phys = wenkernel::mm::pmm_alloc_pages_tag(order, "us:file-buf");
    if (phys == 0 || size == 0 || size > (WENKERNEL_PAGE_SIZE << order)) {
        serial_puts_line("[user] no kernel buffer");
        if (phys != 0) {
            wenkernel::mm::pmm_release_pages_tag(phys, order, "us:file-buf-rel");
        }
        wenkernel_vfs_close(fd);
        return false;
    }
    uint8_t* kva = reinterpret_cast<uint8_t*>(direct_map(phys));
    check_data_page(phys, "vfs read buffer");
    long r = wenkernel_vfs_read(fd, kva, size);
    wenkernel_vfs_close(fd);
    if (r < 0 || static_cast<uint64_t>(r) != size) {
        serial_puts_line("[user] vfs read FAILED");
        wenkernel::mm::pmm_release_pages_tag(phys, order, "us:file-buf-rel");
        return false;
    }
    *phys_out = phys;
    *order_out = order;
    *size_out = size;
    return true;
}

/* 从 VFS 读取整个 ELF 文件到内核连续缓冲区并载入；
 * 含 PT_INTERP 时先映射主程序，再加载动态链接器并以其入口启动（AT_BASE=链接器基址）。 */
bool uspace_load_elf_vfs(const char* path) {
    uint64_t phys = 0;
    unsigned order = 0;
    uint64_t size = 0;
    const char* const* eargv = g_argv;
    int eargc = g_argc;
    const char* image_path = path;
    const int64_t erc = resolve_exec_image(path, g_argv, g_argc, &phys, &order, &size,
                                           &eargv, &eargc, &image_path);
    if (erc != 0) {
        serial_write_str("[user] exec image ");
        serial_write_str(path);
        serial_write_str(" -> -");
        serial_write_dec(static_cast<unsigned long long>(-erc));
        serial_write_str("\r\n");
        return false;
    }
    if (eargv != g_argv) {
        serial_write_str("[user] shebang -> ");
        serial_write_str(image_path);
        serial_write_str(" argv[0]=");
        serial_write_str(eargc > 0 ? eargv[0] : "(none)");
        serial_write_str("\r\n");
    }

    const uint8_t* kva = reinterpret_cast<const uint8_t*>(direct_map(phys));
    /* M8.8 修复：bootstrap 加载 = 全新用户地址空间；清空上一个用户程序残留映射，
     * 否则 ET_DYN 的"目标页未映射"前置检查与栈区映射会撞车（与嵌入式路径同理）。 */
    wenkernel::arch::pagetable_clear_user(wenkernel::arch::pagetable_current_root());
    ElfImage m;
    if (!map_elf_image(kva, size, g_load_base, &m)) {
        wenkernel::mm::pmm_release_pages_tag(phys, order, "us:file-buf-rel");
        return false;
    }
    s_brk_start = align_up(m.max_end, PAGE);
    s_brk = s_brk_start;
    if (m.have_tls && m.tls_memsz > 0) {
        uint64_t tcb = setup_tls(kva, m.tls_off, m.tls_filesz, m.tls_memsz, m.tls_align);
        if (tcb == 0) {
            wenkernel::mm::pmm_release_pages_tag(phys, order, "us:file-buf-rel");
            return false;
        }
        s_fs_base = tcb;
    }
    wenkernel::mm::pmm_release_pages_tag(phys, order, "us:file-buf-rel");

    uint64_t at_base = 0;
    uint64_t entry = m.entry;
    if (m.interp[0] != '\0') {
        serial_write_str("[user] PT_INTERP: ");
        serial_write_str(m.interp);
        serial_write_str("\r\n");
        uint64_t iphys = 0;
        unsigned iorder = 0;
        uint64_t isize = 0;
        if (!read_vfs_whole(m.interp, &iphys, &iorder, &isize)) {
            return false;
        }
        const uint8_t* ikva = reinterpret_cast<const uint8_t*>(direct_map(iphys));
        ElfImage im;
        bool ok = map_elf_image(ikva, isize, USER_INTERP_BASE, &im);
        wenkernel::mm::pmm_release_pages_tag(iphys, iorder, "us:ldso-buf-rel");
        if (!ok) {
            return false;
        }
        at_base = im.base;
        entry = im.entry;
    }

    uint64_t sp = build_initial_stack(m.entry, m.phdr, m.phnum, at_base, eargv, eargc, nullptr, 0,
                                      0, 0, 0, 0, false);
    if (sp == 0) {
        return false;
    }
    s_entry = entry;
    s_stack = sp;
    /* M10.18：bootstrap 路径同样记录 exe 与 argv（此前只有 execve 路径记录，
     * 导致 /proc/1/exe 为空）。规范化失败时退回原样字符串。 */
    {
        char exe_abs[256];
        if (wenkernel_vfs_normalize(image_path, exe_abs, sizeof(exe_abs)) != 0) {
            for (int i = 0; i < 255; ++i) {
                exe_abs[i] = image_path[i];
                if (!image_path[i]) break;
            }
            exe_abs[255] = 0;
        }
        wenkernel::sched::wenkernel_task_set_exe(exe_abs);
        wenkernel::sched::wenkernel_task_set_argv(eargv, eargc);
        /* M13：bootstrap 路径同接 setuid/setgid 位与 file caps（init 映像
         * uid 通常为 0，结果不变；保持两条 exec 路径行为一致）。
         * 这里不经过 resolve_exec_image，凭证快照要就地取。 */
        unsigned bmode = 0;
        unsigned buid = 0;
        unsigned bgid = 0;
        unsigned char bcap[64];
        uint64_t bcap_len = 0;
        (void)wenkernel_vfs_exec_creds(image_path, &bmode, &buid, &bgid, bcap, sizeof(bcap),
                                   &bcap_len);
        security::FileCaps fc;
        fc.present = false;
        fc.permitted = 0;
        fc.inheritable = 0;
        fc.effective = false;
        fc.rootid = 0;
        fc.rootid_ok = true;
        if (bcap_len > 0) (void)security::parse_file_caps(bcap, bcap_len, &fc);
        wenkernel::sched::Task* bt = wenkernel::sched::current();
        if (bt != nullptr) {
            security::cap_on_execve(bt, (bmode & 04000u) != 0, buid, (bmode & 02000u) != 0, bgid,
                                    &fc);
        }
    }

    serial_write_str("[user] ELF loaded: entry=");
    serial_write_hex(entry);
    serial_write_str(" brk=");
    serial_write_hex(s_brk_start);
    serial_write_str(" stack=");
    serial_write_hex(sp);
    serial_write_str(" tls_fs=");
    serial_write_hex(s_fs_base);
    serial_write_str(" at_base=");
    serial_write_hex(at_base);
    serial_write_str("\r\n");
    serial_write_str("[user] ELF identity: ");
    serial_write_str(m.is_native
                         ? "WenKernel native (PT_NOTE \"WenKernel\", type 1)"
                         : "generic Linux-format ELF");
    serial_write_str("\r\n");
    return true;
}

/* 内核线程入口：载入并进入用户态。 */
extern "C" void user_task_entry(void*) {
    serial_write_str("[user] loading ");
    serial_write_str(g_prog_path != nullptr ? "exec " : "embedded ");
    serial_write_str(g_prog_path != nullptr ? g_prog_path : g_img_name);
    serial_puts_line(" ...");
    bool ok = (g_prog_path != nullptr) ? uspace_load_elf_vfs(g_prog_path)
                                       : uspace_load_elf(g_img, g_img_len, g_load_base);
    if (!ok) {
        serial_puts_line("[user] ELF load FAILED");
        user_exit(-1);
    }
    uspace_enter();
    user_exit(-2);
}

bool user_bootstrap() {
    g_img = _binary_init_elf_start;
    g_img_len = static_cast<uint64_t>(_binary_init_elf_end - _binary_init_elf_start);
    g_load_base = 0;
    g_img_name = "init.elf (native, ET_EXEC)";
    g_prog_path = nullptr;
    g_argv = nullptr;
    g_argc = 0;
    wenkernel::sched::Task* t =
        wenkernel::sched::task_create_kernel(user_task_entry, nullptr, "init", 0);
    return t != nullptr;
}

bool user_bootstrap_linux() {
    g_img = _binary_linux_elf_start;
    g_img_len = static_cast<uint64_t>(_binary_linux_elf_end - _binary_linux_elf_start);
    g_load_base = USER_ELF_BASE;
    g_img_name = "linux.elf (musl static-pie, ET_DYN)";
    g_prog_path = nullptr;
    g_argv = nullptr;
    g_argc = 0;
    wenkernel::sched::Task* t =
        wenkernel::sched::task_create_kernel(user_task_entry, nullptr, "linux", 0);
    return t != nullptr;
}

bool user_bootstrap_vfs(const char* path, const char* const* argv, int argc) {
    g_img = nullptr;
    g_img_len = 0;
    g_load_base = USER_ELF_BASE; /* 用户程序一律映射到 PML4 槽 2 区域 */
    g_img_name = path;
    g_prog_path = path;
    g_argv = argv;
    g_argc = argc;
    serial_write_str("[user] bootstrap exec ");
    serial_write_str(path);
    serial_puts_line(" (from VFS) ...");
    wenkernel::sched::Task* t =
        wenkernel::sched::task_create_kernel(user_task_entry, nullptr, "bb", 0);
    return t != nullptr;
}

bool user_entered() { return s_entered; }

int64_t user_exit_code() { return s_exit_code; }

/* 记录顶层用户任务的退出码（由 task_exit_code 过滤后调用；fork 子进程不写此值）。 */
void user_note_exit(int64_t code) { s_exit_code = code; }

void user_exit(int64_t code) {
    serial_write_str("[user] ring3 program called exit(");
    serial_write_dec(static_cast<unsigned long long>(code));
    serial_write_str(")\r\n");
    wenkernel::sched::task_exit_code(code);
    for (;;) {
        __asm__ volatile("hlt");
    }
}

/* ---- M13.1：COW 破共享 / mlock 族 / madvise / msync ---- */

/* #PF 写保护故障里的 COW 处理。
 *
 * 前置条件由调用方（exception.cpp）保证：这是写故障（error bit1）的真实页
 * 违例（bit0 置位、非保留位/非取指）。本函数再自己核一遍 PTE：
 *   - 页只有本地址空间一个引用、且不归页缓存 —— 独占，清 COW 直接恢复可写；
 *   - 否则复制一份新页（内容来自原页），PTE 指向新页并恢复可写，再把旧页的
 *     那条引用还回去（页缓存页只还映射引用，绝不归还 PMM）。
 * 返回 true 表示已处理（#PF 处理器直接 return）；false 交回原故障路径。 */
bool uspace_cow_fault(uint64_t va) {
    if (va < USER_BASE || va >= USER_MMAP_LIMIT) return false;
    /* 入参是 CR2 的精确故障地址，不是页基址。pagetable_get/set_flags 只按
     * 索引取叶项，未对齐也能用；但 pagetable_map 要求页对齐，传原始 va
     * 会让复制路径无条件返回 false（曾经的 COW 写故障 SIGSEGV 根因）。 */
    const uint64_t pva = va & ~(PAGE - 1);
    uint64_t phys = 0;
    uint64_t flags = 0;
    if (!pagetable_get(pva, &phys, &flags)) return false;
    if (!(flags & PTE_USER) || !(flags & PTE_COW) || phys == 0) return false;

    const bool cache_page = wenkernel_pagecache_owns(phys) != 0;
    if (!cache_page && wenkernel::mm::pgref_count(phys) <= 1) {
        if (!pagetable_set_flags(pva, (flags & ~PTE_COW) | PTE_WRITE)) return false;
        return true;
    }

    uint64_t pa = wenkernel::mm::pmm_alloc_pages_tag(0, "us:cow-page");
    if (pa == 0) {
        /* 低内存先换出冷页再试一次（与 map_pages 同策略）。 */
        wenkernel::mm::swap_reclaim(32);
        pa = wenkernel::mm::pmm_alloc_pages_tag(0, "us:cow-page");
    }
    if (pa == 0) return false;
    check_data_page(pa, "cow fault");
    const uint64_t* src = reinterpret_cast<const uint64_t*>(direct_map(phys));
    uint64_t* dst = reinterpret_cast<uint64_t*>(direct_map(pa));
    for (int i = 0; i < 512; ++i) {
        dst[i] = src[i];
    }
    const uint64_t nf = (flags & ~(PTE_COW | PTE_DIRTY)) | PTE_WRITE;
    if (!pagetable_map(pva, pa, nf)) {
        wenkernel::mm::pmm_release_pages_tag(pa, 0, "us:cow-undo");
        return false;
    }
    if (cache_page) {
        wenkernel_pagecache_unmap_page(phys);
    } else {
        wenkernel::mm::pgref_release(phys, "us:cow-old");
    }
    return true;
}

/* 用户区间 → 对齐后的 [base,end)，非法返回 false。 */
bool mm_range_args(uint64_t addr, uint64_t len, uint64_t* out_base, uint64_t* out_end) {
    if (len == 0 || len > UINT64_MAX - addr) return false;
    const uint64_t base = align_down(addr, PAGE);
    const uint64_t end = align_up(addr + len, PAGE);
    if (end == 0 || end <= base) return false;
    if (!user_range_valid(base, end - base)) return false;
    *out_base = base;
    *out_end = end;
    return true;
}

/* mlock(2)/mlock2(2)/mlockall(2) 后端。
 * flags: MCL_CURRENT=1、MCL_FUTURE=2、MCL_ONFAULT=4。
 *
 * 语义：对区间内每个已映射页置 PTE_LOCKED（swap.cpp 的 evictable 一律跳过
 * 带该位的页），这就是 mlock 的核心保证——锁定页绝不被换出；MCL_FUTURE
 * 置 Task::mlock_future，之后 map_pages/mmap 新建的页直接带 PTE_LOCKED。
 * 偏差（记 docs/memory.md）：不预取已换出的页（只锁已 present 的页）、
 * MCL_ONFAULT 与 MCL_CURRENT 同义。 */
int64_t uspace_mlock(uint64_t addr, uint64_t len, int flags) {
    if ((flags & ~0x7) != 0) return -EINVAL;
    if (flags == 0) return -EINVAL;
    uint64_t base = 0;
    uint64_t end = 0;
    if (!mm_range_args(addr, len, &base, &end)) return -EINVAL;
    if ((flags & 0x2) != 0) { /* MCL_FUTURE */
        wenkernel::sched::Task* t = wenkernel::sched::current();
        if (t) t->mlock_future = true;
    }
    if ((flags & 0x1) == 0 && (flags & 0x4) == 0) {
        return 0; /* 只设 MCL_FUTURE */
    }
    for (uint64_t a = base; a < end; a += PAGE) {
        uint64_t phys = 0;
        uint64_t pflags = 0;
        if (!pagetable_get(a, &phys, &pflags)) {
            /* 换出页：不预取（偏差），跳过。 */
            continue;
        }
        if (!(pflags & PTE_USER) || (pflags & PTE_LOCKED)) continue;
        (void)pagetable_set_flags(a, pflags | PTE_LOCKED);
    }
    return 0;
}

/* munlock(2)/munlockall(2) 后端：清区间内每一页的 PTE_LOCKED。 */
int64_t uspace_munlock(uint64_t addr, uint64_t len) {
    uint64_t base = 0;
    uint64_t end = 0;
    if (!mm_range_args(addr, len, &base, &end)) return -EINVAL;
    for (uint64_t a = base; a < end; a += PAGE) {
        uint64_t phys = 0;
        uint64_t pflags = 0;
        if (!pagetable_get(a, &phys, &pflags)) continue;
        if (!(pflags & PTE_USER) || !(pflags & PTE_LOCKED)) continue;
        (void)pagetable_set_flags(a, pflags & ~PTE_LOCKED);
    }
    return 0;
}

/* munlockall(2)：整个地址空间解锁 + 清 MCL_FUTURE。 */
namespace {
struct LockWalkCtx {
    bool lock;
    int64_t pages;
};

bool lock_walk_cb(void* c, uint64_t /*va*/, uint64_t* pte) {
    LockWalkCtx* ctx = static_cast<LockWalkCtx*>(c);
    if (!(*pte & PTE_USER)) return true;
    if (ctx->lock) {
        if (*pte & PTE_LOCKED) return true;
        *pte |= PTE_LOCKED;
    } else {
        if (!(*pte & PTE_LOCKED)) return true;
        *pte &= ~PTE_LOCKED;
    }
    ctx->pages++;
    return true;
}

int64_t walk_lock_all(bool lock) {
    LockWalkCtx ctx = {lock, 0};
    const uint64_t root = pagetable_current_root();
    if (root == 0) return -ENOMEM;
    (void)pagetable_walk_user_in(root, &ctx, lock_walk_cb);
    return 0;
}

struct SharedWalkCtx {
    const void* sb;
    uint64_t ino;
    bool found;
};

bool shared_walk_cb(void* c, uint64_t /*va*/, uint64_t* pte) {
    SharedWalkCtx* ctx = static_cast<SharedWalkCtx*>(c);
    if ((*pte & (PTE_PRESENT | PTE_USER | PTE_SHARED | PTE_WRITE)) !=
        (PTE_PRESENT | PTE_USER | PTE_SHARED | PTE_WRITE))
        return true;
    const uint64_t phys = *pte & PTE_ADDR_MASK;
    if (wenkernel_pagecache_owns_inode(phys, ctx->sb, ctx->ino) != 0) {
        ctx->found = true;
        return false;
    }
    return true;
}
} // namespace

int64_t has_writable_shared(const void* sb, uint64_t ino) {
    SharedWalkCtx ctx = {sb, ino, false};
    const uint64_t root = pagetable_current_root();
    if (root == 0) return 0;
    (void)pagetable_walk_user_in(root, &ctx, shared_walk_cb);
    return ctx.found ? 1 : 0;
}

int64_t uspace_munlockall(void) {
    wenkernel::sched::Task* t = wenkernel::sched::current();
    if (t) t->mlock_future = false;
    return walk_lock_all(false);
}

/* mlockall(2)：MCL_CURRENT 锁住当前所有已映射用户页，MCL_FUTURE 记到任务上
 * （之后 map_pages/mmap 新建的页直接带 PTE_LOCKED，见 locked_flags()）。 */
int64_t uspace_mlockall(int flags) {
    if ((flags & ~0x7) != 0 || flags == 0) return -EINVAL;
    if ((flags & 0x2) != 0) {
        wenkernel::sched::Task* t = wenkernel::sched::current();
        if (t) t->mlock_future = true;
    }
    if ((flags & 0x1) != 0) return walk_lock_all(true);
    return 0;
}

/* madvise(2) 后端。支持的 advice 与真实动作：
 *   NORMAL(0)/RANDOM(1)/SEQUENTIAL(2)  —— 策略提示，无动作；
 *   WILLNEED(3)                        —— 无动作（没有 VMA→文件反查，偏差）；
 *   DONTNEED(4)/FREE(8)                —— 只丢私有匿名页（文件/共享/锁定页保留）；
 *   DONTFORK(10)/DOFORK(11)            —— 记 MR_DONTFORK，fork 时跳过这些页；
 *   MERGEABLE(12)/UNMERGEABLE(13)      —— 记 MR_MERGEABLE，KSM 扫描（默认关闭）用；
 *   HUGEPAGE(14)                       —— 记 MR_HUGEPAGE 并尝试折叠为 2 MiB 大页（M17）；
 *   NOHUGEPAGE(15)                     —— 记 MR_NOHUGEPAGE，不再折叠（已有大页保留）；
 *   DONTDUMP(16)/DODUMP(17)            —— 记 MR_DONTDUMP（无 core dump，仅记录）。 */
static int64_t madvise_on_root(uint64_t root, uint64_t addr, uint64_t len, int advice) {
    uint64_t base = 0;
    uint64_t end = 0;
    if (!mm_range_args(addr, len, &base, &end)) return -EINVAL;
    using namespace wenkernel::mm;
    switch (advice) {
    case 0:   /* MADV_NORMAL */
    case 1:   /* MADV_RANDOM */
    case 2:   /* MADV_SEQUENTIAL */
    case 3:   /* MADV_WILLNEED */
        return 0;
    case 4:   /* MADV_DONTNEED */
    case 8: { /* MADV_FREE */
        for (uint64_t a = base; a < end; a += PAGE) {
            uint64_t phys = 0;
            uint64_t pflags = 0;
            if (!pagetable_get_in(root, a, &phys, &pflags) || !(pflags & PTE_USER)) continue;
            if ((pflags & (PTE_SHARED | PTE_COW)) != 0) continue; /* 文件/共享映射保留 */
            if (wenkernel_pagecache_owns(phys)) continue;             /* 缓存页保留 */
            if ((pflags & PTE_LOCKED) != 0) continue;             /* mlock 页保留 */
            pagetable_unmap_in(root, a);
            release_user_page(a, phys, pflags, "us:dontneed");
        }
        return 0;
    }
    case 10: /* MADV_DONTFORK */
        (void)mmrange_apply(root, base, end, MR_DONTFORK, true);
        return 0;
    case 11: /* MADV_DOFORK */
        (void)mmrange_apply(root, base, end, MR_DONTFORK, false);
        return 0;
    case 12: /* MADV_MERGEABLE */
        (void)mmrange_apply(root, base, end, MR_MERGEABLE, true);
        return 0;
    case 13: /* MADV_UNMERGEABLE */
        (void)mmrange_apply(root, base, end, MR_MERGEABLE, false);
        return 0;
    case 14: /* MADV_HUGEPAGE */
        (void)mmrange_apply(root, base, end, MR_HUGEPAGE, true);
        (void)mmrange_apply(root, base, end, MR_NOHUGEPAGE, false);
        /* M17：先同步折叠一次已连续且对齐的 4 KiB 段，再唤醒 khugepaged。 */
        (void)wenkernel::mm::huge_apply_madvise(root, base, end - base);
        return 0;
    case 15: /* MADV_NOHUGEPAGE */
        (void)mmrange_apply(root, base, end, MR_NOHUGEPAGE, true);
        (void)mmrange_apply(root, base, end, MR_HUGEPAGE, false);
        return 0;
    case 16: /* MADV_DONTDUMP */
        (void)mmrange_apply(root, base, end, MR_DONTDUMP, true);
        return 0;
    case 17: /* MADV_DODUMP */
        (void)mmrange_apply(root, base, end, MR_DONTDUMP, false);
        return 0;
    default:
        return -EINVAL;
    }
}

/* madvise(2)：当前进程地址空间的建议（真正施加到任意 mm 的版本是上面的
 * madvise_on_root，供 process_madvise(2) 用）。 */
int64_t uspace_madvise(uint64_t addr, uint64_t len, int advice) {
    return madvise_on_root(pagetable_current_root(), addr, len, advice);
}

/* msync(2)：把映射上的脏位交给页缓存。MS_SYNC(0x4) 时逐页等落盘，
 * MS_ASYNC 只标记脏（由 kflushd 回写）。非页缓存页无回写语义，跳过。 */
int64_t uspace_msync(uint64_t addr, uint64_t len, int flags) {
    if ((flags & ~0x7) != 0) return -EINVAL;
    if ((addr & (PAGE - 1)) != 0) return -EINVAL;
    uint64_t base = 0;
    uint64_t end = 0;
    if (!mm_range_args(addr, len, &base, &end)) return -EINVAL;
    const bool sync_now = (flags & 0x4) != 0; /* MS_SYNC */
    for (uint64_t a = base; a < end; a += PAGE) {
        uint64_t phys = 0;
        uint64_t pflags = 0;
        if (!pagetable_get(a, &phys, &pflags) || !(pflags & PTE_USER)) continue;
        if (!wenkernel_pagecache_owns(phys)) continue;
        if (!sync_now) {
            wenkernel_pagecache_note_dirty(phys);
            continue;
        }
        const int rc = wenkernel_pagecache_flush_phys(phys);
        if (rc < 0) return rc;
    }
    return 0;
}

/* ---- process_vm_readv(2) / process_vm_writev(2) -------------------------- */

namespace {

struct VmIov {
    uint64_t base;
    uint64_t len;
};

/* 从**当前进程**的用户缓冲读一个 iovec（16B：base u64 + len u64）。 */
bool read_iov(uint64_t array, uint64_t index, VmIov* out) {
    const uint64_t slot = array + index * 16;
    if (slot < USER_BASE || slot >= USER_MMAP_LIMIT) return false;
    if (!user_readable_range(slot, 16)) return false;
    const uint64_t* p = reinterpret_cast<const uint64_t*>(slot);
    out->base = p[0];
    out->len = p[1];
    return true;
}

/* 把 target root 上的 COW 页私有化为可写页（process_vm_writev 写 COW 页时）。
 * 返回新的 PTE 是否可写（成功）。 */
bool break_cow_in_root(uint64_t root, uint64_t va, uint64_t pte) {
    const uint64_t phys = pte & PTE_ADDR_MASK;
    uint64_t np = wenkernel::mm::pmm_alloc_pages_tag(0, "vm:cow-page");
    if (np == 0) {
        wenkernel::mm::swap_reclaim(32);
        np = wenkernel::mm::pmm_alloc_pages_tag(0, "vm:cow-page");
        if (np == 0) return false;
    }
    check_data_page(np, "process_vm COW");
    uint64_t* dst = reinterpret_cast<uint64_t*>(direct_map(np));
    const uint64_t* src = reinterpret_cast<const uint64_t*>(direct_map(phys));
    for (int i = 0; i < 512; ++i) dst[i] = src[i];
    const uint64_t npte = (np & PTE_ADDR_MASK) |
                          ((pte & ~PTE_ADDR_MASK) & ~(PTE_COW | PTE_DIRTY)) | PTE_WRITE;
    if (!pagetable_write_pte_in(root, va, npte)) {
        wenkernel::mm::pmm_release_pages_tag(np, 0, "vm:cow-undo");
        return false;
    }
    if (wenkernel_pagecache_owns(phys)) {
        wenkernel_pagecache_unmap_page(phys);
    } else {
        wenkernel::mm::pgref_release(phys, "vm:cow-old");
    }
    return true;
}

} // namespace

/* 跨地址空间按 4 KiB 页拷贝。write=false 是 process_vm_readv（远端→本方），
 * true 是 process_vm_writev（本方→远端）。
 * 返回 0 并写 *out（实际字节数）；无任何进展时返回负 errno。
 * 偏差（记 docs/memory.md）：不做缺页注入（远端未映射页即 EFAULT/截断），
 * 目标进程必须是同 uid（不实现 ptrace 的 PTRACE_MODE_ATTACH 检查）。 */
int64_t process_vm_rw(int64_t pid, uint64_t local_iov, uint64_t liovcnt,
                      uint64_t remote_iov, uint64_t riovcnt, bool write, int64_t* out) {
    if (out != nullptr) *out = 0;
    wenkernel::sched::Task* self = wenkernel::sched::current();
    if (self == nullptr) return -ESRCH;
    if (pid <= 0) return -EINVAL;
    wenkernel::sched::Task* tgt = wenkernel::sched::task_find_pid(static_cast<uint64_t>(pid));
    if (tgt == nullptr || tgt->mm == nullptr) return -ESRCH;
    if (tgt != self && tgt->uid != self->uid) return -EPERM;
    const uint64_t root = tgt->mm->pml4_phys;
    if (root == 0) return -EINVAL;
    if (liovcnt == 0 || riovcnt == 0) return 0;

    uint64_t li = 0;
    uint64_t ri = 0;
    VmIov l = {0, 0};
    VmIov r = {0, 0};
    if (!read_iov(local_iov, 0, &l) || !read_iov(remote_iov, 0, &r)) return -EFAULT;
    int64_t total = 0;
    bool failed = false;
    for (;;) {
        while (li < liovcnt && l.len == 0) {
            li++;
            if (li >= liovcnt) break;
            if (!read_iov(local_iov, li, &l)) { failed = true; break; }
        }
        if (failed) break;
        while (ri < riovcnt && r.len == 0) {
            ri++;
            if (ri >= riovcnt) break;
            if (!read_iov(remote_iov, ri, &r)) { failed = true; break; }
        }
        if (failed || li >= liovcnt || ri >= riovcnt) break;

        uint64_t chunk = l.len < r.len ? l.len : r.len;
        const uint64_t lroom = PAGE - (l.base & (PAGE - 1));
        const uint64_t rroom = PAGE - (r.base & (PAGE - 1));
        if (chunk > lroom) chunk = lroom;
        if (chunk > rroom) chunk = rroom;

        /* 本方页：读方（readv）要求可写，写方（writev）要求可读。 */
        uint64_t lpa = 0;
        uint64_t lf = 0;
        if (!pagetable_get(l.base, &lpa, &lf) || !(lf & PTE_USER) || !(lf & PTE_PRESENT)) {
            failed = true;
            break;
        }
        if (!write && !(lf & PTE_WRITE)) {
            /* 本进程的 COW 页：先私有化，再重取。 */
            if ((lf & PTE_COW) == 0 || !uspace_cow_fault(l.base)) { failed = true; break; }
            if (!pagetable_get(l.base, &lpa, &lf)) { failed = true; break; }
        }

        /* 远端页：读方（readv）当源，写方（writev）当目标。 */
        uint64_t rpa = 0;
        uint64_t rf = 0;
        if (!pagetable_get_in(root, r.base, &rpa, &rf) || !(rf & PTE_USER) ||
            !(rf & PTE_PRESENT)) {
            failed = true;
            break;
        }
        if (write && !(rf & PTE_WRITE)) {
            if ((rf & PTE_COW) == 0 || !break_cow_in_root(root, r.base, rf)) {
                failed = true;
                break;
            }
            if (!pagetable_get_in(root, r.base, &rpa, &rf)) { failed = true; break; }
        }

        unsigned char* lp = reinterpret_cast<unsigned char*>(direct_map(lpa)) +
                            (l.base & (PAGE - 1));
        unsigned char* rp = reinterpret_cast<unsigned char*>(direct_map(rpa)) +
                            (r.base & (PAGE - 1));
        if (write) {
            memcpy(rp, lp, chunk);
            /* 写进文件映射（MAP_SHARED）的缓存页：置脏由 kflushd/fsync 落盘。 */
            if (wenkernel_pagecache_owns(rpa)) wenkernel_pagecache_note_dirty(rpa);
        } else {
            memcpy(lp, rp, chunk);
            if (wenkernel_pagecache_owns(lpa)) wenkernel_pagecache_note_dirty(lpa);
        }
        total += static_cast<int64_t>(chunk);
        l.base += chunk;
        l.len -= chunk;
        r.base += chunk;
        r.len -= chunk;
    }
    if (out != nullptr) *out = total;
    if (total == 0 && failed) return -EFAULT;
    return 0;
}

} // namespace wenkernel::arch

/* ---- C ABI 桥（供 Rust syscall 层与 kmain 调用）---- */
extern "C" {

long wenkernel_uspace_has_writable_shared(const void* sb, unsigned long long ino) {
    return (long)wenkernel::arch::has_writable_shared(sb, ino);
}
long long wenkernel_uspace_brk(unsigned long long newbrk) {
    return wenkernel::arch::uspace_brk(newbrk);
}
long long wenkernel_uspace_mmap(unsigned long long addr, unsigned long long len,
                            unsigned long long prot, unsigned long long flags,
                            unsigned long long fd, unsigned long long offset) {
    return wenkernel::arch::uspace_mmap(addr, len, prot, flags, fd, offset);
}
long long wenkernel_uspace_munmap(unsigned long long addr, unsigned long long len) {
    return wenkernel::arch::uspace_munmap(addr, len);
}
long long wenkernel_uspace_mremap_extend(unsigned long long old_addr,
                                     unsigned long long old_size,
                                     unsigned long long new_size) {
    return wenkernel::arch::uspace_mremap_extend(old_addr, old_size, new_size);
}
/* M15 batch 10: ptrace 目标内存访问。
 *
 * 与 copy_to/from_user 的关键差别：这里操作的是**另一个进程**的地址空间，
 * 所以按目标 mm 的 PML4 逐页查表；写侧刻意不检查 PTE_WRITE——Linux 的
 * ptrace 用 FOLL_FORCE 往只读页里写断点（gdb 的 0xCC 就落在 .text 上），
 * 复制语义上等价于直接改物理页内容。换出的页（PTE_SWAPPED）返 -EIO：
 * 这里不触发缺页，宁可让 tracer 失败也不静默给错数据。 */
static int64_t ptrace_walk(long long pid, unsigned long long addr, void* buf,
                           unsigned long long len, bool write) {
    if (len == 0) return 0;
    if (buf == nullptr) return -22;
    if (addr + len < addr) return -22;
    wenkernel::sched::Task* t = wenkernel::sched::task_find_pid((uint64_t)pid);
    if (t == nullptr || t->mm == nullptr || t->mm->pml4_phys == 0) return -5; /* -EIO */
    uint64_t root = t->mm->pml4_phys;
    unsigned char* p = static_cast<unsigned char*>(buf);
    unsigned long long done = 0;
    while (done < len) {
        uint64_t va = (uint64_t)(addr + done);
        uint64_t phys = 0;
        uint64_t flags = 0;
        if (!wenkernel::arch::pagetable_get_in(root, va & ~0xFFFULL, &phys, &flags)) {
            return done > 0 ? (int64_t)done : -5; /* 未映射 */
        }
        if ((flags & wenkernel::arch::PTE_PRESENT) == 0) {
            return done > 0 ? (int64_t)done : -5;
        }
        if (flags & wenkernel::arch::PTE_SWAPPED) {
            return done > 0 ? (int64_t)done : -5; /* 不在这里触发换入 */
        }
        unsigned long long off = va & 0xFFFULL;
        unsigned long long chunk = 4096ULL - off;
        if (chunk > len - done) {
            chunk = len - done;
        }
        unsigned char* kva = reinterpret_cast<unsigned char*>(
            wenkernel::arch::direct_map(phys & ~0xFFFULL) + off);
        for (unsigned long long k = 0; k < chunk; ++k) {
            if (write) {
                kva[k] = p[done + k];
            } else {
                p[done + k] = kva[k];
            }
        }
        done += chunk;
    }
    return (int64_t)done;
}
long long wenkernel_uspace_peek(long long pid, unsigned long long addr,
                            void* buf, unsigned long long len) {
    return ptrace_walk(pid, addr, buf, len, false);
}
long long wenkernel_uspace_poke(long long pid, unsigned long long addr,
                            const void* buf, unsigned long long len) {
    return ptrace_walk(pid, addr, const_cast<void*>(buf), len, true);
}
/* M15 batch 16：move_pages(2) 的单页定位。
 * 返回 1=该页已映射（*out_node 填 NUMA 节点号）、0=该地址未映射、<0=错误。
 * 本内核没有 NUMA：所有内存都属于节点 0，所以这里的节点号恒为 0，存在的
 * 意义是让调用方能区分「页在」与「页不在」（-ENOENT 状态）。换出的页仍算
 * 「在」（它只是不在物理内存里），与 Linux 的语义一致。 */
long long wenkernel_uspace_page_node(long long pid, unsigned long long addr,
                                 long long* out_node) {
    if (out_node == nullptr) return -22;
    wenkernel::sched::Task* t = wenkernel::sched::task_find_pid((uint64_t)pid);
    if (t == nullptr || t->mm == nullptr || t->mm->pml4_phys == 0) return -3; /* -ESRCH */
    const uint64_t root = t->mm->pml4_phys;
    uint64_t phys = 0;
    uint64_t pflags = 0;
    if (!wenkernel::arch::pagetable_get_in(root, (uint64_t)addr & ~0xFFFULL, &phys, &pflags)) {
        return 0;
    }
    if ((pflags & wenkernel::arch::PTE_USER) == 0) return 0;
    if ((pflags & wenkernel::arch::PTE_PRESENT) == 0) return 0;
    *out_node = 0; /* 单节点 */
    return 1;
}
/* M15 batch 16：process_madvise(2) —— 把建议施加到**另一个**进程的地址空间。
 * 走 madvise_on_root（同一套 advice 语义与页归属判定），偏差是没有跨核 TLB
 * 击落：本内核单核调度，被施动的进程此刻不在 CPU 上。 */
long long wenkernel_uspace_madvise_in(long long pid, unsigned long long addr,
                                  unsigned long long len, int advice) {
    wenkernel::sched::Task* t = wenkernel::sched::task_find_pid((uint64_t)pid);
    if (t == nullptr || t->mm == nullptr || t->mm->pml4_phys == 0) return -3; /* -ESRCH */
    return wenkernel::arch::madvise_on_root(t->mm->pml4_phys, (uint64_t)addr, (uint64_t)len, advice);
}
long long wenkernel_uspace_mprotect(unsigned long long addr, unsigned long long len,
                                unsigned long long prot) {
    return wenkernel::arch::uspace_mprotect(addr, len, prot);
}
/* M13.1：mlock 族 / madvise / msync / COW 故障。 */
long long wenkernel_uspace_mlock(unsigned long long addr, unsigned long long len, int flags) {
    return wenkernel::arch::uspace_mlock(addr, len, flags);
}
long long wenkernel_uspace_munlock(unsigned long long addr, unsigned long long len) {
    return wenkernel::arch::uspace_munlock(addr, len);
}
long long wenkernel_uspace_madvise(unsigned long long addr, unsigned long long len, int advice) {
    return wenkernel::arch::uspace_madvise(addr, len, advice);
}
long long wenkernel_uspace_msync(unsigned long long addr, unsigned long long len, int flags) {
    return wenkernel::arch::uspace_msync(addr, len, flags);
}
/* process_vm_readv/writev：iovec 数组与数据都在用户内存里，按页拷贝。
 * *out_written 收实际字节数；返回值 0 或负 errno。 */
long long wenkernel_process_vm_rw(long long pid, unsigned long long local, unsigned long long liovcnt,
                              unsigned long long remote, unsigned long long riovcnt, int write,
                              long long* out_written) {
    int64_t written = 0;
    const int64_t rc = wenkernel::arch::process_vm_rw(pid, local, liovcnt, remote, riovcnt,
                                                  write != 0, &written);
    if (out_written != nullptr) *out_written = written;
    return rc;
}
long long wenkernel_uspace_set_fs(unsigned long long base) {
    return wenkernel::arch::uspace_set_fs(base) ? 0 : -22;
}
unsigned long long wenkernel_uspace_get_fs(void) { return wenkernel::arch::uspace_get_fs(); }
long long wenkernel_uspace_execve(const char* path, const char* const* argv,
                              const char* const* envp, unsigned long long* frame10) {
    return wenkernel::arch::uspace_execve(path, argv, envp, frame10);
}
/* M10.23：execveat 用（内核路径形态，见 uspace.h）。 */
long long wenkernel_uspace_execve_kpath(const char* kernel_path, const char* const* argv,
                                    const char* const* envp, unsigned long long* frame10) {
    return wenkernel::arch::uspace_execve_kpath(kernel_path, argv, envp, frame10);
}

void wenkernel_uspace_note_exit(long long code) { wenkernel::arch::user_note_exit(code); }
void wenkernel_user_exit(long long code) { wenkernel::arch::user_exit(code); }
bool wenkernel_user_bootstrap(void) { return wenkernel::arch::user_bootstrap(); }
bool wenkernel_user_bootstrap_linux(void) { return wenkernel::arch::user_bootstrap_linux(); }
bool wenkernel_user_bootstrap_vfs(const char* path, const char* const* argv, int argc) {
    return wenkernel::arch::user_bootstrap_vfs(path, argv, argc);
}
bool wenkernel_user_entered(void) { return wenkernel::arch::user_entered(); }
long long wenkernel_user_exit_code(void) { return wenkernel::arch::user_exit_code(); }

/* M10.5：shebang 解析器自测（不依赖 rootfs/用户态）。0 = PASS。 */
int wenkernel_uspace_shebang_selftest(void) {
    return wenkernel::arch::shebang_selftest_cases() == 0 ? 0 : -1;
}

/* Validate every page touched by a syscall user buffer before dereferencing it.
 * This is a preflight check, not fault recovery: page-fault fixups are still needed. */
bool wenkernel_user_range_valid(unsigned long long addr, unsigned long long len, bool write) {
    using namespace wenkernel::arch;
    if (len == 0) return true;
    if (addr < USER_BASE || addr >= USER_MMAP_LIMIT || len > UINT64_MAX - addr) return false;
    const unsigned long long end = addr + len;
    if (end <= addr || end > USER_MMAP_LIMIT) return false;
    unsigned long long page = addr & ~(PAGE_SIZE - 1);
    const unsigned long long last = (end - 1) & ~(PAGE_SIZE - 1);
    for (;;) {
        uint64_t flags = 0;
        /* COW 页是「present + 只读 + PTE_COW」：内核态写它会走 #PF 的
         * COW 破共享路径（exception.cpp 已把 COW 处理排在 copy-fixup 之前），
         * 因此这里不能把 PTE_COW 当成不可写拒绝，否则 fork 之后子进程对
         * 尚未写过的继承页执行 read()/getcwd() 会直接拿到 -EFAULT。 */
        if (!pagetable_get(page, nullptr, &flags) || !(flags & PTE_USER) ||
            (write && !(flags & PTE_WRITE) && !(flags & PTE_COW))) return false;
        if (page == last) break;
        if (page > UINT64_MAX - PAGE_SIZE) return false;
        page += PAGE_SIZE;
    }
    return true;
}

/* mlockall(2)/munlockall(2) 桥：走 pagetable_walk_user_in 全表遍历，
 * 不用逐页试探（28 GiB 地址空间逐页 pagetable_get 要走 700 万次）。 */
long long wenkernel_uspace_mlock_all(int flags) {
    return wenkernel::arch::uspace_mlockall(flags);
}
long long wenkernel_uspace_munlock_all(void) {
    return wenkernel::arch::uspace_munlockall();
}
}

