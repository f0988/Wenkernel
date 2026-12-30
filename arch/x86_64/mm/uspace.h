/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_MM_USPACE_H
#define WENKERNEL_ARCH_X86_64_MM_USPACE_H

/*
 * 用户地址空间与 ELF64 加载（M7）。
 *
 * 当前为「单用户地址空间」模型：用户页映射在内核 CR3 的第 2 个 PML4 槽
 * （基址 USER_BASE = 1 TiB），叶子/中间页表项均带 U/S=1；内核页（低 1 GiB
 * 恒等映射 + 高半区直接映射）保持 U/S=0，ring3 无法访问。
 * 每进程独立 CR3 留待 M8（可扩展）。
 *
 * 用户 VA 布局：
 *   [USER_BASE                 +)  载入的 ELF 程序
 *   [USER_MMAP_BASE            +)  mmap 区（向上增长）
 *   [USER_STACK_TOP - 64 KiB  +)  初始栈（含 auxv）
 */

#include <stdint.h>

namespace wenkernel::arch {

constexpr uint64_t USER_BASE       = 0x0000010000000000ULL;              /* 1 TiB */
constexpr uint64_t USER_MMAP_BASE  = USER_BASE + 0x0000000080000000ULL; /* +2 GiB */
constexpr uint64_t USER_MMAP_LIMIT = USER_BASE + 0x0000000700000000ULL; /* +28 GiB */
constexpr uint64_t USER_STACK_TOP  = USER_BASE + 0x0000000100000000ULL; /* +4 GiB */
constexpr uint64_t USER_TLS_BASE   = USER_BASE + 0x0000000040000000ULL; /* +1 GiB */

/* 复位用户地址空间状态（brk/mmap 游标、退出码等）。 */
void uspace_init();

/* ELF64 载入 + 初始栈/auxv/PT_TLS 装配。返回是否成功。
 * ET_EXEC 时忽略 load_base；ET_DYN（static-pie）时以 load_base 为载入基址。 */
bool uspace_load_elf(const uint8_t* image, uint64_t len, uint64_t load_base);

/* 进入 ring3（成功则不返回）。 */
bool uspace_enter();

/* 内存管理 syscall 后端。返回结果或负数 errno。 */
int64_t uspace_brk(uint64_t newbrk);
int64_t uspace_mmap(uint64_t addr, uint64_t len, uint64_t prot, uint64_t flags, uint64_t fd,
                    uint64_t offset);
int64_t uspace_munmap(uint64_t addr, uint64_t len);
int64_t uspace_mprotect(uint64_t addr, uint64_t len, uint64_t prot);

/* M13.1：COW 破共享（#PF 处理器在其它分支之前调用）。
 * va 的 PTE 带 PTE_COW 时复制出私有页并恢复可写；成功返回 true 表示
 * 故障已处理。 */
bool uspace_cow_fault(uint64_t va);

/* M13.1：mlock/munlock/madvise/msync 后端（语义与偏差见 uspace.cpp）。 */
int64_t uspace_mlock(uint64_t addr, uint64_t len, int flags);
int64_t uspace_munlock(uint64_t addr, uint64_t len);
int64_t uspace_mlockall(int flags);
int64_t uspace_munlockall();
int64_t uspace_madvise(uint64_t addr, uint64_t len, int advice);
int64_t uspace_msync(uint64_t addr, uint64_t len, int flags);

/* M13.1：process_vm_readv/writev 后端。write=false 为 readv（远端→本方），
 * true 为 writev（本方→远端）。成功返回 0 并把实际字节数写进 *out。 */
int64_t process_vm_rw(int64_t pid, uint64_t local_iov, uint64_t liovcnt,
                      uint64_t remote_iov, uint64_t riovcnt, bool write, int64_t* out);

/* arch_prctl(ARCH_SET_FS)：设置用户 FS 基址并立即写入 MSR。 */
bool uspace_set_fs(uint64_t base);
uint64_t uspace_get_fs();

/* M8.6：execve —— 用 path 的 ELF 映像替换当前进程（保持 pid 与 fd 表）。
 * envp 传入用户 envp 表（可为 nullptr）；成功时进程环境随新栈重建。
 * frame10 为当前 syscall 帧（10 个 u64）。成功返回 0（帧已改写为
 * 新映像入口/栈）；失败返回负 errno。 */
int64_t uspace_execve(const char* path, const char* const* argv,
                      const char* const* envp, unsigned long long* frame10);

/* M10.23：execveat(322) 的内核路径形态。kernel_path 是 Rust at_resolve 拼好的
 * 绝对路径（内核地址，NUL 结尾、<=255B），不经过 copy_user_string 的用户
 * 指针预检；argv/envp 仍是用户指针，由实现内部逐段可恢复拷贝。 */
int64_t uspace_execve_kpath(const char* kernel_path, const char* const* argv,
                            const char* const* envp, unsigned long long* frame10);

/* 创建一个内核线程来载入并执行用户程序。 */
bool user_bootstrap();

/* 载入并执行构建期嵌入的真实 musl 静态 PIE 程序（M8 验收）。 */
bool user_bootstrap_linux();

/* M8 阶段二：从 VFS（initramfs 等）读取 ELF64 载入执行，带 argv 表。
 * argv[0]..argv[argc-1] 会被拷入用户栈；path 为外壁地址。 */
bool user_bootstrap_vfs(const char* path, const char* const* argv, int argc);

/* 用户程序状态（供内核验收）。 */
bool user_entered();
int64_t user_exit_code();

/* 由 SYS_EXIT / SYS_EXIT_GROUP 调用：结束当前用户任务（不返回）。 */
void user_exit(int64_t code) __attribute__((noreturn));

/* M10.11：用户栈按需增长（#PF 处理器调用）。addr 为出错地址、rsp 为
 * 出错时的用户栈指针。返回是否成功映射（失败则按原路径 SIGSEGV）。 */
bool uspace_stack_grow(uint64_t addr, uint64_t rsp);

} // namespace wenkernel::arch

/* M15：给内核 C++ 子系统（kernel/ipc 的 SysV 共享内存）用的 C 桥。
 * 用户态 syscall 层经 Rust 的 `extern "C"` 声明调用同一批符号；这里补一份
 * 给 C++ 的头声明，避免每个调用方各写一遍原型（写错一个参数类型就是 ABI 事故）。 */
/* 注意：这一块的拼写必须与 uspace.cpp 里的定义逐字一致——`uint64_t` 与
 * `unsigned long long` 在 x86_64-none 上是**不同类型**（前者是 unsigned long），
 * 声明与定义拼错一个就是 conflicting declaration，不是 ABI 问题但编不过。
 * 内核 C 桥的既有惯例是 `long long` / `unsigned long long`。 */
extern "C" long long wenkernel_uspace_munmap(unsigned long long addr, unsigned long long len);
extern "C" int64_t wenkernel_uspace_map_shared(uint64_t addr, uint64_t len, uint64_t prot,
                                               const uint64_t* pages, uint64_t npages);
/* M15 batch 10：ptrace 跨地址空间读写（按目标 mm 的根页表查表，不触发缺页）。 */
extern "C" long long wenkernel_uspace_peek(long long pid, unsigned long long addr,
                                           void* buf, unsigned long long len);
extern "C" long long wenkernel_uspace_poke(long long pid, unsigned long long addr,
                                           const void* buf, unsigned long long len);
/* M15 batch 15：io_uring 的 ring 页映射。返回 1 = 本 fd 是 ring 且 offset 属于
 * ring 区域（out_pages 已填好物理页）；0 = 不是 ring fd（按普通文件映射继续）；
 * <0 = 错误。实现在 kernel/fs/vfs.cpp（那里能看到 FileObj）。 */
extern "C" int wenkernel_vfs_iouring_mmap_resolve(long fd, unsigned long long offset,
                                                  unsigned long long size,
                                                  unsigned long long* out_pages,
                                                  unsigned long long max_pages);
/* M15 batch 16：move_pages(2) 的单页定位与 process_madvise(2) 的跨 mm 建议。
 * page_node 返回 1=已映射（*out_node 填节点号，本内核恒 0）、0=未映射、<0=错误；
 * madvise_in 把同一套 advice 语义施加到 pid 的地址空间（走 *_in 页表变体）。 */
extern "C" long long wenkernel_uspace_page_node(long long pid, unsigned long long addr,
                                                long long* out_node);
extern "C" long long wenkernel_uspace_madvise_in(long long pid, unsigned long long addr,
                                                 unsigned long long len, int advice);
extern "C" long wenkernel_uspace_has_writable_shared(const void* sb, unsigned long long ino);

#endif /* WENKERNEL_ARCH_X86_64_MM_USPACE_H */

