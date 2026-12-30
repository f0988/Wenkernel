/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* WenKernel 原生用户态库（M7 雏形）— Linux ABI 号段的薄封装。
 *
 * 用户程序以静态 ET_EXEC 链接，入口 _start（见 crt0.asm），
 * 由内核线程 "init" 经 iretq 进入 ring3。 */
#ifndef WENKERNEL_LIBWENKERNEL_H
#define WENKERNEL_LIBWENKERNEL_H

#include <stddef.h>
#include <stdint.h>

/* Linux 系统调用号（与内核分发表一致）。 */
#define WN_SYS_read 0
#define WN_SYS_write 1
#define WN_SYS_close 3
#define WN_SYS_fstat 5
#define WN_SYS_lseek 8
#define WN_SYS_mmap 9
#define WN_SYS_mprotect 10
#define WN_SYS_munmap 11
#define WN_SYS_brk 12
#define WN_SYS_getpid 39
#define WN_SYS_arch_prctl 158
#define WN_SYS_exit 60
#define WN_SYS_exit_group 231
#define WN_SYS_getdents64 217
#define WN_SYS_openat 257
#define WN_SYS_newfstatat 262
/* M8.6：进程控制 / 管道 / fd。 */
#define WN_SYS_pipe 22
#define WN_SYS_dup 32
#define WN_SYS_dup2 33
#define WN_SYS_fork 57
#define WN_SYS_execve 59
#define WN_SYS_wait4 61
#define WN_SYS_getppid 110

/* mmap 保护 / 标志 */
#define WN_PROT_NONE 0x0
#define WN_PROT_READ 0x1
#define WN_PROT_WRITE 0x2
#define WN_PROT_EXEC 0x4
#define WN_MAP_PRIVATE 0x02
#define WN_MAP_ANONYMOUS 0x20

/* arch_prctl */
#define WN_ARCH_SET_FS 0x1002
#define WN_ARCH_GET_FS 0x1003

#define WN_AT_FDCWD (-100)

static inline long wn_syscall6(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    register long r9 __asm__("r9") = a6;
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

/* 文件 */
static inline long wn_write(int fd, const void *buf, size_t n) {
    return wn_syscall6(WN_SYS_write, fd, (long)buf, (long)n, 0, 0, 0);
}
static inline long wn_read(int fd, void *buf, size_t n) {
    return wn_syscall6(WN_SYS_read, fd, (long)buf, (long)n, 0, 0, 0);
}
static inline long wn_open(const char *path, long flags, long mode) {
    return wn_syscall6(WN_SYS_openat, WN_AT_FDCWD, (long)path, flags, mode, 0, 0);
}
static inline long wn_close(int fd) {
    return wn_syscall6(WN_SYS_close, fd, 0, 0, 0, 0, 0);
}

/* 内存 */
static inline void *wn_mmap(void *addr, size_t len, int prot, int flags) {
    return (void *)wn_syscall6(WN_SYS_mmap, (long)addr, (long)len, prot, flags, -1, 0);
}
static inline long wn_munmap(void *addr, size_t len) {
    return wn_syscall6(WN_SYS_munmap, (long)addr, (long)len, 0, 0, 0, 0);
}
static inline long wn_mprotect(void *addr, size_t len, int prot) {
    return wn_syscall6(WN_SYS_mprotect, (long)addr, (long)len, prot, 0, 0, 0);
}
static inline long wn_brk(void *addr) {
    return wn_syscall6(WN_SYS_brk, (long)addr, 0, 0, 0, 0, 0);
}
static inline long wn_arch_prctl(int code, void *addr) {
    return wn_syscall6(WN_SYS_arch_prctl, code, (long)addr, 0, 0, 0, 0);
}

/* 进程 */
static inline long wn_getpid(void) {
    return wn_syscall6(WN_SYS_getpid, 0, 0, 0, 0, 0, 0);
}

static inline long wn_fork(void) {
    return wn_syscall6(WN_SYS_fork, 0, 0, 0, 0, 0, 0);
}

static inline long wn_execve(const char *path, char *const argv[], char *const envp[]) {
    return wn_syscall6(WN_SYS_execve, (long)path, (long)argv, (long)envp, 0, 0, 0);
}

static inline long wn_wait4(long pid, int *status, long options) {
    return wn_syscall6(WN_SYS_wait4, pid, (long)status, options, 0, 0, 0);
}

static inline long wn_pipe(int fd2[2]) {
    return wn_syscall6(WN_SYS_pipe, (long)fd2, 0, 0, 0, 0, 0);
}

static inline long wn_dup(int fd) {
    return wn_syscall6(WN_SYS_dup, fd, 0, 0, 0, 0, 0);
}

static inline long wn_dup2(int oldfd, int newfd) {
    return wn_syscall6(WN_SYS_dup2, oldfd, newfd, 0, 0, 0, 0);
}

static inline long wn_getppid(void) {
    return wn_syscall6(WN_SYS_getppid, 0, 0, 0, 0, 0, 0);
}
static inline void wn_exit(int code) {
    wn_syscall6(WN_SYS_exit, code, 0, 0, 0, 0, 0);
    for (;;) {
    }
}

#endif /* WENKERNEL_LIBWENKERNEL_H */