/* SPDX-License-Identifier: GPL-3.0-or-later */
/* WenKernel 用户态 launcher（M8.6）
 * 由内核线程 "init" 载入并 iretq 进入 ring3，验证：
 *   - fork + execve(/bin/hellok) + wait4 退出码
 *   - 裸 fork + exit(7) + wait4 回收
 *   - pipe + fork：子写父读（阻塞 read）
 * 全部通过 → exit(0)。
 */
#include "libwenkernel.h"

size_t wn_strlen(const char *s);
long wn_puts(const char *s);
void wn_puthex(unsigned long v);
void wn_putdec(unsigned long v);

static int g_fail = 0;

/* WenKernel native ABI v0: tested from actual Ring3 syscall instructions. */
#define WN_NATIVE_BASE       0x40000000L
#define WN_OP_ABI_VERSION    (WN_NATIVE_BASE + 0)
#define WN_OP_GETPID         (WN_NATIVE_BASE + 1)
#define WN_OP_LOG            (WN_NATIVE_BASE + 3)
#define WN_OP_HANDLE_CLOSE   (WN_NATIVE_BASE + 4)
#define WN_OP_CHANNEL_CREATE (WN_NATIVE_BASE + 5)
#define WN_OP_CHANNEL_SEND   (WN_NATIVE_BASE + 6)
#define WN_OP_CHANNEL_RECV   (WN_NATIVE_BASE + 7)
#define WN_EFAULT             3
#define LINUX_EFAULT          14

static void check(const char *name, int ok) {
    wn_puts("[m86] ");
    wn_puts(name);
    wn_puts(": ");
    wn_puts(ok ? "PASS" : "FAIL");
    wn_puts("\n");
    if (!ok) {
        g_fail++;
    }
}

/* 原生 ABI 的真实 Ring3 集成测试：所有调用都执行用户态 syscall 指令。 */
static void test_native_abi(void) {
    long ver = wn_syscall6(WN_OP_ABI_VERSION, 0, 0, 0, 0, 0, 0);
    long pid = wn_syscall6(WN_OP_GETPID, 0, 0, 0, 0, 0, 0);
    static const char native_log[] = "[native-ring3] log OK\n";
    long logged = wn_syscall6(WN_OP_LOG, (long)native_log,
                               sizeof(native_log) - 1, 0, 0, 0, 0);
    long badptr = wn_syscall6(WN_OP_LOG, (long)0xffff800000000000UL,
                              4, 0, 0, 0, 0);
    long linux_badptr = wn_write(1, (const void *)0xffff800000000000UL, 4);
    /* Inside the configured user VA window but deliberately far beyond normal mappings. */
    const void *unmapped_user = (const void *)0x0000010600000000UL;
    long native_unmapped = wn_syscall6(WN_OP_LOG, (long)unmapped_user, 4, 0, 0, 0, 0);
    long linux_unmapped = wn_write(1, unmapped_user, 4);
    long h = wn_syscall6(WN_OP_CHANNEL_CREATE, 0, 0, 0, 0, 0, 0);
    char rbuf[8] = {0};
    long sent = -1, bad_send = -1, bad_recv = -1, recvd = -1, closed = -1;
    if (h > 0) {
        sent = wn_syscall6(WN_OP_CHANNEL_SEND, h, (long)"ping", 4, 0, 0, 0);
        bad_send = wn_syscall6(WN_OP_CHANNEL_SEND, h, (long)unmapped_user, 4, 0, 0, 0);
        bad_recv = wn_syscall6(WN_OP_CHANNEL_RECV, h, (long)unmapped_user, sizeof(rbuf), 0, 0, 0);
        recvd = wn_syscall6(WN_OP_CHANNEL_RECV, h, (long)rbuf, sizeof(rbuf), 0, 0, 0);
        closed = wn_syscall6(WN_OP_HANDLE_CLOSE, h, 0, 0, 0, 0, 0);
    }
    check("native ABI v0 Ring3 (valid/invalid pointers and channel)", 
          ver == 1 && pid == wn_getpid() && logged == (long)(sizeof(native_log) - 1) &&
          badptr == -WN_EFAULT && linux_badptr == -LINUX_EFAULT &&
          native_unmapped == -WN_EFAULT && linux_unmapped == -LINUX_EFAULT &&
          h > 0 && sent == 4 && bad_send == -WN_EFAULT && bad_recv == -WN_EFAULT && recvd == 4 &&
          rbuf[0] == 'p' && rbuf[1] == 'i' && rbuf[2] == 'n' && rbuf[3] == 'g' &&
          closed == 0);
}

/* 诊断用：带符号打印（execve 的负 errno）。 */
static void put_signed(long v) {
    if (v < 0) {
        wn_puts("-");
        wn_putdec((unsigned long)(-v));
    } else {
        wn_putdec((unsigned long)v);
    }
}

/* [1] fork → 子 execve(/bin/hellok) → 父 wait4 校验退出码 42。 */
static void test_execve(void) {
    long pid = wn_fork();
    if (pid == 0) {
        char *argv[] = {"hellok", "alpha", "beta", 0};
        char *envp[] = {"PATH=/bin", 0};
        long er = wn_execve("/bin/hellok", argv, envp);
        /* 只有 execve 失败才会回到这里；把原因打出来便于定位。 */
        wn_puts("[m86] execve(/bin/hellok) -> ");
        put_signed(er);
        wn_puts("\n");
        wn_exit(97); /* execve 失败 */
    }
    if (pid < 0) {
        check("fork+execve(/bin/hellok)", 0);
        return;
    }
    int st = 0;
    long r = wn_wait4(pid, &st, 0);
    int ok = (r == pid && ((st >> 8) & 0xFF) == 42);
    if (!ok) {
        wn_puts("[m86] wait4 r=");
        put_signed(r);
        wn_puts(" status=");
        wn_puthex((unsigned long)st);
        wn_puts(" exit=");
        wn_putdec((unsigned long)((st >> 8) & 0xFF));
        wn_puts("\n");
    }
    check("fork+execve(/bin/hellok)+wait4(code 42)", ok);
}

/* [2] 裸 fork + exit(7) + wait4 回收退出码。 */
static void test_exit_code(void) {
    long pid = wn_fork();
    if (pid == 0) {
        wn_exit(7);
    }
    if (pid < 0) {
        check("fork+exit(7)+wait4(code 7)", 0);
        return;
    }
    int st = 0;
    long r = wn_wait4(pid, &st, 0);
    check("fork+exit(7)+wait4(code 7)", r == pid && ((st >> 8) & 0xFF) == 7);
}

/* [3] pipe + fork：子写 "ping" 后退出，父阻塞读校验。 */
static void test_pipe(void) {
    int fd2[2] = {-1, -1};
    if (wn_pipe(fd2) != 0) {
        check("pipe+fork(read \"ping\")+wait4", 0);
        return;
    }
    long pid = wn_fork();
    if (pid == 0) {
        wn_write(fd2[1], "ping", 4);
        wn_exit(0);
    }
    if (pid < 0) {
        wn_close(fd2[0]);
        wn_close(fd2[1]);
        check("pipe+fork(read \"ping\")+wait4", 0);
        return;
    }
    char buf[8] = {0};
    long n = wn_read(fd2[0], buf, sizeof(buf));
    wn_close(fd2[0]);
    wn_close(fd2[1]);
    int st = 0;
    long r = wn_wait4(pid, &st, 0);
    int ok = (n == 4) && buf[0] == 'p' && buf[1] == 'i' && buf[2] == 'n' && buf[3] == 'g' &&
             r == pid && ((st >> 8) & 0xFF) == 0;
    check("pipe+fork(read \"ping\")+wait4", ok);
}

int user_main(long argc, char **argv) {
    (void)argc;
    (void)argv;
    wn_puts("========================================\n");
    wn_puts("[m86] WenKernel M8.6 launcher (fork/execve/wait4/pipe)\n");
    wn_puts("[m86] getpid=");
    wn_putdec((unsigned long)wn_getpid());
    wn_puts(" getppid=");
    wn_putdec((unsigned long)wn_getppid());
    wn_puts("\n");

    test_native_abi();
    test_execve();
    test_exit_code();
    test_pipe();

    if (g_fail == 0) {
        wn_puts("[m86] ALL PASS\n");
    } else {
        wn_puts("[m86] FAILURES: ");
        wn_putdec((unsigned long)g_fail);
        wn_puts("\n");
    }
    wn_puts("========================================\n");
    wn_exit(g_fail);
    return 0;
}