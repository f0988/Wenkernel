/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * M8.8：Linux 信号 ABI 验收（musl 静态 PIE）。
 *
 * 覆盖：
 *  1) sigaction(SA_SIGINFO) + kill 自身 -> handler 三参数与 siginfo.si_pid；
 *  2) raise(SIGUSR2)（musl 走 tgkill）；
 *  3) 阻塞/解除阻塞 + sigpending（待决信号不提前递送）；
 *  4) fork 子进程 exit(7) + SIGCHLD handler + waitpid(WIFEXITED)；
 *  5) SIGKILL 杀死用户态死循环子进程（验证中断返回路径递送）+ WIFSIGNALED；
 *  6) sigaltstack + SA_ONSTACK（handler 在备用栈上运行）。
 *
 * 返回 0 = 全部通过。
 */
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_usr1_count;
static volatile sig_atomic_t g_usr2_count;
static volatile sig_atomic_t g_chld_count;
static volatile int g_info_pid = -1;
static volatile int g_on_stack;
static char g_altstack[32768];

static void on_usr1_info(int sig, siginfo_t* info, void* ctx) {
    (void)sig;
    (void)ctx;
    g_usr1_count++;
    if (info) {
        g_info_pid = (int)info->si_pid;
    }
}

static void on_usr2(int sig) {
    (void)sig;
    g_usr2_count++;
}

static void on_chld(int sig) {
    (void)sig;
    g_chld_count++;
}

static void on_usr1_stack(int sig) {
    (void)sig;
    char probe = 0;
    if (&probe >= g_altstack && &probe < g_altstack + sizeof(g_altstack)) {
        g_on_stack = 1;
    }
    g_usr1_count++;
}

static int install(int sig, void (*handler)(int), int flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handler;
    sa.sa_flags = flags;
    sigemptyset(&sa.sa_mask);
    return sigaction(sig, &sa, NULL);
}

int main(void) {
    int fails = 0;
    pid_t self = getpid();

    /* 1) SA_SIGINFO + kill 自身 */
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = on_usr1_info;
        sa.sa_flags = SA_SIGINFO;
        sigemptyset(&sa.sa_mask);
        if (sigaction(SIGUSR1, &sa, NULL) != 0) {
            printf("[signals] FAIL sigaction(SIGUSR1)\n");
            fails++;
        }
        g_usr1_count = 0;
        g_info_pid = -1;
        if (kill(self, SIGUSR1) != 0) {
            printf("[signals] FAIL kill(SIGUSR1)\n");
            fails++;
        }
        if (g_usr1_count != 1) {
            printf("[signals] FAIL USR1 handler count=%d\n", (int)g_usr1_count);
            fails++;
        }
        if (g_info_pid != (int)self) {
            printf("[signals] FAIL siginfo si_pid=%d (self=%d)\n", g_info_pid, (int)self);
            fails++;
        }
    }

    /* 2) raise(SIGUSR2)（musl 内部使用 tgkill） */
    {
        if (install(SIGUSR2, on_usr2, 0) != 0) {
            printf("[signals] FAIL sigaction(SIGUSR2)\n");
            fails++;
        }
        g_usr2_count = 0;
        if (raise(SIGUSR2) != 0) {
            printf("[signals] FAIL raise(SIGUSR2)\n");
            fails++;
        }
        if (g_usr2_count != 1) {
            printf("[signals] FAIL raise handler count=%d\n", (int)g_usr2_count);
            fails++;
        }
    }

    /* 3) 阻塞 + sigpending + 解除阻塞 */
    {
        sigset_t block, old, pend;
        sigemptyset(&block);
        sigaddset(&block, SIGUSR2);
        if (sigprocmask(SIG_BLOCK, &block, &old) != 0) {
            printf("[signals] FAIL sigprocmask(SIG_BLOCK)\n");
            fails++;
        }
        g_usr2_count = 0;
        if (raise(SIGUSR2) != 0) {
            printf("[signals] FAIL raise while blocked\n");
            fails++;
        }
        if (g_usr2_count != 0) {
            printf("[signals] FAIL blocked signal delivered early\n");
            fails++;
        }
        sigemptyset(&pend);
        if (sigpending(&pend) != 0) {
            printf("[signals] FAIL sigpending\n");
            fails++;
        }
        if (!sigismember(&pend, SIGUSR2)) {
            printf("[signals] FAIL SIGUSR2 not pending\n");
            fails++;
        }
        if (sigprocmask(SIG_SETMASK, &old, NULL) != 0) {
            printf("[signals] FAIL sigprocmask(SIG_SETMASK)\n");
            fails++;
        }
        if (g_usr2_count != 1) {
            printf("[signals] FAIL unblock delivery count=%d\n", (int)g_usr2_count);
            fails++;
        }
    }

    /* 4) fork + SIGCHLD + waitpid */
    {
        if (install(SIGCHLD, on_chld, 0) != 0) {
            printf("[signals] FAIL sigaction(SIGCHLD)\n");
            fails++;
        }
        g_chld_count = 0;
        pid_t pid = fork();
        if (pid == 0) {
            _exit(7);
        }
        if (pid < 0) {
            printf("[signals] FAIL fork\n");
            fails++;
        } else {
            int status = -1;
            pid_t w = waitpid(pid, &status, 0);
            if (w != pid) {
                printf("[signals] FAIL waitpid=%d\n", (int)w);
                fails++;
            } else if (!WIFEXITED(status) || WEXITSTATUS(status) != 7) {
                printf("[signals] FAIL status exit=0x%x\n", status);
                fails++;
            }
            if (g_chld_count < 1) {
                printf("[signals] FAIL SIGCHLD handler count=%d\n", (int)g_chld_count);
                fails++;
            }
        }
    }

    /* 5) SIGKILL 杀死用户态死循环子进程（中断返回路径递送） */
    {
        pid_t pid = fork();
        if (pid == 0) {
            for (;;) {
                /* 用户态忙等：没有 syscall，依赖定时器中断返回时递送 SIGKILL。 */
            }
        }
        if (pid < 0) {
            printf("[signals] FAIL fork(loop)\n");
            fails++;
        } else {
            struct timespec ts;
            ts.tv_sec = 0;
            ts.tv_nsec = 50 * 1000 * 1000; /* 50ms：让子进程进入用户态死循环 */
            nanosleep(&ts, NULL);
            if (kill(pid, SIGKILL) != 0) {
                printf("[signals] FAIL kill(SIGKILL)\n");
                fails++;
            }
            int status = -1;
            pid_t w = waitpid(pid, &status, 0);
            if (w != pid) {
                printf("[signals] FAIL waitpid(killed)=%d\n", (int)w);
                fails++;
            } else if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
                printf("[signals] FAIL killed status=0x%x\n", status);
                fails++;
            }
        }
    }

    /* 6) sigaltstack + SA_ONSTACK */
    {
        stack_t ss;
        memset(&ss, 0, sizeof(ss));
        ss.ss_sp = g_altstack;
        ss.ss_size = sizeof(g_altstack);
        ss.ss_flags = 0;
        if (sigaltstack(&ss, NULL) != 0) {
            printf("[signals] FAIL sigaltstack\n");
            fails++;
        }
        if (install(SIGUSR1, on_usr1_stack, SA_ONSTACK) != 0) {
            printf("[signals] FAIL sigaction(SA_ONSTACK)\n");
            fails++;
        }
        g_on_stack = 0;
        g_usr1_count = 0;
        if (raise(SIGUSR1) != 0) {
            printf("[signals] FAIL raise(SIGUSR1/altstack)\n");
            fails++;
        }
        if (g_usr1_count != 1 || !g_on_stack) {
            printf("[signals] FAIL altstack handler count=%d on_stack=%d\n",
                   (int)g_usr1_count, g_on_stack);
            fails++;
        }
    }

    if (fails != 0) {
        printf("[signals] FAILED: %d case(s)\n", fails);
        return 1;
    }
    printf("[signals] all 6 cases PASS\n");
    return 0;
}
