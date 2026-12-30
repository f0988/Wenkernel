/* SPDX-License-Identifier: GPL-3.0-or-later */
/* WenKernel M10 根文件系统原生程序验收目标（/opt/wenkernel/bin/hello.wn）。
 * 经内核 VFS 可执行加载流程（wenkernel_user_bootstrap_vfs）从根文件系统启动，
 * 全部系统调用都执行真实的 Ring3 syscall 指令（WenKernel 原生 ABI）。
 * 全部检查通过 → 打印 "[hello-wn] RESULT PASS" 并 exit(42)，
 * 由内核侧 [rootfs-exec] 段与 QEMU 串口日志脚本断言；失败打印 RESULT FAIL。 */
#include "libwenkernel.h"

/* WenKernel 原生 ELF 识别标记：PT_NOTE（name="WenKernel\0", type=1, 无描述体）。
 * 内核加载器据此在串口日志中把该文件标记为 WenKernel 原生程序，
 * 与普通 Linux 格式可执行文件区分；该注记仅作识别，不影响加载语义。 */
__asm__(
    ".section .note.wenkernel,\"a\",@note\n"
    ".balign 4\n"
    ".long 9\n"              /* namesz("WenKernel") */
    ".long 0\n"              /* descsz */
    ".long 1\n"              /* type = WN_ELF_NOTE_WENKERNEL */
    ".asciz \"WenKernel\"\n" /* 数据名，零结尾 */
    ".balign 4\n"            /* 对齐到下一个字段的 4 字节边界 */
    ".previous\n");

long wn_puts(const char *s);

static int g_fail = 0;

static void check(const char *name, int ok) {
    wn_puts("[hello-wn] ");
    wn_puts(name);
    wn_puts(": ");
    wn_puts(ok ? "PASS" : "FAIL");
    wn_puts("\n");
    if (!ok) {
        g_fail++;
    }
}

static int wn_streq(const char *a, const char *b) {
    if (!a || !b) {
        return 0;
    }
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return *a == *b;
}

int user_main(long argc, char **argv) {
    /* [1] argv 透传：内核 build_initial_stack 压栈的 argv 必须完整可见。 */
    check("argv passthrough (argc=2, argv[1]=alpha)",
          argc == 2 && argv[1] != 0 && wn_streq(argv[1], "alpha"));

    /* [2] 进程 syscall。 */
    check("getpid > 0", wn_getpid() > 0);

    /* [3] write 返回值 = 实际写入长度（syscall 返回行为）。 */
    static const char line[] =
        "[hello-wn] native program running from /opt/wenkernel/bin/hello.wn\n";
    long w = wn_write(1, line, sizeof(line) - 1);
    check("write(1) returns full length", w == (long)(sizeof(line) - 1));

    /* [4] 被启动进程内可用 VFS：读取根文件系统上已有文件。 */
    long fd = wn_open("/etc/motd", 0, 0);
    char buf[64] = {0};
    long rd = -1, cl = -1;
    if (fd >= 0) {
        rd = wn_read((int)fd, buf, sizeof(buf) - 1);
        cl = wn_close((int)fd);
    }
    check("open+read+close /etc/motd from rootfs", fd >= 0 && rd > 0 && cl == 0);

    if (g_fail == 0) {
        static const char okline[] = "[hello-wn] RESULT PASS\n";
        if (wn_write(1, okline, sizeof(okline) - 1) == (long)(sizeof(okline) - 1)) {
            wn_exit(42);
        }
    }
    wn_puts("[hello-wn] RESULT FAIL\n");
    wn_exit(98);
    return 0;
}