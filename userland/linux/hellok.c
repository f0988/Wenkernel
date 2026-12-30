/* SPDX-License-Identifier: GPL-3.0-or-later */
/* hellok —— M8.6 execve 验收程序（musl 静态）
 * 由 init 经 fork+execve 装载；打印 pid/argc/argv 后返回 42。 */
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {
    printf("[hellok] pid=%d argc=%d", (int)getpid(), argc);
    for (int i = 0; i < argc; ++i) {
        printf(" argv[%d]=%s", i, argv[i]);
    }
    printf("\n[hellok] returning 42\n");
    return 42;
}
