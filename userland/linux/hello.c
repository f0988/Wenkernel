/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>
#include <unistd.h>

/*
 * M8 verification: real musl static-PIE program.
 * Linked as -static-pie ET_DYN, loaded by WenKernel at 1 TiB + 256 MiB,
 * performs RELATIVE relocations then enters main.
 */

int main(void) {
    puts("========================================");
    puts("[linux] hello from a real musl static-PIE program!");
    printf("[linux] pid=%d, WenKernel Linux ABI (M8)\n", (int)getpid());
    fflush(stdout);
    return 0;
}
