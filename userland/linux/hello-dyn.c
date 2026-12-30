/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>
#include <unistd.h>

int main(void)
{
    printf("hello-dyn: dynamic PIE via ld-musl on WenKernel; pid=%d\n", (int)getpid());
    return 0;
}
