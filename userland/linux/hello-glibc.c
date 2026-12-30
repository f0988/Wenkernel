/* SPDX-License-Identifier: GPL-3.0-or-later */
/* M8.5 verification sample: glibc static program (Ubuntu gcc -static, ET_EXEC).
 * Coverage: write/exit_group, getpid/getuid/geteuid/getgid/getegid, uname,
 * clock_gettime (time()), openat/read/newfstatat/close (fopen/fgets),
 * brk/mmap (malloc/free). */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/utsname.h>
#include <time.h>

int main(void) {
    printf("hello-glibc: static glibc on WenKernel\n");
    printf("ids: pid=%d uid=%d euid=%d gid=%d egid=%d\n",
           (int)getpid(), (int)getuid(), (int)geteuid(),
           (int)getgid(), (int)getegid());

    struct utsname u;
    if (uname(&u) == 0) {
        printf("uname: %s %s %s %s\n", u.sysname, u.release, u.version, u.machine);
    }

    time_t t = time(NULL);
    printf("time=%ld\n", (long)t);

    FILE* f = fopen("/proc/version", "r");
    if (f) {
        char buf[160];
        if (fgets(buf, sizeof buf, f)) {
            printf("proc-version: %s", buf);
        }
        fclose(f);
    }

    void* p = malloc(256);
    printf("malloc: %s\n", p ? "ok" : "fail");
    free(p);
    return 0;
}
