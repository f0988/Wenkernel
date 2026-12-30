/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * M9.3 用户态 FPU 上下文验收。
 *
 * 两个 pthread 并发执行相同的确定性迭代：一个使用 SSE2 double，一个使用
 * x87 long double。线程内把“并发运行结果”与“本线程串行复算结果”比较。
 * 若内核没有在上下文切换时保存/恢复 FXSAVE 区域，两者会因寄存器被另一
 * 线程覆盖而不相等。程序只依赖 musl 与编译器内置浮点，不使用 libm。
 */

#include <pthread.h>
#include <stdio.h>

/*
 * 循环必须足够长，保证 100 Hz 定时器抢占会落在浮点运算中途：
 * 只有指令流被切换打断时，未保存/恢复的 XMM/x87 寄存器才会表现为结果
 * 与串行复算不一致。8000 次在 QEMU 下通常短于一个 tick，会假通过。
 */
#define FPU_ROUNDS 3000000

typedef struct {
    unsigned seed;
    int ok;
} FpuJob;

static double serial_double(unsigned seed) {
    double d = (double)seed + 0.5;
    for (int i = 0; i < FPU_ROUNDS; ++i) {
        d = d * 1.00000011920928955078125 + 1.0; /* 1 + 2^-23 */
    }
    return d;
}

static long double serial_long_double(unsigned seed) {
    long double v = (long double)seed + 0.25L;
    for (int i = 0; i < FPU_ROUNDS; ++i) {
        v = v * 1.0000000000000000001L + 0.5L;
    }
    return v;
}

static void* fpu_worker(void* arg) {
    FpuJob* job = (FpuJob*)arg;

    /* 不用 volatile：让累加值尽量常驻 XMM/ST0，跨越定时器抢占点。 */
    double d = (double)job->seed + 0.5;
    long double v = (long double)job->seed + 0.25L;
    for (int i = 0; i < FPU_ROUNDS; ++i) {
        d = d * 1.00000011920928955078125 + 1.0;
        v = v * 1.0000000000000000001L + 0.5L;
    }

    const double expected_d = serial_double(job->seed);
    const long double expected_v = serial_long_double(job->seed);
    job->ok = (d == expected_d) && (v == expected_v);
    return 0;
}

int main(void) {
    pthread_t a;
    pthread_t b;
    FpuJob ja = {7u, 0};
    FpuJob jb = {42u, 0};

    if (pthread_create(&a, 0, fpu_worker, &ja) != 0) {
        printf("[fpu] pthread create A -> FAIL\n");
        return 1;
    }
    if (pthread_create(&b, 0, fpu_worker, &jb) != 0) {
        printf("[fpu] pthread create B -> FAIL\n");
        return 1;
    }
    pthread_join(a, 0);
    pthread_join(b, 0);

    const int ok = ja.ok && jb.ok;
    printf("[fpu] user SSE2/x87 pthread compare -> %s (A=%d B=%d)\n",
           ok ? "PASS" : "FAIL", ja.ok, jb.ok);
    return ok ? 0 : 1;
}
