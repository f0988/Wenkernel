/* SPDX-License-Identifier: GPL-3.0-or-later */
/* hello-threads — M8.7 pthread / futex 验收程序（musl 静态 PIE）。
 * 创建 4 个线程，验证：clone(CLONE_VM|CLONE_THREAD|TLS...)、
 * pthread_mutex（futex WAIT/WAKE）、pthread_cond（futex）、pthread_join
 * （CLONE_CHILD_CLEARTID 写 0 + futex 唤醒）。 */
#include <pthread.h>
#include <stdio.h>

#define NTHREADS 4

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv = PTHREAD_COND_INITIALIZER;
static int g_total = 0;
static int g_done = 0;

static void *worker(void *arg) {
    long id = (long)arg;
    pthread_mutex_lock(&g_mu);
    g_total += (int)id;
    g_done++;
    if (g_done == NTHREADS) {
        pthread_cond_signal(&g_cv);
    }
    pthread_mutex_unlock(&g_mu);
    return (void *)(id * 10);
}

int main(void) {
    int fails = 0;
    pthread_t th[NTHREADS];

    for (long i = 1; i <= NTHREADS; ++i) {
        int r = pthread_create(&th[i - 1], NULL, worker, (void *)i);
        if (r != 0) {
            printf("[hello-threads] pthread_create(%ld) failed r=%d\n", i, r);
            return 1;
        }
    }

    pthread_mutex_lock(&g_mu);
    while (g_done < NTHREADS) {
        pthread_cond_wait(&g_cv, &g_mu);
    }
    pthread_mutex_unlock(&g_mu);

    for (int i = 0; i < NTHREADS; ++i) {
        void *rv = NULL;
        int r = pthread_join(th[i], &rv);
        long expect = (long)(i + 1) * 10;
        if (r != 0 || (long)rv != expect) {
            printf("[hello-threads] join[%d] r=%d rv=%ld expect=%ld\n", i, r, (long)rv, expect);
            fails++;
        }
    }

    if (g_total != 10) { /* 1+2+3+4 */
        printf("[hello-threads] total=%d expect=10\n", g_total);
        fails++;
    }

    printf("[hello-threads] threads ok: total=%d done=%d fails=%d\n", g_total, g_done, fails);
    return fails ? 1 : 0;
}
