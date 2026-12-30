/* SPDX-License-Identifier: GPL-3.0-or-later */


#ifdef WENKERNEL_KO_STANDALONE
#include "linux_module_shim.h"
#else
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/timer.h>
#include <linux/workqueue.h>
#include <linux/jiffies.h>
#include <linux/delay.h>
#endif

#ifdef WENKERNEL_KO_STANDALONE
/* Linux 的 module.h 会为每个模块生成 __this_module；standalone 在这里补。
 * name 偏移与 shim 的 struct module 前缀一致。 */
DEFINE_THIS_MODULE("wenko_hello");

MODULE_INFO(name, "wenko_hello");
MODULE_INFO(vermagic, "7.5.0-wenkernel SMP preempt mod_unload");
#endif

static int wenko_count = 42;
static char wenko_tag[32] = "stage-b";

module_param(wenko_count, int, 0444);
module_param_string(wenko_tag, wenko_tag, sizeof(wenko_tag), 0444);

static DEFINE_MUTEX(wenko_lock);
static struct timer_list wenko_timer;
static struct work_struct wenko_work;

static void wenko_timer_fn(struct timer_list *t)
{
    printk(KERN_INFO "wenko_hello: timer fired (jiffies=%llu)\n",
           (unsigned long long)get_jiffies_64());
}

static void wenko_work_fn(struct work_struct *w)
{
    int v = 0;

    mutex_lock(&wenko_lock);
    v = wenko_count + 1;
    mutex_unlock(&wenko_lock);
    printk(KERN_INFO "wenko_hello: work ran count+1=%d\n", v);
}

static int __init wenko_hello_init(void)
{
    void *p;

    p = kmalloc(64, GFP_KERNEL);
    printk(KERN_INFO "wenko_hello: init_module() name=%s kmalloc=%p\n",
           THIS_MODULE->name, p);
    kfree(p);

    printk(KERN_INFO "wenko_hello: params count=%d tag=%s\n",
           wenko_count, wenko_tag);

    mutex_lock(&wenko_lock);
    mutex_unlock(&wenko_lock);
    printk(KERN_INFO "wenko_hello: mutex ok\n");

    /* 7.x 正名（timer_setup 是它的兼容宏，两条路径都有模块在用） */
    timer_init_key(&wenko_timer, wenko_timer_fn, 0, "wenko_timer", NULL);
    mod_timer(&wenko_timer, jiffies + msecs_to_jiffies(20));

    INIT_WORK(&wenko_work, wenko_work_fn);
    schedule_work(&wenko_work);

    /* 让 20ms 定时器和工作项都有机会跑一次，再在卸载前收尾。
     * 用 jiffies 自旋而不是 msleep()：本模块在启动自测阶段也会加载，
     * 那时调度器未必可用，而 jiffies 由时钟中断无条件推进。 */
    {
        unsigned long long deadline =
            get_jiffies_64() + (unsigned long long)msecs_to_jiffies(60);
        while ((long long)(deadline - get_jiffies_64()) > 0) {
        }
    }
    timer_delete_sync(&wenko_timer);
    cancel_work_sync(&wenko_work);
    printk(KERN_INFO "wenko_hello: timer/work canceled\n");
    return 0;
}

static void __exit wenko_hello_exit(void)
{
    /* 6.x 旧名在 7.x 已改名，加载器仍导出别名（兼容路径覆盖） */
    del_timer_sync(&wenko_timer);
    printk(KERN_INFO "wenko_hello: cleanup_module() called\n");
}

module_init(wenko_hello_init);
module_exit(wenko_hello_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("WenKernel Linux .ko loader acceptance module");
