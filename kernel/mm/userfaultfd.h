/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_MM_USERFAULTFD_H
#define WENKERNEL_KERNEL_MM_USERFAULTFD_H

/* M18：userfaultfd——用户态接管缺页。
 *
 * 为什么需要「另一张表」：本内核没有 Linux 的 VMA 树，匿名映射在 mmap 时
 * 就立即分配物理页（见 arch/x86_64/mm/uspace.cpp 的 map_pages）。因此
 * 「这段地址的缺页交给用户态处理」这条策略必须单独记账，不能挂到 VMA 上。
 * 本模块就是那份记账：按页表根（= 地址空间）索引的区间表 + 每个 uffd
 * 描述符（ctx）的消息环与等待队列。
 *
 * 缺页协作流程（与 Linux 同构，实现刻意最小）：
 *   1. 用户态 `userfaultfd(O_CLOEXEC|O_NONBLOCK)` 拿到 fd；
 *   2. `UFFDIO_API` 协商 ABI 与特性位（只支持 UFFD_API=0xAA 与 WP 特性）；
 *   3. `UFFDIO_REGISTER(MISSING|WP)` 把一段地址注册给该 ctx
 *      —— MISSING 注册会**主动丢弃**区间内已有的匿名页（本内核映射即分配，
 *      不丢就等于没有缺页可接管）；WP 注册给页置 UFFD 写保护位（PTE bit 57）
 *      并清 PTE_WRITE；
 *   4. 缺页线程在 #PF 里调用 userfaultfd_handle_fault()：登记一条
 *      32 字节 uffd_msg 到 ctx 的消息环，然后**在 #PF 里睡眠**（wait queue +
 *      schedule），直到解析方用 UFFDIO_COPY/ZEROPAGE/WRITE(PROTECT) 解决，
 *      或区间被 UNREGISTER、或收到可递送信号；
 *   5. 解析方 read(fd) 取消息 → 用 UFFDIO_COPY/UFFDIO_ZEROPAGE 填页 →
 *      唤醒缺页线程 → iretq 重新执行那条指令。
 *
 * 锁与并发口径（与 kernel/sched/wait_queue.h 同一红线）：单核语义，状态
 * 只在本地 CPU 关中断区间内修改；没有跨 CPU TLB shootdown——被解析的页属于
 * 缺页任务自己的根页表，任务切换时 CR3 重载会刷新非全局 TLB，因此单核
 * QEMU 下正确；真正的 SMP 需要按地址投递 IPI + 队列锁，见文档偏差记录。
 */

#include <stdint.h>

namespace wenkernel::mm {

/* ---- ABI（x86_64 Linux uapi/linux/userfaultfd.h 数值）---- */

enum : uint32_t {
    UFFD_API = 0xAA,
    UFFD_FEATURE_PAGEFAULT_FLAG_WP = 1u << 0,

    UFFD_EVENT_PAGEFAULT = 0x12,

    UFFD_PAGEFAULT_FLAG_WRITE = 1u << 0,
    UFFD_PAGEFAULT_FLAG_WP    = 1u << 1,
    UFFD_PAGEFAULT_FLAG_MINOR = 1u << 2,

    UFFDIO_REGISTER_MODE_MISSING = 1u << 0,
    UFFDIO_REGISTER_MODE_WP      = 1u << 1,
    UFFDIO_REGISTER_MODE_MINOR   = 1u << 2,

    UFFDIO_COPY_MODE_DONTWAKE = 1u << 0,
};

/* uffd_msg 固定 32 字节（packed）：event(1) reserved(7) + pagefault
 * {flags@8, address@16, feat{ptid}@24}。 */
constexpr uint32_t UFFD_MSG_SIZE = 32;
constexpr uint32_t UFFD_IOCTL_TYPE = 0xAA;

constexpr uint32_t UFFDIO_API          = 0xC018AA3Fu;
constexpr uint32_t UFFDIO_REGISTER     = 0xC020AA00u;
constexpr uint32_t UFFDIO_UNREGISTER   = 0x8010AA01u;
constexpr uint32_t UFFDIO_WAKE         = 0x8010AA02u;
constexpr uint32_t UFFDIO_COPY         = 0xC028AA03u;
constexpr uint32_t UFFDIO_ZEROPAGE     = 0xC020AA04u;
constexpr uint32_t UFFDIO_WRITEPROTECT = 0xC018AA06u;
constexpr uint32_t UFFDIO_CONTINUE     = 0xC028AA07u;
constexpr uint32_t UFFDIO_POISON       = 0xC028AA08u;

/* 初始化（幂等；kmain 启动期调用一次，之后一切状态清零）。 */
void userfaultfd_init(void);

/* 上下文池：vfs.cpp 的 FileObj(kind=KIND_USERFAULTFD) 持有一个槽。
 * alloc 返回槽号（>=0）或负 errno；release 摘掉该 ctx 的全部注册并唤醒
 * 所有睡在它上面的缺页线程；fd 关闭 / 等待被打断时缺页方收 SIGBUS
 * （与 Linux 一致）。 */
int userfaultfd_ctx_alloc(void);
void userfaultfd_ctx_release(int slot);

/* ioctl 后端（vfs.cpp 的 KIND_USERFAULTFD 分派进来）。返回值是 Linux ioctl
 * 的 0/-errno；COPY/ZEROPAGE 的 `copy`/`zeropage` 输出字段由本函数按 Linux
 * 布局回写用户内存，`arg` 是用户态结构指针（本函数自己做指针校验）。 */
long long userfaultfd_ioctl(int slot, uint32_t req, unsigned long long arg);

/* read(2)：取一条 uffd_msg。空环时按 `nonblock` 返 -EAGAIN 或阻塞
 * （阻塞由本函数内的等待队列完成，语义与 vfs_read 的其它事件源一致）。 */
long long userfaultfd_read(int slot, void* buf, unsigned long long len, bool nonblock);

/* poll(2)：消息环非空即可读。 */
bool userfaultfd_readable(int slot);

/* #PF 钩子（arch/x86_64/irq/exception.cpp 调用，必须在 SIGSEGV 之前）。
 * 返回 true = 已接管：要么故障已被解析（调用方直接 iretq 重试指令），
 * 要么阻塞到解析完成。返回 false = 故障不属于任何 uffd 区间（或区间模式
 * 与故障类型不匹配），调用方继续原有路径（COW/swap/栈增长/SIGSEGV）。
 * 无任何注册时的快路径只有一次计数检查，不碰页表。 */
bool userfaultfd_handle_fault(unsigned long long va, unsigned long long error);

/* 地址空间销毁（pagetable_clear_user / pagetable_destroy_root）前摘掉该
 * 根下的全部注册：页表都要没了，注册必须一起消失，否则下次同号根页表
 * 会继承前一个进程的注册（跨进程误接管）。 */
void userfaultfd_release_root(unsigned long long root);

/* 统计：已注册区间数（/proc 观测与自测用）。 */
unsigned long long userfaultfd_range_count(void);
void userfaultfd_stats(unsigned long long* faults, unsigned long long* copies,
                       unsigned long long* zeropages, unsigned long long* wakes,
                       unsigned long long* drops);

bool userfaultfd_selftest(void);

} // namespace wenkernel::mm

#endif /* WENKERNEL_KERNEL_MM_USERFAULTFD_H */
