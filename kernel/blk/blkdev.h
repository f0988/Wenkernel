/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_BLK_BLKDEV_H
#define WENKERNEL_KERNEL_BLK_BLKDEV_H

#include <stdint.h>

/* M9.4：通用块设备层。
 * 后端驱动（如 virtio-blk）向本层注册回调，devfs 再经由 C 桥把设备暴露
 * 为 /dev 下的块设备节点。所有缓冲都是内核指针（syscall 层已完成用户/
 * 内核拷贝），因此本层可以安全地直接读写。 */

namespace wenkernel::blk {

constexpr unsigned kSectorSize = 512;
/* 槽位容量：M14.1 起分区表解析会把一块盘拆成多个「LBA 窗口」块设备，8 个
 * 槽位在「两块盘各 4 个分区」时就满了。32 个槽位足够 QEMU 验收与常见真机
 * 启动（每块盘最多 24 个分区设备参与注册）。
 * devfs 按 wenkernel_blk_count() 动态枚举，本值只是内核表容量。 */
constexpr unsigned kMaxBlockDevices = 32;
/* 单次下发给后端的最大字节数（同时限制后端的 bounce 缓冲大小）。 */
constexpr unsigned kMaxIoBytes = 4096;

/* 后端读写回调：lba 为起始扇区，sectors 为扇区数（≤ kMaxIoBytes/kSectorSize）。
 * write=false 时把数据读入 buf；write=true 时把 buf 写往设备。
 * 返回 0 成功，负 errno（如 -WENKERNEL_EIO）失败。 */
using BlkIoFn = long (*)(void* ctx, uint64_t lba, void* buf, unsigned sectors, bool write);

struct BlockDevice {
    char name[24];
    uint64_t sector_count;
    unsigned sector_size;
    BlkIoFn io;
    void* ctx;
    /* 注册时自动捕获的 Guardian 句柄（M9.12）；0 表示无守护者。 */
    uint32_t guardian;
    bool used;
    uint64_t reads;
    uint64_t writes;
    uint64_t errors;
    /* 每设备 I/O 临界区锁（M9.11 修复）：各后端驱动共享一套 bounce 缓冲与
     * 停等命令槽，blk_read/blk_write 在整个传输循环期间持有本锁（保存 IF 并
     * cli + 原子 test_and_set），排除任务抢占、中断路径重入与未来 SMP 并发。
     * 由 blk 层内部管理，驱动不得直接触碰。 */
    unsigned char io_lock;
};

/* 注册块设备，返回槽位索引（≥0）或 -1。目前只支持 512 字节扇区。
 * 表要求紧凑（运行期只注册不注销），devfs 按 0..blk_count()-1 枚举。 */
int blk_register(const char* name, uint64_t sector_count, unsigned sector_size,
                 BlkIoFn io, void* ctx);
void blk_unregister(unsigned index);

unsigned blk_count();
const BlockDevice* blk_at(unsigned index);

/* 容量（字节）。 */
uint64_t blk_capacity_bytes(unsigned index);

/* 按字节偏移读写；越界时夹取（返回实际传输的字节数）。返回 ≥0 或负 errno。 */
long blk_read(unsigned index, uint64_t offset, void* buf, unsigned long len);
long blk_write(unsigned index, uint64_t offset, const void* buf, unsigned long len);

/* 块设备驱动通用读写自测（M9.11 修复，无损）：对盘上最后一个 LBA 做
 * 「读原内容 → 写 pattern → 读回比对 → 写回原内容 → 读回比对」。全程走
 * blk_read/blk_write 与后端真实 DMA/PIO 路径；正常路径下盘内容一字节不变，
 * 因此对真机 OS 盘开启也不会毁掉 GPT 备份头。四个块驱动
 * （ahci/ide/virtio_blk/nvme）的 selftest 统一调用本函数。
 * 返回 1 PASS / 0 FAIL / -1 SKIP（index 无效）。 */
int blk_selftest_rw(unsigned index);

/* 内核自检：内存后端注册/读写/未对齐/夹取/错误传播。 */
bool blk_selftest();

/* M14.1：分区表。
 * `part_scan_all` 遍历当前所有块设备，解析 MBR（含扩展分区链）或 GPT（校验
 * 头 CRC 与分区项 CRC），把每个分区注册成独立块设备（名字 vda1 / nvme0n1p1）。
 * 返回注册出的分区设备数；无 0xAA55 签名的整盘裸设备保持原样（既有行为）。
 * 只应在块设备驱动 probe 完成之后、根挂载之前调用；同一设备 ctx 未变时不重扫
 * （注销后扫描标记随槽位一起清掉）。
 * `part_scan(disk)` 是单盘版本（不做去重，自测用），返回值契约与上面一致：
 * 成功注册的分区设备数，MBR 与 GPT 两条路径都按个数返回，0 表示没有分区表或
 * 分区表被拒（签名/CRC 不符）。 */
unsigned part_scan_all();
unsigned part_scan(unsigned disk);
/* 自测：内存后端上的 MBR（2 主 + 扩展链 2 逻辑）/ GPT（2 分区）与 CRC 拒绝
 * 用例，含窗口地址翻译与父设备注销级联。 */
bool part_selftest();
/* blk_unregister 的级联钩子：分区回收上下文，磁盘注销其全部分区。 */
void part_on_unregister(unsigned index);

/* M14.3：loop 设备（把普通文件挂成块设备）。
 * `loop_attach(path, &index)` 打开文件并注册成 loopN，返回槽位号或负 errno；
 * 可写文件注册为可写，只读文件退回只读。`loop_detach(index)` 注销并关 fd。
 * 挂载入口是 `mount(<file>, <target>, "vfat"|"ext2")` 的自动 loop 路径。 */
int loop_attach(const char* path, unsigned* out_index);
int loop_detach(unsigned index);
/* blk_unregister 的级联钩子：关掉 loop 设备的后备 fd。 */
void loop_on_unregister(unsigned index);
/* 自测：tmpfs 上建 128 KiB 镜像 → attach → 写读回写 → 校验落盘 → detach。 */
bool loop_selftest();

/* 故障注入恢复自测：对每个带 Guardian 的真实块设备注入一次 I/O 错误，
 * 验证 report_fault + recover（驱动 reset）后设备仍可继续读。
 * 返回 1 PASS / 0 FAIL / -1 SKIP（无带守护者的设备）。
 * 仅供显式开关（cmdline wenkernel_blk_fault=1）触发。 */
int blk_fault_recover_selftest();

} // namespace wenkernel::blk

#ifdef __cplusplus
extern "C" {
#endif

/* C ABI 桥（供 Rust devfs / syscall 层调用）。 */

unsigned wenkernel_blk_count(void);

/* 读取设备信息；name 写入至多 name_len-1 字节并补 0。
 * 成功返回 0，索引无效返回负 errno。 */
int wenkernel_blk_info(unsigned index, char* name, unsigned name_len,
                   unsigned long long* sector_count, unsigned* sector_size);

long wenkernel_blk_read(unsigned index, unsigned long long offset, void* buf, unsigned long len);
long wenkernel_blk_write(unsigned index, unsigned long long offset, const void* buf, unsigned long len);

/* M20：只读文件系统后端自测用的内存镜像盘。把 `len` 字节镜像复制进 1 MiB
 * 静态池并注册成名为 `imgtest0` 的只读块设备（写返回 -EROFS），返回槽位号或
 * 负 errno。同一时刻只保留一份镜像，自测结束必须 release，不留在设备表里。
 * 供 squashfs/erofs/xfs/btrfs/f2fs 的 `selftest()` 构造最小合法镜像用。 */
int wenkernel_blk_testimage_register(const void* data, unsigned long len);
void wenkernel_blk_testimage_release(unsigned index);

/* M20.8：Ceph RBD。Rust 侧（ceph.rs）不能直接调 C++ 的 blk_register，改由
 * 这里把 blk_register 包成一个函数指针交给它（启动链调用一次即可）。 */
void wenkernel_blk_install_rbd_hook(void);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_KERNEL_BLK_BLKDEV_H */

