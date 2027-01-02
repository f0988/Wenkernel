/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/blk/blkdev.h"

#include "config/serial.h"
#include "kernel/device/uevent.h"
#include "kernel/driver/guardian.h"
#include "kernel/fs/vfs.h"
#include "kernel/lib/memory.h"
#include "kernel/res/wrc_account.h"
#include "kernel/time/timer.h"

namespace wenkernel::blk {

namespace {

BlockDevice s_devices[kMaxBlockDevices];

/* 复制设备名并补 0。返回是否得到非空名字。 */
bool copy_name(char* dst, unsigned cap, const char* src) {
    if (src == nullptr || cap == 0) {
        return false;
    }
    unsigned i = 0;
    while (i + 1 < cap && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
    return i > 0;
}

BlockDevice* device_at(unsigned index) {
    if (index >= kMaxBlockDevices || !s_devices[index].used) {
        return nullptr;
    }
    return &s_devices[index];
}

/* Guardian 自动登记的块设备句柄。槽位可能已被后续设备复用，
 * 只有 ctx 仍匹配时才注销，避免误删别人的设备；ctx 为空无法辨识。 */
void release_tracked_block(void* ctx) {
    if (ctx == nullptr) {
        return;
    }
    for (unsigned i = 0; i < kMaxBlockDevices; i++) {
        if (s_devices[i].used && s_devices[i].ctx == ctx) {
            blk_unregister(i);
            return;
        }
    }
}

const unsigned kSectorsPerIo = kMaxIoBytes / kSectorSize;

/* ---- 每设备 I/O 临界区（M9.11 修复）----
 * 四个块后端都是「单命令槽 + 共享 bounce 缓冲」的停等引擎（virtio 的单
 * 描述符链与 data 区、AHCI slot 0 的命令表、IDE 的 PIO 寄存器状态机、
 * NVMe 的单 IO 队列对与读/写 bounce），任务或中断路径重入会踩正在 memcpy
 * 的缓冲与尚未完成的 doorbell。blk_read/blk_write 在整个传输循环期间持有
 * io_lock：先保存 IF 并 cli（排除中断与同 CPU 抢占），再原子 test_and_set
 * 拿锁（未来 SMP 亦正确）；拿不到锁时恢复 IF、pause 后重试，不关中断干等。
 * 持锁时长即一次 blk_read/blk_write 的完成时长（后端全部轮询停等）。 */
/* 保存 RFLAGS 并 cli。非 static/inline-only：Rust 侧日志提交锁也调它。 */
unsigned long long io_irq_save() {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
    return flags;
}

/* 按保存值恢复 IF（原来就关中断就保持关闭）。 */
void io_irq_restore(unsigned long long flags) {
    if ((flags & (1ULL << 9)) != 0) {
        __asm__ volatile("sti" ::: "memory");
    }
}

class IoLockGuard {
public:
    explicit IoLockGuard(BlockDevice& dev) : dev_(dev) {
        unsigned long long spins = 0;
        for (;;) {
            const unsigned long long flags = io_irq_save();
            if (!__atomic_test_and_set(&dev_.io_lock, __ATOMIC_ACQUIRE)) {
                flags_ = flags;
                return;
            }
            io_irq_restore(flags);
            __asm__ volatile("pause");
            /* M36 诊断：关中断上下文自旋等锁过久说明持锁者被换出/死锁，
             * 打一行日志，避免整机静默无输出。 */
            if (++spins == 200000000ULL) {
                serial_write_str("[blk] io_lock spin stuck on ");
                serial_write_str(dev_.name);
                serial_write_str("\r\n");
            }
        }
    }

    ~IoLockGuard() {
        __atomic_clear(&dev_.io_lock, __ATOMIC_RELEASE);
        io_irq_restore(flags_);
    }

    IoLockGuard(const IoLockGuard&) = delete;
    IoLockGuard& operator=(const IoLockGuard&) = delete;

private:
    BlockDevice& dev_;
    unsigned long long flags_ = 0;
};

/* 块 I/O 运行时守护：所有块驱动都经由 blk_read/blk_write 这一层，
 * 因此驱动无需自己接入 Guardian。
 *   - 已隔离（Failed）的设备立即返回 -EIO，不再打到可能卡死的驱动；
 *   - 单次后端 I/O 超过 kIOTimeoutSeconds 记 Timeout 并尝试 recover，
 *     recover 失败会把驱动置为 Failed（reset 内部语义）；
 *   - 普通 I/O 错误只记 ErrorReturn，保持可观测性，不触发隔离。 */
constexpr unsigned kIOTimeoutSeconds = 5;

bool guardian_available(const BlockDevice& dev) {
    if (dev.guardian == wenkernel::guardian::kInvalidHandle) {
        return true;
    }
    return wenkernel::guardian::state(dev.guardian) != wenkernel::guardian::State::Failed;
}

/* 一次性故障注入：为显式测试 Guardian 的 recover→驱动 reset 路径而设，
 * 默认关闭；只在 guarded_io 入口消费一次。 */
bool s_fault_armed = false;

long guarded_io(BlockDevice& dev, uint64_t lba, void* buf, unsigned sectors, bool write) {
    if (!guardian_available(dev)) {
        dev.errors++;
        return -WENKERNEL_EIO;
    }
    if (s_fault_armed && dev.guardian != wenkernel::guardian::kInvalidHandle) {
        s_fault_armed = false;
        (void)wenkernel::guardian::report_fault(
            dev.guardian, wenkernel::guardian::FaultKind::ErrorReturn, -WENKERNEL_EIO,
            "injected block fault");
        (void)wenkernel::guardian::recover(dev.guardian);
        dev.errors++;
        return -WENKERNEL_EIO;
    }
    const unsigned long long start = wenkernel::time::timer_ticks();
    const long r = dev.io(dev.ctx, lba, buf, sectors, write);
    if (dev.guardian == wenkernel::guardian::kInvalidHandle) {
        return r;
    }
    if (r != 0) {
        (void)wenkernel::guardian::report_fault(
            dev.guardian, wenkernel::guardian::FaultKind::ErrorReturn, r,
            "block io failed");
        return r;
    }
    const unsigned long long elapsed = wenkernel::time::timer_ticks() - start;
    const unsigned long long limit =
        static_cast<unsigned long long>(kIOTimeoutSeconds) *
        wenkernel::time::timer_frequency();
    if (limit != 0 && elapsed > limit) {
        (void)wenkernel::guardian::report_fault(
            dev.guardian, wenkernel::guardian::FaultKind::Timeout, -110,
            "block io timeout");
        (void)wenkernel::guardian::recover(dev.guardian);
        dev.errors++;
        return -WENKERNEL_EIO;
    }
    (void)wenkernel::guardian::note_progress(dev.guardian);
    return r;
}

} // namespace

int blk_register(const char* name, uint64_t sector_count, unsigned sector_size,
                 BlkIoFn io, void* ctx) {
    if (io == nullptr || sector_count == 0 || sector_size != kSectorSize) {
        return -1;
    }
    for (unsigned i = 0; i < kMaxBlockDevices; i++) {
        if (s_devices[i].used) {
            continue;
        }
        BlockDevice& dev = s_devices[i];
        dev = BlockDevice{};
        if (!copy_name(dev.name, sizeof(dev.name), name)) {
            return -1;
        }
        dev.sector_count = sector_count;
        dev.sector_size = sector_size;
        dev.io = io;
        dev.ctx = ctx;
        dev.guardian = wenkernel::guardian::current_handle();
        dev.used = true;
        if (!wenkernel::wrc::account::block_registered()) {
            dev = BlockDevice{};
            return -1;
        }
        const int index = static_cast<int>(i);
        (void)wenkernel::guardian::track_resource(
            wenkernel::guardian::ResourceKind::DeviceHandle,
            static_cast<uint64_t>(index), release_tracked_block, ctx);
        /* M11.6：块设备注册即发 add uevent（无监听者时直接丢弃）。 */
        (void)wenkernel::device::uevent_emit_virtual(
            "add", "block", dev.name, "block", 254, index, "disk", nullptr, 0);
        return index;
    }
    return -1;
}

void blk_unregister(unsigned index) {
    if (index < kMaxBlockDevices && s_devices[index].used) {
        char name[sizeof(s_devices[index].name)];
        memcpy(name, s_devices[index].name, sizeof(name));
        name[sizeof(name) - 1] = 0;
        /* M14.1：先级联（分区回收上下文 / 磁盘带走自己的分区），再清槽位。
         * M14.3：loop 设备顺带关掉后备文件描述符。 */
        part_on_unregister(index);
        loop_on_unregister(index);
        s_devices[index] = BlockDevice{};
        wenkernel::wrc::account::block_unregistered();
        (void)wenkernel::device::uevent_emit_virtual(
            "remove", "block", name, "block", 254, static_cast<int>(index),
            "disk", nullptr, 0);
    }
}

unsigned blk_count() {
    unsigned count = 0;
    for (const BlockDevice& dev : s_devices) {
        if (dev.used) {
            count++;
        }
    }
    return count;
}

const BlockDevice* blk_at(unsigned index) {
    return device_at(index);
}

uint64_t blk_capacity_bytes(unsigned index) {
    const BlockDevice* dev = device_at(index);
    if (dev == nullptr) {
        return 0;
    }
    return dev->sector_count * static_cast<uint64_t>(dev->sector_size);
}

long blk_read(unsigned index, uint64_t offset, void* buf, unsigned long len) {
    BlockDevice* dev = device_at(index);
    if (dev == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    if (buf == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    if (len == 0) {
        return 0;
    }
    if (!guardian_available(*dev)) {
        dev->errors++;
        return -WENKERNEL_EIO;
    }

    const uint64_t capacity = blk_capacity_bytes(index);
    if (offset >= capacity) {
        return 0;
    }
    if (len > capacity - offset) {
        len = static_cast<unsigned long>(capacity - offset);
    }

    /* 整个传输循环（含部分扇区读-改-写与统计计数）都在每设备临界区内。 */
    IoLockGuard io_guard(*dev);

    unsigned char tmp[kSectorSize];
    unsigned long done = 0;
    while (done < len) {
        const uint64_t pos = offset + done;
        const uint64_t lba = pos / kSectorSize;
        const unsigned within = static_cast<unsigned>(pos % kSectorSize);
        if (within == 0 && len - done >= kSectorSize) {
            unsigned sectors = static_cast<unsigned>((len - done) / kSectorSize);
            if (sectors > kSectorsPerIo) {
                sectors = kSectorsPerIo;
            }
            const long r = guarded_io(*dev, lba,
                                      static_cast<unsigned char*>(buf) + done,
                                      sectors, false);
            if (r != 0) {
                dev->errors++;
                return done > 0 ? static_cast<long>(done) : r;
            }
            done += static_cast<unsigned long>(sectors) * kSectorSize;
            continue;
        }
        const unsigned chunk = (len - done) < (kSectorSize - within)
                                   ? static_cast<unsigned>(len - done)
                                   : (kSectorSize - within);
        const long r = guarded_io(*dev, lba, tmp, 1, false);
        if (r != 0) {
            dev->errors++;
            return done > 0 ? static_cast<long>(done) : r;
        }
        memcpy(static_cast<unsigned char*>(buf) + done, tmp + within, chunk);
        done += chunk;
    }
    dev->reads++;
    return static_cast<long>(done);
}

long blk_write(unsigned index, uint64_t offset, const void* buf, unsigned long len) {
    BlockDevice* dev = device_at(index);
    if (dev == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    if (buf == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    if (len == 0) {
        return 0;
    }
    if (!guardian_available(*dev)) {
        dev->errors++;
        return -WENKERNEL_EIO;
    }

    const uint64_t capacity = blk_capacity_bytes(index);
    if (offset >= capacity) {
        return 0;
    }
    if (len > capacity - offset) {
        len = static_cast<unsigned long>(capacity - offset);
    }

    /* 整个传输循环（含部分扇区读-改-写与统计计数）都在每设备临界区内。 */
    IoLockGuard io_guard(*dev);

    unsigned char tmp[kSectorSize];
    unsigned long done = 0;
    while (done < len) {
        const uint64_t pos = offset + done;
        const uint64_t lba = pos / kSectorSize;
        const unsigned within = static_cast<unsigned>(pos % kSectorSize);
        const unsigned char* src = static_cast<const unsigned char*>(buf) + done;

        if (within == 0 && len - done >= kSectorSize) {
            unsigned sectors = static_cast<unsigned>((len - done) / kSectorSize);
            if (sectors > kSectorsPerIo) {
                sectors = kSectorsPerIo;
            }
            const long r = guarded_io(*dev, lba,
                                      const_cast<unsigned char*>(src), sectors,
                                      true);
            if (r != 0) {
                dev->errors++;
                return done > 0 ? static_cast<long>(done) : r;
            }
            done += static_cast<unsigned long>(sectors) * kSectorSize;
            continue;
        }

        /* 部分扇区：先读出原内容，改写后整体写回。 */
        const unsigned chunk = (len - done) < (kSectorSize - within)
                                   ? static_cast<unsigned>(len - done)
                                   : (kSectorSize - within);
        long r = guarded_io(*dev, lba, tmp, 1, false);
        if (r == 0) {
            memcpy(tmp + within, src, chunk);
            r = guarded_io(*dev, lba, tmp, 1, true);
        }
        if (r != 0) {
            dev->errors++;
            return done > 0 ? static_cast<long>(done) : r;
        }
        done += chunk;
    }
    dev->writes++;
    return static_cast<long>(done);
}

namespace {

constexpr unsigned kTestSectors = 8;
unsigned char s_test_mem[kTestSectors * kSectorSize];

#if WENKERNEL_SELFTEST
long test_mem_io(void* /*ctx*/, uint64_t lba, void* buf, unsigned sectors, bool write) {
    if (lba + sectors > kTestSectors) {
        return -WENKERNEL_EIO;
    }
    if (write) {
        memcpy(s_test_mem + lba * kSectorSize, buf,
               static_cast<unsigned long>(sectors) * kSectorSize);
    } else {
        memcpy(buf, s_test_mem + lba * kSectorSize,
               static_cast<unsigned long>(sectors) * kSectorSize);
    }
    return 0;
}
#endif /* WENKERNEL_SELFTEST */

#if WENKERNEL_SELFTEST
long test_bad_io(void* /*ctx*/, uint64_t /*lba*/, void* /*buf*/, unsigned /*sectors*/,
                 bool /*write*/) {
    return -WENKERNEL_EIO;
}
#endif /* WENKERNEL_SELFTEST */

/* M14.2：FAT 后端自测用的擦写内存盘（3 MiB）。spc=1 格式化得到 FAT16、spc=2
 * 得到 FAT12，Rust 侧每次注册后就地格式化并跑完整语义回归（创建/写入/读回/
 * readdir/长名/子目录扩容/改名/截断/删除），不碰任何真实磁盘。 */
constexpr unsigned kFatTestSectors = 6144; /* 3 MiB */
unsigned char s_fat_test_mem[kFatTestSectors * kSectorSize];

#if WENKERNEL_SELFTEST
long fat_test_io(void* /*ctx*/, uint64_t lba, void* buf, unsigned sectors, bool write) {
    if (lba + sectors > kFatTestSectors) {
        return -WENKERNEL_EIO;
    }
    const unsigned long bytes = static_cast<unsigned long>(sectors) * kSectorSize;
    if (write) {
        memcpy(s_fat_test_mem + lba * kSectorSize, buf, bytes);
    } else {
        memcpy(buf, s_fat_test_mem + lba * kSectorSize, bytes);
    }
    return 0;
}
#endif /* WENKERNEL_SELFTEST */

/* M14.2：FAT32 自测盘。FAT32 按规范要求簇数 ≥ 65525，512 B 扇区下至少 ~33 MiB；
 * 摆成整块静态数组会把内核 .bss 撑大。这里用 4 KiB 块的稀疏后端：只有真正写过
 * 的块才从池里分配，没写过的读出来就是零（格式化这样一个卷实际只写引导扇区 +
 * 两份 FAT 的首扇区）。池耗尽时写返 -EIO，绝不静默丢数据。 */
constexpr unsigned kFat32TestSectors = 68000; /* 约 33 MiB 虚拟容量 */
constexpr unsigned kFat32ChunkSectors = 8;    /* 8 × 512 B = 4 KiB / 块 */
constexpr unsigned kFat32ChunkCount = 256;    /* 池 = 1 MiB */
constexpr unsigned kFat32ChunkTable = kFat32TestSectors / kFat32ChunkSectors;
unsigned char s_fat32_pool[kFat32ChunkCount * kFat32ChunkSectors * kSectorSize];
int s_fat32_map[kFat32ChunkTable];
unsigned s_fat32_used;

int fat32_chunk(uint64_t chunk, bool alloc) {
    if (chunk >= kFat32ChunkTable) {
        return -1;
    }
    const int mapped = s_fat32_map[chunk];
    if (mapped >= 0) {
        return mapped;
    }
    if (!alloc || s_fat32_used >= kFat32ChunkCount) {
        return -1;
    }
    const unsigned idx = s_fat32_used++;
    memset(s_fat32_pool + static_cast<unsigned long>(idx) * kFat32ChunkSectors * kSectorSize, 0,
           kFat32ChunkSectors * kSectorSize);
    s_fat32_map[chunk] = static_cast<int>(idx);
    return static_cast<int>(idx);
}

#if WENKERNEL_SELFTEST
long fat32_test_io(void* /*ctx*/, uint64_t lba, void* buf, unsigned sectors, bool write) {
    if (sectors == 0) {
        return 0;
    }
    if (lba >= kFat32TestSectors || sectors > static_cast<uint64_t>(kFat32TestSectors) - lba) {
        return -WENKERNEL_EIO;
    }
    unsigned char* p = static_cast<unsigned char*>(buf);
    uint64_t done = 0;
    while (done < sectors) {
        const uint64_t cur = lba + done;
        const unsigned in_chunk = static_cast<unsigned>(cur % kFat32ChunkSectors);
        unsigned n = kFat32ChunkSectors - in_chunk;
        if (n > sectors - static_cast<unsigned>(done)) {
            n = sectors - static_cast<unsigned>(done);
        }
        const unsigned long bytes = static_cast<unsigned long>(n) * kSectorSize;
        const int idx = fat32_chunk(cur / kFat32ChunkSectors, write);
        if (idx < 0) {
            if (write) {
                return -WENKERNEL_EIO; /* 池耗尽 */
            }
            memset(p, 0, bytes); /* 没写过的块读作零 */
        } else {
            unsigned char* dst = s_fat32_pool + static_cast<unsigned long>(idx) * kFat32ChunkSectors *
                                                     kSectorSize +
                                 static_cast<unsigned long>(in_chunk) * kSectorSize;
            if (write) {
                memcpy(dst, p, bytes);
            } else {
                memcpy(p, dst, bytes);
            }
        }
        p += bytes;
        done += n;
    }
    return 0; /* BlkIoFn 约定：0 = 成功，负值 = 错误 */
}
#endif /* WENKERNEL_SELFTEST */

bool bytes_equal(const unsigned char* a, const unsigned char* b, unsigned long len) {
    for (unsigned long i = 0; i < len; i++) {
        if (a[i] != b[i]) {
            return false;
        }
    }
    return true;
}

} // namespace

#if WENKERNEL_SELFTEST
bool blk_selftest() {
    memset(s_test_mem, 0, sizeof(s_test_mem));

    const int good = blk_register("testblk0", kTestSectors, kSectorSize, test_mem_io, nullptr);
    const int bad = blk_register("testbad0", kTestSectors, kSectorSize, test_bad_io, nullptr);
    if (good < 0 || bad < 0) {
        /* 只注销确实注册成功的槽位，避免误清运行期已存在的设备（如 vda）。 */
        if (bad >= 0) {
            blk_unregister(static_cast<unsigned>(bad));
        }
        if (good >= 0) {
            blk_unregister(static_cast<unsigned>(good));
        }
        return false;
    }
    const unsigned g = static_cast<unsigned>(good);
    const unsigned b = static_cast<unsigned>(bad);

    bool ok = blk_count() >= 2 && blk_at(g) != nullptr && blk_capacity_bytes(g) ==
                  static_cast<uint64_t>(kTestSectors) * kSectorSize;

    unsigned char wbuf[600];
    unsigned char rbuf[600];
    for (unsigned i = 0; i < sizeof(wbuf); i++) {
        wbuf[i] = static_cast<unsigned char>(i * 7 + 3);
    }

    /* 跨扇区、长度非整扇区的写，走读-改-写路径。 */
    ok = ok && blk_write(g, kSectorSize, wbuf, sizeof(wbuf)) ==
                   static_cast<long>(sizeof(wbuf));
    ok = ok && blk_read(g, kSectorSize, rbuf, sizeof(rbuf)) ==
                   static_cast<long>(sizeof(rbuf));
    ok = ok && bytes_equal(wbuf, rbuf, sizeof(wbuf));

    /* 未对齐偏移的短读写。 */
    ok = ok && blk_write(g, 513, wbuf, 8) == 8;
    memset(rbuf, 0, 16);
    ok = ok && blk_read(g, 513, rbuf, 8) == 8 && bytes_equal(wbuf, rbuf, 8);

    /* 越界夹取与 EOF。 */
    const uint64_t capacity = blk_capacity_bytes(g);
    ok = ok && blk_read(g, capacity - 100, rbuf, 500) == 100;
    ok = ok && blk_read(g, capacity, rbuf, 16) == 0;

    /* 后端错误向上传播为 -EIO。 */
    ok = ok && blk_write(b, 0, wbuf, kSectorSize) == -WENKERNEL_EIO;
    ok = ok && blk_at(b) != nullptr;

    blk_unregister(b);
    blk_unregister(g);
    ok = ok && blk_at(g) == nullptr && blk_at(b) == nullptr;
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

#if WENKERNEL_SELFTEST
int blk_selftest_rw(unsigned index) {
    const BlockDevice* dev = device_at(index);
    if (dev == nullptr) {
        return -1;
    }
    /* 取最后一个 LBA：避开开头的 MBR/GPT 主头与文件系统超级块；原内容最后
     * 会原样写回，真机 OS 盘上即便此处是 GPT 备份头扇区也不改动盘。 */
    const uint64_t lba = dev->sector_count > 1 ? dev->sector_count - 1 : 0;

    unsigned char orig[kSectorSize];
    unsigned char pat[kSectorSize];
    unsigned char back[kSectorSize];
    for (unsigned i = 0; i < sizeof(pat); i++) {
        pat[i] = static_cast<unsigned char>((i * 29 + 0x5A) & 0xFF);
    }

    const long n = static_cast<long>(kSectorSize);
    const uint64_t off = lba * kSectorSize;
    /* 先读原内容；读失败就不落任何写，盘保持原样。 */
    if (blk_read(index, off, orig, sizeof(orig)) != n) {
        return 0;
    }
    if (blk_write(index, off, pat, sizeof(pat)) != n) {
        return 0;
    }
    if (blk_read(index, off, back, sizeof(back)) != n ||
        !bytes_equal(pat, back, sizeof(pat))) {
        return 0;
    }
    /* 写回原内容并验证。若失败盘上可能残留 pattern，如实返回 FAIL，
     * 由上层日志暴露（这是任何写测试都无法消除的故障窗口）。 */
    if (blk_write(index, off, orig, sizeof(orig)) != n) {
        return 0;
    }
    memset(back, 0, sizeof(back));
    if (blk_read(index, off, back, sizeof(back)) != n ||
        !bytes_equal(orig, back, sizeof(orig))) {
        return 0;
    }
    return 1;
}
#endif /* WENKERNEL_SELFTEST */

#if WENKERNEL_SELFTEST
int blk_fault_recover_selftest() {
    bool any = false;
    bool ok = true;
    unsigned char buf[kSectorSize];
    for (unsigned i = 0; i < kMaxBlockDevices; i++) {
        BlockDevice& dev = s_devices[i];
        if (!dev.used || dev.guardian == wenkernel::guardian::kInvalidHandle) {
            continue;
        }
        any = true;
        s_fault_armed = true;
        const long injected = blk_read(i, 0, buf, kSectorSize);
        if (injected != -WENKERNEL_EIO) {
            s_fault_armed = false;
        }
        const long after = blk_read(i, 0, buf, kSectorSize);
        const bool pass =
            injected == -WENKERNEL_EIO && after == static_cast<long>(kSectorSize);
        serial_write_str("[blk] fault recover ");
        serial_write_str(dev.name);
        serial_puts_line(pass ? " -> PASS" : " -> FAIL");
        if (!pass) {
            ok = false;
        }
    }
    if (!any) {
        return -1;
    }
    return ok ? 1 : 0;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::blk

extern "C" unsigned wenkernel_blk_count(void) {
    return wenkernel::blk::blk_count();
}

extern "C" int wenkernel_blk_info(unsigned index, char* name, unsigned name_len,
                              unsigned long long* sector_count, unsigned* sector_size) {
    const wenkernel::blk::BlockDevice* dev = wenkernel::blk::blk_at(index);
    if (dev == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    if (name != nullptr && name_len > 0) {
        unsigned i = 0;
        while (i + 1 < name_len && dev->name[i] != '\0') {
            name[i] = dev->name[i];
            i++;
        }
        name[i] = '\0';
    }
    if (sector_count != nullptr) {
        *sector_count = dev->sector_count;
    }
    if (sector_size != nullptr) {
        *sector_size = dev->sector_size;
    }
    return 0;
}

extern "C" long wenkernel_blk_read(unsigned index, unsigned long long offset, void* buf,
                               unsigned long len) {
    return wenkernel::blk::blk_read(index, offset, buf, len);
}

extern "C" long wenkernel_blk_write(unsigned index, unsigned long long offset, const void* buf,
                                unsigned long len) {
    return wenkernel::blk::blk_write(index, offset, buf, len);
}

/* M11.12：jbd2 日志提交锁要「保存 IF → cli → 原子置位」，与 IoLockGuard 同一
 * 策略（内核不能靠关中断干等）。导出成独立符号供 rust/wenkernel-sys 调用。 */
extern "C" unsigned long long wenkernel_irq_save(void) { return wenkernel::blk::io_irq_save(); }

extern "C" void wenkernel_irq_restore(unsigned long long flags) {
    wenkernel::blk::io_irq_restore(flags);
}

/* M14.2：FAT 后端自测的临时内存盘（Rust 侧 rust/wenkernel-sys/src/fat.rs 用）。
 * 注册时清零，返回槽位号；自测结束由 Rust 侧 release 注销，不留在设备表里。 */
extern "C" int wenkernel_blk_fat_testdisk(void) {
    memset(wenkernel::blk::s_fat_test_mem, 0, sizeof(wenkernel::blk::s_fat_test_mem));
    return wenkernel::blk::blk_register("fatdisk0", wenkernel::blk::kFatTestSectors,
                                    wenkernel::blk::kSectorSize, wenkernel::blk::fat_test_io, nullptr);
}

extern "C" void wenkernel_blk_fat_testdisk_release(unsigned index) {
    wenkernel::blk::blk_unregister(index);
}

/* M14.2：FAT32 自测盘（稀疏后端，见 fat32_test_io 处的注释）。每次注册都重置
 * 块映射与池游标，同一个释放符号复用。 */
/* M20：只读 FS 自测的内存镜像盘。1 MiB 静态池，镜像由 Rust 侧构造后整体拷入；
 * 后端只读（写路径返回 -EROFS），避免自测把镜像改坏后误判。 */
namespace {
constexpr uint64_t kImageTestBytes = 1u << 20;
alignas(4096) unsigned char s_image_test_mem[kImageTestBytes];

#if WENKERNEL_SELFTEST
long image_test_io(void* /*ctx*/, uint64_t lba, void* buf, unsigned sectors, bool write) {
    if (write) {
        return -WENKERNEL_EROFS;
    }
    const uint64_t off = lba * wenkernel::blk::kSectorSize;
    if (off >= kImageTestBytes) {
        return -WENKERNEL_EIO;
    }
    uint64_t len = static_cast<uint64_t>(sectors) * wenkernel::blk::kSectorSize;
    if (off + len > kImageTestBytes) {
        len = kImageTestBytes - off;
    }
    memcpy(buf, s_image_test_mem + off, static_cast<unsigned long>(len));
    return 0;
}
#endif /* WENKERNEL_SELFTEST */
} // namespace

extern "C" int wenkernel_blk_testimage_register(const void* data, unsigned long len) {
    if (data == nullptr || len == 0 || len > kImageTestBytes) {
        return -WENKERNEL_EINVAL;
    }
    memset(s_image_test_mem, 0, sizeof(s_image_test_mem));
    memcpy(s_image_test_mem, data, len);
    const uint64_t sectors =
        (static_cast<uint64_t>(len) + wenkernel::blk::kSectorSize - 1) / wenkernel::blk::kSectorSize;
    return wenkernel::blk::blk_register("imgtest0", sectors, wenkernel::blk::kSectorSize,
                                    image_test_io, nullptr);
}

extern "C" void wenkernel_blk_testimage_release(unsigned index) {
    wenkernel::blk::blk_unregister(index);
}

extern "C" int wenkernel_blk_fat32_testdisk(void) {
    memset(wenkernel::blk::s_fat32_map, 0xFF, sizeof(wenkernel::blk::s_fat32_map));
    wenkernel::blk::s_fat32_used = 0;
    return wenkernel::blk::blk_register("fat32dsk0", wenkernel::blk::kFat32TestSectors,
                                    wenkernel::blk::kSectorSize, wenkernel::blk::fat32_test_io, nullptr);
}

/* ── M20.8：Ceph RBD 的块设备注册钩子 ───────────────────────────────────
 * ceph.rs 是 Rust 侧的 RBD 客户端，它不能直接调用 C++ 的 blk_register（跨语言
 * 只走 extern "C"），所以这里把 blk_register 包成符合 RbdRegisterFn 形态的
 * 函数指针，由启动链经 wenkernel_blk_install_rbd_hook() 交过去。 */
namespace {

int rbd_register_hook(const unsigned char* name, uint64_t sectors, uint32_t sector_size,
                      long (*io)(void*, uint64_t, void*, unsigned, bool), void* ctx) {
    if (name == nullptr || io == nullptr || sector_size != wenkernel::blk::kSectorSize) {
        return -WENKERNEL_EINVAL;
    }
    return wenkernel::blk::blk_register(reinterpret_cast<const char*>(name), sectors, sector_size, io,
                                    ctx);
}

} // namespace

extern "C" void wenkernel_rbd_set_register_hook(
    int (*hook)(const unsigned char*, uint64_t, uint32_t,
                long (*)(void*, uint64_t, void*, unsigned, bool), void*));

extern "C" void wenkernel_blk_install_rbd_hook(void) { wenkernel_rbd_set_register_hook(rbd_register_hook); }


