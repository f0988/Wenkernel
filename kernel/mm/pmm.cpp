/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/mm/pmm.h"
#include "kernel/mm/memmap.h"
#include "kernel/res/wrc_account.h"
#include "config/serial.h"

extern "C" char kernel_start[];
extern "C" char kernel_end[];

namespace wenkernel::mm {

namespace {

constexpr unsigned MAX_ORDER = WENKERNEL_PMM_MAX_ORDER;
constexpr uint64_t MAX_PAGES = 1ULL << 20; /* 4 GiB / 4 KiB，管理上限 */

constexpr uint32_t bitmap_words() {
    uint32_t total = 0;
    for (unsigned o = 0; o <= MAX_ORDER; o++) {
        total += static_cast<uint32_t>((MAX_PAGES >> o) / 64);
    }
    return total;
}
constexpr uint32_t BITMAP_WORDS = bitmap_words();

uint64_t s_bitmap[BITMAP_WORDS];
uint32_t s_off[MAX_ORDER + 1];      /* 每阶位图在 s_bitmap 中的起始字偏移 */

uint64_t s_total_pages = 0;         /* 受管页数（受 MAX_PAGES 限制） */
uint64_t s_free_pages = 0;          /* 空闲页数（4 KiB 计） */

uint64_t s_kernel_start = 0;
uint64_t s_kernel_end = 0;

/* M11 SMP：buddy 位图是全局共享状态。此前只有单 CPU 的隐式串行保证，
 * 一旦两个 CPU 同时 pop_free/push 同一个块，就会把同一物理页发给两个
 * 所有者。锁策略与 blk 的 IoLockGuard 一致：关中断后再 trylock，失败
 * 就开中断 + pause 自旋（避免在关中断状态下长时间等待）。
 * 记账（wrc::account）与串口输出都在锁外进行——模块实现可能自己分配
 * 内存或阻塞，放在锁内会造成重入/长临界区。 */
int s_pmm_lock = 0;

inline unsigned long long pmm_irq_save() {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags) : : "memory");
    __asm__ volatile("cli" ::: "memory");
    return flags;
}

inline void pmm_irq_restore(unsigned long long flags) {
    if ((flags & (1ULL << 9)) != 0) {
        __asm__ volatile("sti" ::: "memory");
    }
}

inline unsigned long long pmm_lock_acquire() {
    unsigned long long spins = 0;
    for (;;) {
        const unsigned long long flags = pmm_irq_save();
        if (!__atomic_test_and_set(&s_pmm_lock, __ATOMIC_ACQUIRE)) {
            return flags;
        }
        pmm_irq_restore(flags);
        __asm__ volatile("pause" ::: "memory");
        if (++spins == 200000000ULL) {
            serial_write_str("[pmm] lock spin stuck\r\n");
        }
    }
}

inline void pmm_lock_release(unsigned long long flags) {
    __atomic_store_n(&s_pmm_lock, 0, __ATOMIC_RELEASE);
    pmm_irq_restore(flags);
}

/* [dbg] 分配/释放历史环形缓冲：定位物理页被双重所有者占用的第一因。 */
struct PmEvent {
    uint64_t phys;
    const char* tag;   /* 调用点标签（静态字符串） */
    unsigned order;
    bool alloc;
};
constexpr unsigned PM_HISTORY = 512;
PmEvent s_history[PM_HISTORY];
unsigned s_history_next = 0;
bool s_history_on = false;   /* pmm_init 的全量灌入不记录 */

void history_record(uint64_t phys, unsigned order, bool alloc, const char* tag) {
    if (!s_history_on) {
        return;
    }
    PmEvent& e = s_history[s_history_next];
    e.phys = phys;
    e.order = order;
    e.alloc = alloc;
    e.tag = tag;
    s_history_next = (s_history_next + 1) % PM_HISTORY;
}

/* 回溯打印 phys 最近的历史事件（最多 8 条，最新在前）。 */
void history_dump(uint64_t phys) {
    serial_write_str("[pmm] history of phys=");
    serial_write_hex(phys);
    serial_puts_line(":");
    unsigned shown = 0;
    for (unsigned step = 1; step <= PM_HISTORY && shown < 8; ++step) {
        const unsigned idx = (s_history_next + PM_HISTORY - step) % PM_HISTORY;
        const PmEvent& e = s_history[idx];
        if (e.phys != phys) {
            continue;
        }
        serial_write_str("[pmm]   ");
        serial_write_dec(shown);
        serial_write_str(": ");
        serial_write_str(e.alloc ? "alloc " : "release ");
        serial_write_str(e.tag != nullptr ? e.tag : "(null)");
        serial_write_str(" order=");
        serial_write_dec(e.order);
        serial_puts_line("");
        ++shown;
    }
    if (shown == 0) {
        serial_puts_line("[pmm]   (no recorded history)");
    }
}

inline uint64_t block_count(unsigned order) {
    return s_total_pages >> order;
}

inline bool bit_get(unsigned order, uint64_t index) {
    return (s_bitmap[s_off[order] + (index >> 6)] >> (index & 63)) & 1ULL;
}

inline void bit_set(unsigned order, uint64_t index, bool value) {
    uint64_t* word = &s_bitmap[s_off[order] + (index >> 6)];
    uint64_t mask = 1ULL << (index & 63);
    if (value) {
        *word |= mask;
    } else {
        *word &= ~mask;
    }
}

bool pop_free(unsigned order, uint64_t* out_index) {
    uint64_t count = block_count(order);
    uint64_t words = (count + 63) >> 6;
    for (uint64_t w = 0; w < words; w++) {
        uint64_t value = s_bitmap[s_off[order] + w];
        if (value != 0) {
            unsigned bit = static_cast<unsigned>(__builtin_ctzll(value));
            uint64_t index = (w << 6) + bit;
            if (index >= count) {
                return false;
            }
            bit_set(order, index, false);
            return *out_index = index, true;
        }
    }
    return false;
}

/* M29：与 pop_free 相同，但只接受整块结束地址 <= limit 的块。
 * Linux .ko 必须落在恒等映射低地址区（否则 -mcmodel=kernel 的
 * R_X86_64_PC32 到内核符号会超出 32 位范围）。 */
bool pop_free_below(unsigned order, uint64_t limit, uint64_t* out_index) {
    const uint64_t block = 1ULL << (WENKERNEL_PAGE_SHIFT + order);
    uint64_t count = block_count(order);
    uint64_t words = (count + 63) >> 6;
    for (uint64_t w = 0; w < words; w++) {
        uint64_t value = s_bitmap[s_off[order] + w];
        while (value != 0) {
            unsigned bit = static_cast<unsigned>(__builtin_ctzll(value));
            uint64_t index = (w << 6) + bit;
            if (index >= count) {
                return false;
            }
            const uint64_t phys = index * block;
            if (phys + block <= limit) {
                bit_set(order, index, false);
                *out_index = index;
                return true;
            }
            value &= value - 1; /* 该块在 limit 之上，试同字里的下一块 */
        }
    }
    return false;
}

bool is_reserved(uint64_t addr) {
    if (addr < 0x100000ULL) {
        return true;
    }
    if (addr >= s_kernel_start && addr < s_kernel_end) {
        return true;
    }
    return false;
}

} // namespace

void pmm_init(void) {
    uint32_t off = 0;
    for (unsigned o = 0; o <= MAX_ORDER; o++) {
        s_off[o] = off;
        off += static_cast<uint32_t>((MAX_PAGES >> o) / 64);
    }
    for (uint32_t i = 0; i < BITMAP_WORDS; i++) {
        s_bitmap[i] = 0;
    }
    s_free_pages = 0;

    s_kernel_start = reinterpret_cast<uint64_t>(kernel_start);
    s_kernel_end = (reinterpret_cast<uint64_t>(kernel_end) + WENKERNEL_PAGE_SIZE - 1)
                   & ~(WENKERNEL_PAGE_SIZE - 1);

    uint64_t highest = 0;
    for (unsigned i = 0; i < memmap_count(); i++) {
        const MemRegion* r = memmap_region(i);
        if (r->type == MemType::Usable) {
            uint64_t end = r->base + r->size;
            if (end > highest) {
                highest = end;
            }
        }
    }
    s_total_pages = highest >> WENKERNEL_PAGE_SHIFT;
    if (s_total_pages > MAX_PAGES) {
        s_total_pages = MAX_PAGES;
    }

    for (unsigned i = 0; i < memmap_count(); i++) {
        const MemRegion* r = memmap_region(i);
        if (r->type != MemType::Usable) {
            continue;
        }
        uint64_t start = (r->base + WENKERNEL_PAGE_SIZE - 1) & ~(WENKERNEL_PAGE_SIZE - 1);
        uint64_t end = (r->base + r->size) & ~(WENKERNEL_PAGE_SIZE - 1);
        for (uint64_t addr = start; addr + WENKERNEL_PAGE_SIZE <= end; addr += WENKERNEL_PAGE_SIZE) {
            if ((addr >> WENKERNEL_PAGE_SHIFT) >= s_total_pages) {
                break;
            }
            if (is_reserved(addr)) {
                continue;
            }
            pmm_release_pages(addr, 0);
        }
    }

    s_history_next = 0;
    s_history_on = true;
}

uint64_t pmm_alloc_pages(unsigned order) {
    return pmm_alloc_pages_tag(order, "?");
}

uint64_t pmm_alloc_pages_tag(unsigned order, const char* tag) {
    if (order > MAX_ORDER) {
        return 0;
    }
    const uint64_t charged_bytes =
        (1ULL << order) * WENKERNEL_PAGE_SIZE;
    if (!wenkernel::wrc::account::memory_alloc(charged_bytes)) {
        return 0;
    }
    unsigned o = order;
    uint64_t index = 0;
    const unsigned long long flags = pmm_lock_acquire();
    for (; o <= MAX_ORDER; o++) {
        if (pop_free(o, &index)) {
            break;
        }
    }
    if (o > MAX_ORDER) {
        pmm_lock_release(flags);
        wenkernel::wrc::account::memory_free(charged_bytes);
        return 0;
    }
    for (; o > order; o--) {
        uint64_t buddy = (index << 1) + 1;
        bit_set(o - 1, buddy, true);
        index <<= 1;
    }
    s_free_pages -= 1ULL << order;
    uint64_t phys = index << (WENKERNEL_PAGE_SHIFT + order);
    history_record(phys, order, true, tag);
    pmm_lock_release(flags);
    return phys;
}

uint64_t pmm_alloc_pages_below(uint64_t limit, unsigned order) {
    if (order > MAX_ORDER) {
        return 0;
    }
    const uint64_t charged_bytes =
        (1ULL << order) * WENKERNEL_PAGE_SIZE;
    if (!wenkernel::wrc::account::memory_alloc(charged_bytes)) {
        return 0;
    }
    unsigned o = order;
    uint64_t index = 0;
    const unsigned long long flags = pmm_lock_acquire();
    for (; o <= MAX_ORDER; o++) {
        if (pop_free_below(o, limit, &index)) {
            break;
        }
    }
    if (o > MAX_ORDER) {
        pmm_lock_release(flags);
        wenkernel::wrc::account::memory_free(charged_bytes);
        return 0;
    }
    for (; o > order; o--) {
        uint64_t buddy = (index << 1) + 1;
        bit_set(o - 1, buddy, true);
        index <<= 1;
    }
    s_free_pages -= 1ULL << order;
    uint64_t phys = index << (WENKERNEL_PAGE_SHIFT + order);
    history_record(phys, order, true, "mod:low");
    pmm_lock_release(flags);
    return phys;
}

void pmm_release_pages(uint64_t phys, unsigned order) {
    pmm_release_pages_tag(phys, order, "?");
}

void pmm_release_pages_tag(uint64_t phys, unsigned order, const char* tag) {
    if (order > MAX_ORDER) {
        return;
    }
    /* 块地址必须按块大小对齐，否则 index = page >> order 会把一次释放
     * 记到「包含该地址的那个块」上，而那个块可能仍被别的所有者使用。 */
    const uint64_t block_bytes = 1ULL << (WENKERNEL_PAGE_SHIFT + order);
    if ((phys & (block_bytes - 1)) != 0) {
        serial_write_str("[pmm] MISALIGNED RELEASE phys=");
        serial_write_hex(phys);
        serial_write_str(" order=");
        serial_write_dec(order);
        serial_write_str(" tag=");
        serial_write_str(tag != nullptr ? tag : "(null)");
        serial_puts_line(" (ignored)");
        return;
    }
    uint64_t page = phys >> WENKERNEL_PAGE_SHIFT;
    uint64_t index = page >> order;
    if (index >= block_count(order)) {
        return; /* 超出受管范围的物理地址，静默忽略（防御） */
    }

    const unsigned long long flags = pmm_lock_acquire();
    /* Double-free 审计：同一物理块被释放两次会让 buddy 位图进入
     * 「重叠 free 块」状态，后续分配会把同一物理页发给两个所有者
     * （典型症状：用户 ELF 段数据覆盖另一进程的页表页）。 */
    if (bit_get(order, index)) {
        pmm_lock_release(flags);
        serial_write_str("[pmm] DOUBLE RELEASE phys=");
        serial_write_hex(phys);
        serial_write_str(" order=");
        serial_write_dec(order);
        serial_puts_line(" (ignored)");
        history_record(phys, order, false, tag);
        history_dump(phys); /* 串口输出在锁外，避免长时间关中断 */
        return;
    }
    history_record(phys, order, false, tag);
    s_free_pages += 1ULL << order;

    unsigned o = order;
    while (o < MAX_ORDER) {
        uint64_t buddy = index ^ 1ULL;
        if (buddy >= block_count(o) || !bit_get(o, buddy)) {
            break;
        }
        bit_set(o, index, false);
        bit_set(o, buddy, false);
        o++;
        index >>= 1;
    }
    bit_set(o, index, true);
    pmm_lock_release(flags);

    wenkernel::wrc::account::memory_free(block_bytes);
}

uint64_t pmm_total_bytes(void) {
    return s_total_pages << WENKERNEL_PAGE_SHIFT;
}

uint64_t pmm_free_bytes(void) {
    return __atomic_load_n(&s_free_pages, __ATOMIC_ACQUIRE) << WENKERNEL_PAGE_SHIFT;
}

unsigned pmm_max_order(void) {
    return MAX_ORDER;
}

#if WENKERNEL_SELFTEST
bool pmm_selftest(void) {
    const uint64_t free_before = pmm_free_bytes();

    uint64_t a = pmm_alloc_pages(0);
    uint64_t b = pmm_alloc_pages(2); /* 4 页 */
    uint64_t c = pmm_alloc_pages(0);

    bool ok = a != 0 && b != 0 && c != 0;
    ok = ok && ((b & ((4ULL * WENKERNEL_PAGE_SIZE) - 1)) == 0);
    ok = ok && (a != b) && (a != c) && (b != c);

    if (a) pmm_release_pages(a, 0);
    if (b) pmm_release_pages(b, 2);
    if (c) pmm_release_pages(c, 0);

    const uint64_t free_after = pmm_free_bytes();
    ok = ok && (free_after == free_before);

    serial_write_str("[pmm] selftest: order0=");
    serial_write_hex(a);
    serial_write_str(" order2=");
    serial_write_hex(b);
    serial_write_str(" free_restored=");
    serial_write_str(free_after == free_before ? "yes" : "no");
    serial_write_str(" -> ");
    serial_write_str(ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::mm


