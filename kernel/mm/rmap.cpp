/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/mm/rmap.h"

#include "kernel/mm/pmm.h"
#include "config/serial.h"

/* 反向映射表（M16.1）。
 *
 * 结构：8192 个桶（u32 头下标）+ 32768 条表项（32 B/条）→ 约 1 MiB .bss。
 * 桶键取物理页号，因此「查某物理页的全部映射」只需走一条链；插入/摘除
 * 是链表头插与遍历摘链，没有分配、没有锁。表项池满时 s_overflow++ 并
 * 放弃登记（调用方据此知道 RMAP 不完整，但正确性不受影响）。
 *
 * 表项带 idx+1 编码（0 表示链结束），避免用 0 当有效下标。 */

namespace wenkernel::mm {

namespace {

constexpr unsigned kBuckets = 1u << 13;
constexpr unsigned kEntries = 1u << 15;
constexpr unsigned kSnapshotMax = 32;

struct Entry {
    uint64_t phys;
    uint64_t root;
    uint64_t va;
    uint32_t next; /* 下一个表项下标 + 1；0 = 链结束 */
    uint32_t free_next;
};

uint32_t s_bucket[kBuckets];
Entry s_entry[kEntries];
uint32_t s_free_head = 0; /* 空闲链头（下标 + 1）；0 = 用尽 */
unsigned s_used = 0;
unsigned long long s_overflow = 0;

inline unsigned bucket_of(uint64_t phys) {
    return static_cast<unsigned>((phys >> WENKERNEL_PAGE_SHIFT) & (kBuckets - 1));
}

void build_free_list() {
    for (unsigned i = 0; i < kEntries; i++) {
        s_entry[i].phys = 0;
        s_entry[i].root = 0;
        s_entry[i].va = 0;
        s_entry[i].next = 0;
        s_entry[i].free_next = (i + 1 < kEntries) ? (i + 2) : 0;
    }
    for (unsigned i = 0; i < kBuckets; i++) {
        s_bucket[i] = 0;
    }
    s_free_head = kEntries > 0 ? 1 : 0;
    s_used = 0;
    s_overflow = 0;
}

/* 静态初始化：.bss 全零时 s_free_head == 0 会被误判成「池已尽」，
 * 因此第一次进入时惰性建链（不需要显式 init 调用也能工作）。 */
bool s_ready = false;

inline void ensure_ready() {
    if (!s_ready) {
        build_free_list();
        s_ready = true;
    }
}

uint32_t alloc_entry() {
    const uint32_t head = s_free_head;
    if (head == 0) {
        return 0;
    }
    const unsigned idx = head - 1;
    s_free_head = s_entry[idx].free_next;
    s_used++;
    return head;
}

void free_entry(unsigned idx) {
    s_entry[idx].phys = 0;
    s_entry[idx].root = 0;
    s_entry[idx].va = 0;
    s_entry[idx].next = 0;
    s_entry[idx].free_next = s_free_head;
    s_free_head = idx + 1;
    if (s_used > 0) {
        s_used--;
    }
}

} // namespace

void rmap_init(void) {
    build_free_list();
    s_ready = true;
}

bool rmap_add(uint64_t phys, uint64_t root, uint64_t va) {
    if (phys == 0) {
        return false;
    }
    ensure_ready();
    const unsigned b = bucket_of(phys);
    for (uint32_t cur = s_bucket[b]; cur != 0; cur = s_entry[cur - 1].next) {
        const Entry& e = s_entry[cur - 1];
        if (e.phys == phys && e.root == root && e.va == va) {
            return true; /* 已登记（重复桩点） */
        }
    }
    const uint32_t slot = alloc_entry();
    if (slot == 0) {
        s_overflow++;
        return false;
    }
    Entry& e = s_entry[slot - 1];
    e.phys = phys;
    e.root = root;
    e.va = va;
    e.next = s_bucket[b];
    s_bucket[b] = slot;
    return true;
}

bool rmap_remove(uint64_t phys, uint64_t root, uint64_t va) {
    if (phys == 0 || !s_ready) {
        return false;
    }
    const unsigned b = bucket_of(phys);
    uint32_t prev = 0;
    for (uint32_t cur = s_bucket[b]; cur != 0; cur = s_entry[cur - 1].next) {
        Entry& e = s_entry[cur - 1];
        if (e.phys == phys && e.root == root && e.va == va) {
            if (prev == 0) {
                s_bucket[b] = e.next;
            } else {
                s_entry[prev - 1].next = e.next;
            }
            free_entry(cur - 1);
            return true;
        }
        prev = cur;
    }
    return false;
}

int rmap_remove_root(uint64_t root) {
    if (!s_ready) {
        return 0;
    }
    int removed = 0;
    for (unsigned b = 0; b < kBuckets; b++) {
        uint32_t prev = 0;
        uint32_t cur = s_bucket[b];
        while (cur != 0) {
            Entry& e = s_entry[cur - 1];
            const uint32_t next = e.next;
            if (e.root == root) {
                if (prev == 0) {
                    s_bucket[b] = next;
                } else {
                    s_entry[prev - 1].next = next;
                }
                free_entry(cur - 1);
                removed++;
            } else {
                prev = cur;
            }
            cur = next;
        }
    }
    return removed;
}

int rmap_count(uint64_t phys) {
    if (phys == 0 || !s_ready) {
        return 0;
    }
    int n = 0;
    for (uint32_t cur = s_bucket[bucket_of(phys)]; cur != 0; cur = s_entry[cur - 1].next) {
        if (s_entry[cur - 1].phys == phys) {
            n++;
        }
    }
    return n;
}

int rmap_foreach(uint64_t phys, RmapCallback cb, void* ctx) {
    if (phys == 0 || cb == nullptr || !s_ready) {
        return 0;
    }
    /* 先快照：回调会经 pagetable 桩点摘除表项，直接边走边回调会踩到已释放项。 */
    uint64_t roots[kSnapshotMax];
    uint64_t vas[kSnapshotMax];
    unsigned n = 0;
    for (uint32_t cur = s_bucket[bucket_of(phys)]; cur != 0 && n < kSnapshotMax;
         cur = s_entry[cur - 1].next) {
        const Entry& e = s_entry[cur - 1];
        if (e.phys == phys) {
            roots[n] = e.root;
            vas[n] = e.va;
            n++;
        }
    }
    int called = 0;
    for (unsigned i = 0; i < n; i++) {
        called++;
        if (!cb(ctx, roots[i], vas[i])) {
            break;
        }
    }
    return called;
}

unsigned long long rmap_entry_count(void) {
    return s_used;
}

unsigned long long rmap_overflow_count(void) {
    return s_overflow;
}

#if WENKERNEL_SELFTEST
bool rmap_selftest(void) {
    serial_puts_line("[rmap] self-test");
    rmap_init();

    bool ok = true;
    const uint64_t pa = 0x200000; /* 单纯的键值，不触碰真实内存 */
    const uint64_t root_a = 0x1000;
    const uint64_t root_b = 0x2000;

    if (!rmap_add(pa, root_a, 0x400000) || !rmap_add(pa, root_a, 0x401000) ||
        !rmap_add(pa, root_b, 0x500000)) {
        serial_puts_line("[rmap] FAIL: add");
        ok = false;
    }
    if (rmap_count(pa) != 3) {
        serial_puts_line("[rmap] FAIL: count != 3");
        ok = false;
    }
    if (!rmap_add(pa, root_a, 0x400000) || rmap_count(pa) != 3) {
        serial_puts_line("[rmap] FAIL: duplicate add not deduped");
        ok = false;
    }
    if (!rmap_remove(pa, root_a, 0x401000) || rmap_count(pa) != 2) {
        serial_puts_line("[rmap] FAIL: remove");
        ok = false;
    }
    if (rmap_remove(pa, root_a, 0x401000)) {
        serial_puts_line("[rmap] FAIL: double remove succeeded");
        ok = false;
    }
    if (rmap_remove_root(root_b) != 1 || rmap_count(pa) != 1) {
        serial_puts_line("[rmap] FAIL: remove_root");
        ok = false;
    }
    /* rmap_remove 成功摘除返回 true；这里要摘掉最后一条并确认计数归零。 */
    if (!rmap_remove(pa, root_a, 0x400000) || rmap_count(pa) != 0) {
        serial_puts_line("[rmap] FAIL: cleanup");
        ok = false;
    }

    /* 池耗尽必须优雅失败（返回 false，不写坏内存）。 */
    rmap_init();
    unsigned added = 0;
    for (unsigned i = 0; i < kEntries + 8; i++) {
        if (rmap_add(pa + i * 0x1000ULL, root_a, 0x10000000ULL + i * 0x1000ULL)) {
            added++;
        }
    }
    if (added > kEntries) {
        serial_puts_line("[rmap] FAIL: pool overflowed entry count");
        ok = false;
    }
    if (rmap_overflow_count() == 0) {
        serial_puts_line("[rmap] FAIL: overflow not counted");
        ok = false;
    }
    rmap_init();

    if (ok) {
        serial_puts_line("[rmap] self-test -> PASS");
    } else {
        serial_puts_line("[rmap] self-test -> FAIL");
    }
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::mm

