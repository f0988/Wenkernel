/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/mm/mmrange.h"

#include "kernel/mm/pmm.h"
#include "config/serial.h"

/* 区间属性表（M16.1）。2048 条 * 32 B ≈ 64 KiB .bss。
 * 语义见 mmrange.h；所有坐标按页对齐（调用方保证，实现再兜一次底），
 * 半开区间 [start,end)。
 *
 * 两条不变式（改这个文件时先确认它们还成立）：
 *   1) 同 root 的条目互不重叠：apply 只做「在 start/end 处切分」+「往空洞
 *      里新建」，从不覆盖已有条目的一部分；merge 只吸首尾相接的邻居。
 *   2) 不存在 bits==0 的条目：merge_root 末尾统一回收，所以「全清空后
 *      mmrange_present() == false」靠这条撑住。 */

namespace wenkernel::mm {

namespace {

constexpr unsigned kMaxRanges = 2048;

struct Range {
    uint64_t root;
    uint64_t start;
    uint64_t end;
    uint32_t bits;
    bool used;
};

Range s_ranges[kMaxRanges];
unsigned s_count = 0;
unsigned long long s_overflow = 0;

Range* slot_alloc() {
    for (unsigned i = 0; i < kMaxRanges; i++) {
        if (!s_ranges[i].used) {
            s_ranges[i].used = true;
            s_ranges[i].root = 0;
            s_ranges[i].start = 0;
            s_ranges[i].end = 0;
            s_ranges[i].bits = 0;
            s_count++;
            return &s_ranges[i];
        }
    }
    s_overflow++;
    return nullptr;
}

void slot_free(Range* r) {
    if (r == nullptr || !r->used) {
        return;
    }
    r->used = false;
    r->root = 0;
    r->start = 0;
    r->end = 0;
    r->bits = 0;
    if (s_count > 0) {
        s_count--;
    }
}

/* 区间表的坐标恒为页粒度：调用方（uspace.cpp 的 mm_range_args）已对齐，
 * 这里再兜一次底，避免非对齐入参让 query/locked_bytes 的页面口径漂移。 */
void align_span(uint64_t* start, uint64_t* end) {
    constexpr uint64_t kRangePage = 4096;
    *start &= ~(kRangePage - 1);
    if ((*end & (kRangePage - 1)) != 0) {
        const uint64_t rounded = *end + (kRangePage - (*end & (kRangePage - 1)));
        *end = (rounded < *end) ? (~static_cast<uint64_t>(0) & ~(kRangePage - 1)) : rounded;
    }
}

/* 同 root 的条目互不重叠（见 mmrange_apply 的切分+填空洞策略），
 * 所以覆盖 va 的条目至多一条。 */
const Range* find_cover(uint64_t root, uint64_t va) {
    for (unsigned i = 0; i < kMaxRanges; i++) {
        const Range& r = s_ranges[i];
        if (!r.used || r.root != root) {
            continue;
        }
        if (va >= r.start && va < r.end) {
            return &r;
        }
    }
    return nullptr;
}

/* va 是否严格落在某条目内部（即 split_at 真的会切一刀）。
 * 与 find_cover 的区别：va 正好等于条目边界时不需要切分。 */
bool has_strict_cover(uint64_t root, uint64_t va) {
    for (unsigned i = 0; i < kMaxRanges; i++) {
        const Range& r = s_ranges[i];
        if (!r.used || r.root != root) {
            continue;
        }
        if (va > r.start && va < r.end) {
            return true;
        }
    }
    return false;
}

/* 从 cursor 之后最近的一条条目起点（起点严格大于 cursor），
 * 超过 limit 或没有就返回 limit。用来跳过一个未覆盖的空洞。 */
uint64_t next_start_after(uint64_t root, uint64_t cursor, uint64_t limit) {
    uint64_t best = limit;
    for (unsigned i = 0; i < kMaxRanges; i++) {
        const Range& r = s_ranges[i];
        if (!r.used || r.root != root) {
            continue;
        }
        if (r.start > cursor && r.start < best) {
            best = r.start;
        }
    }
    return best;
}

/* [start,end) 内未被现有条目覆盖的空洞个数。置位时要给每个空洞新建一条，
 * 先数出来才能做「池不够就整次放弃」的原子性预检。 */
unsigned count_gaps(uint64_t root, uint64_t start, uint64_t end) {
    unsigned gaps = 0;
    uint64_t cursor = start;
    while (cursor < end) {
        const Range* cover = find_cover(root, cursor);
        if (cover != nullptr) {
            cursor = cover->end; /* 覆盖段整段跳过，cover->end > cursor 保证推进 */
            continue;
        }
        cursor = next_start_after(root, cursor, end); /* 跳过一个空洞，必 > cursor */
        gaps++;
    }
    return gaps;
}

/* 把包含 va 的条目在 va 处切成两段（va 严格落在条目内部时）。
 * mmrange_apply 已按 need 预检过容量，正常不会失败；失败表示表满，
 * 调用方放弃整次操作并把 mmrange_apply 的 false 当 -ENOMEM 处理。 */
bool split_at(uint64_t root, uint64_t va) {
    for (unsigned i = 0; i < kMaxRanges; i++) {
        Range& r = s_ranges[i];
        if (!r.used || r.root != root) {
            continue;
        }
        if (va <= r.start || va >= r.end) {
            continue;
        }
        Range* tail = slot_alloc();
        if (tail == nullptr) {
            return false;
        }
        tail->root = r.root;
        tail->start = va;
        tail->end = r.end;
        tail->bits = r.bits;
        r.end = va;
        return true;
    }
    return true;
}

bool same_bits(uint32_t a, uint32_t b) {
    return a == b;
}

/* 合并同根、同属性、首尾相接的相邻区间（只在该根内做，条目少，O(n^2) 可接受）。
 *
 * 必须多趟扫到不再变化：一趟里 a 的边界会被拉长/前伸，之前已经跳过的 j
 * 可能因此变成新的邻居（例如 A[0,10) B[20,30) C[10,20)：消掉 C 后 A 变
 * [0,20) 才和 B 相邻）。每合并一次 s_count 减 1，所以趟数有界。 */
void merge_root(uint64_t root) {
    bool again = true;
    while (again) {
        again = false;
        for (unsigned i = 0; i < kMaxRanges; i++) {
            Range& a = s_ranges[i];
            if (!a.used || a.root != root) {
                continue;
            }
            for (unsigned j = 0; j < kMaxRanges; j++) {
                Range& b = s_ranges[j];
                if (i == j || !b.used || b.root != root) {
                    continue;
                }
                if (!same_bits(a.bits, b.bits)) {
                    continue;
                }
                if (b.start == a.end) {
                    a.end = b.end;
                    slot_free(&b);
                    again = true;
                } else if (b.end == a.start) {
                    a.start = b.start;
                    slot_free(&b);
                    again = true;
                }
            }
        }
    }
    /* 属性位为 0（unlock/undump 清空了）或退化空的条目没有意义，顺手清掉。 */
    for (unsigned i = 0; i < kMaxRanges; i++) {
        Range& r = s_ranges[i];
        if (r.used && r.root == root && (r.bits == 0 || r.end <= r.start)) {
            slot_free(&r);
        }
    }
}

} // namespace

void mmrange_init(void) {
    for (unsigned i = 0; i < kMaxRanges; i++) {
        s_ranges[i].used = false;
        s_ranges[i].root = 0;
        s_ranges[i].start = 0;
        s_ranges[i].end = 0;
        s_ranges[i].bits = 0;
    }
    s_count = 0;
    s_overflow = 0;
}

bool mmrange_apply(uint64_t root, uint64_t start, uint64_t end, uint32_t bits, bool set) {
    if (bits == 0) {
        return true;
    }
    align_span(&start, &end);
    if (start >= end) {
        return true;
    }

    /* 容量预检（保证失败时整次操作不留半成品）：
     *   - start / end 严格落在某条目内部 → 各要一次切分（同一大条目盖住
     *     两头时切两次，这是对的：先切 start 得到 [start,b)，再切 end）；
     *   - 置位时，[start,end) 里每段没记录的空洞都要新建一条。
     * 清位不新建条目：没有记录的段落本来就等于「没置位」。 */
    unsigned need = 0;
    if (has_strict_cover(root, start)) {
        need++;
    }
    if (has_strict_cover(root, end)) {
        need++;
    }
    if (set) {
        need += count_gaps(root, start, end);
    }
    if (need > kMaxRanges - s_count) {
        s_overflow++;
        return false;
    }

    (void)split_at(root, start);
    (void)split_at(root, end);

    /* 切分后没有任何条目跨过 start/end，所以逐段推进只需看「覆盖 cursor」
     * 和「下一个起点」两种情形：前者改位，后者是空洞（置位时补一条）。 */
    uint64_t cursor = start;
    while (cursor < end) {
        Range* cover = nullptr;
        for (unsigned i = 0; i < kMaxRanges; i++) {
            Range& r = s_ranges[i];
            if (!r.used || r.root != root) {
                continue;
            }
            if (cursor >= r.start && cursor < r.end) {
                cover = &r;
                break;
            }
        }
        if (cover != nullptr) {
            if (set) {
                cover->bits |= bits;
            } else {
                cover->bits &= ~bits;
            }
            cursor = (cover->end < end) ? cover->end : end;
            continue;
        }
        const uint64_t next = next_start_after(root, cursor, end);
        if (set) {
            Range* fresh = slot_alloc(); /* 容量已预检，正常不会为空 */
            if (fresh != nullptr) {
                fresh->root = root;
                fresh->start = cursor;
                fresh->end = next;
                fresh->bits = bits;
            }
        }
        cursor = next;
    }
    merge_root(root);
    return true;
}

uint32_t mmrange_query(uint64_t root, uint64_t va) {
    if (s_count == 0) {
        return 0;
    }
    uint32_t bits = 0;
    for (unsigned i = 0; i < kMaxRanges; i++) {
        const Range& r = s_ranges[i];
        if (!r.used || r.root != root) {
            continue;
        }
        if (va >= r.start && va < r.end) {
            bits |= r.bits;
        }
    }
    return bits;
}

bool mmrange_any(uint64_t root, uint64_t start, uint64_t end, uint32_t mask) {
    if (s_count == 0) {
        return false;
    }
    for (unsigned i = 0; i < kMaxRanges; i++) {
        const Range& r = s_ranges[i];
        if (!r.used || r.root != root || (r.bits & mask) == 0) {
            continue;
        }
        if (r.start < end && start < r.end) {
            return true;
        }
    }
    return false;
}

void mmrange_remove_root(uint64_t root) {
    for (unsigned i = 0; i < kMaxRanges; i++) {
        Range& r = s_ranges[i];
        if (r.used && r.root == root) {
            slot_free(&r);
        }
    }
}

int mmrange_foreach(uint64_t root, uint32_t mask, MmRangeCallback cb, void* ctx) {
    if (cb == nullptr) {
        return 0;
    }
    int n = 0;
    for (unsigned i = 0; i < kMaxRanges; i++) {
        const Range r = s_ranges[i]; /* 拷贝：回调里可能改表 */
        if (!r.used || r.root != root || (r.bits & mask) == 0) {
            continue;
        }
        n++;
        if (!cb(ctx, r.start, r.end, r.bits)) {
            break;
        }
    }
    return n;
}

uint64_t mmrange_locked_bytes(uint64_t root) {
    uint64_t total = 0;
    for (unsigned i = 0; i < kMaxRanges; i++) {
        const Range& r = s_ranges[i];
        if (r.used && r.root == root && (r.bits & MR_LOCKED) != 0) {
            total += r.end - r.start;
        }
    }
    return total;
}

bool mmrange_present(void) {
    return s_count != 0;
}

unsigned long long mmrange_entry_count(void) {
    return s_count;
}

unsigned long long mmrange_overflow_count(void) {
    return s_overflow;
}

#if WENKERNEL_SELFTEST
bool mmrange_selftest(void) {
    serial_puts_line("[mmrange] self-test");
    mmrange_init();

    bool ok = true;
    const uint64_t root = 0x3000;
    const uint64_t p = 0x400000;

    if (!mmrange_apply(root, p, p + 0x10000, MR_LOCKED, true)) {
        serial_puts_line("[mmrange] FAIL: apply");
        ok = false;
    }
    if (mmrange_query(root, p) != MR_LOCKED || mmrange_query(root, p + 0xFFF) != MR_LOCKED ||
        mmrange_query(root, p + 0x10000) != 0) {
        serial_puts_line("[mmrange] FAIL: query bounds");
        ok = false;
    }

    /* 区间中点再打一个属性位：必须切成三段，且 locked 位保持。 */
    if (!mmrange_apply(root, p + 0x4000, p + 0x8000, MR_DONTDUMP, true)) {
        serial_puts_line("[mmrange] FAIL: split apply");
        ok = false;
    }
    const uint32_t mid = mmrange_query(root, p + 0x5000);
    if ((mid & MR_LOCKED) == 0 || (mid & MR_DONTDUMP) == 0) {
        serial_puts_line("[mmrange] FAIL: split lost bits");
        ok = false;
    }
    if ((mmrange_query(root, p + 0x1000) & MR_DONTDUMP) != 0) {
        serial_puts_line("[mmrange] FAIL: split leaked bits");
        ok = false;
    }
    if (mmrange_locked_bytes(root) != 0x10000) {
        serial_puts_line("[mmrange] FAIL: locked bytes");
        ok = false;
    }

    /* 清掉中间段后应重新合并为两段（locked 的左右两段）。 */
    if (!mmrange_apply(root, p + 0x4000, p + 0x8000, MR_DONTDUMP, false)) {
        serial_puts_line("[mmrange] FAIL: clear bits");
        ok = false;
    }
    if ((mmrange_query(root, p + 0x5000) & MR_DONTDUMP) != 0) {
        serial_puts_line("[mmrange] FAIL: clear did not take effect");
        ok = false;
    }
    if ((mmrange_query(root, p + 0x5000) & MR_LOCKED) == 0) {
        serial_puts_line("[mmrange] FAIL: clear lost locked bit");
        ok = false;
    }

    /* 全量 unlock 后 locked 字节归零、条目消失。 */
    if (!mmrange_apply(root, p, p + 0x10000, MR_LOCKED, false)) {
        serial_puts_line("[mmrange] FAIL: unlock apply");
        ok = false;
    }
    if (mmrange_locked_bytes(root) != 0 || mmrange_present()) {
        serial_puts_line("[mmrange] FAIL: unlock left state");
        ok = false;
    }

    /* 跨根隔离 */
    mmrange_apply(0x5000, p, p + 0x2000, MR_LOCKED, true);
    if (mmrange_locked_bytes(0x5000) != 0x2000 || mmrange_locked_bytes(root) != 0) {
        serial_puts_line("[mmrange] FAIL: root isolation");
        ok = false;
    }
    mmrange_remove_root(0x5000);
    if (mmrange_present()) {
        serial_puts_line("[mmrange] FAIL: remove_root");
        ok = false;
    }

    if (ok) {
        serial_puts_line("[mmrange] self-test -> PASS");
    } else {
        serial_puts_line("[mmrange] self-test -> FAIL");
    }
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::mm

