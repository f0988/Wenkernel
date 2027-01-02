/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/input/evdev.h"

#include "config/serial.h"
#include "kernel/device/uevent.h"
#include "kernel/fs/vfs.h"
#include "kernel/lib/memory.h"
#include "kernel/sched/sched.h"
#include "kernel/sched/signal.h"
#include "kernel/sched/task.h"
#include "kernel/sched/wait_queue.h"

extern "C" unsigned long long wenkernel_uptime_ticks();
extern "C" unsigned long long wenkernel_timer_frequency();
extern "C" long long wenkernel_rtc_boot_epoch();
/* M11.8：由 VFS 暴露的 open file description 令牌（自测用）。 */
extern "C" unsigned long long wenkernel_vfs_file_token(long fd);

/* M11.8: evdev 输入事件设备核心（每打开文件描述独立队列 + EVIOCGRAB 独占）。
 *
 * 设计：
 *  - 设备级表 s_devices[kMaxEvdevDevices]：能力位、按键状态、LED、重复率、
 *     scancode->keycode、absinfo、抓持令牌、等待队列；
 *  - 客户端级表 s_clients[kMaxEvdevClients]：token（VFS FileObj 编号）-> 独立队列，
 *     每个打开的 /dev/input/eventN 一个客户端，事件按客户端分发；
 *  - evdev_emit 向设备上所有客户端广播（被抓持时只分给抓持者），并唤醒等待队列；
 *  - 阻塞读在客户端队列为空时等待设备等待队列，被信号或 revoke 中断；
 *  - EVIOCGRAB：抓持期间事件只进入抓持者队列，其他客户端 read 阻塞、poll 不就绪；
 *  - EVIOCSLED/EVIOCGLED：LED 位图回写，驱动可挂 led_handler 下发硬件。
 *
 * 对接：uinput（M11.9）经 evdev_register 动态注册本表条目；USB HID（M11.10）
 * 以 BUS_USB 注册并挂 led_handler 回写 SET_REPORT。 */

namespace wenkernel::input {

namespace {

constexpr unsigned kPollIn = 0x01;
constexpr unsigned kPollOut = 0x04;

/* Linux BUS_* 常量（uapi/linux/input.h）。 */
constexpr uint16_t kBusI8042 = 0x11;
constexpr uint16_t kBusVirtual = 0x06;

/* 保存 IF 后关中断；restore 时仅在原 IF=1 时开中断。 */
inline unsigned long long irq_save() {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0; cli" : "=r"(flags) : : "memory");
    return flags;
}

inline void irq_restore(unsigned long long flags) {
    if ((flags & (1ULL << 9)) != 0) {
        __asm__ volatile("sti" ::: "memory");
    }
}

unsigned str_len(const char* s) {
    if (s == nullptr) return 0;
    unsigned n = 0;
    while (s[n] != '\0') n++;
    return n;
}

void str_copy(char* dst, unsigned cap, const char* src) {
    if (dst == nullptr || cap == 0) return;
    unsigned i = 0;
    if (src != nullptr) {
        while (i + 1 < cap && src[i] != '\0') { dst[i] = src[i]; i++; }
    }
    dst[i] = '\0';
}

unsigned dec_str(char* out, unsigned value) {
    char tmp[12];
    unsigned n = 0;
    if (value == 0) { out[0] = '0'; return 1; }
    while (value != 0 && n < sizeof(tmp)) {
        tmp[n++] = static_cast<char>('0' + (value % 10));
        value /= 10;
    }
    for (unsigned i = 0; i < n; i++) out[i] = tmp[n - 1 - i];
    return n;
}

void event_name(char* out, unsigned cap, unsigned index) {
    const char* prefix = "event";
    unsigned pos = 0;
    while (prefix[pos] != '\0' && pos + 1 < cap) { out[pos] = prefix[pos]; pos++; }
    if (pos + 1 < cap) pos += dec_str(out + pos, index);
    out[pos] = '\0';
}

/* CLOCK_REALTIME 语义时间戳；RTC 不可用时退化为 uptime。 */
void timestamp(int64_t& sec, int64_t& usec) {
    const unsigned long long freq = wenkernel_timer_frequency();
    const unsigned long long ticks = wenkernel_uptime_ticks();
    const long long epoch = wenkernel_rtc_boot_epoch();
    const int64_t base = epoch > 0 ? static_cast<int64_t>(epoch) : 0;
    if (freq == 0) { sec = base; usec = 0; return; }
    sec = base + static_cast<int64_t>(ticks / freq);
    usec = static_cast<int64_t>((ticks % freq) * 1000000ULL / freq);
}

bool valid_index(int index) {
    return index >= 0 && static_cast<unsigned>(index) < kMaxEvdevDevices;
}

} // namespace

/* ================= 设备级状态 ================= */

struct EvdevDevice {
    bool used;
    char name[kEvdevNameMax];
    char phys[kEvdevPhysMax];
    uint16_t bustype;
    uint16_t vendor;
    uint16_t product;
    uint16_t version;
    uint8_t evbit[4];   /* 32 位事件类型位图 */
    uint8_t keybit[96]; /* KEY_MAX = 0x2ff */
    uint8_t relbit[8];
    uint8_t absbit[8];
    uint8_t ledbit[8];
    /* 按键当前状态（EVIOCGKEY） */
    uint8_t key_state[12]; /* 96 bits */
    /* LED 当前位图（EVIOCGLED/EVIOCSLED） */
    uint32_t led_mask;
    /* 键重复率（EVIOCGREP/EVIOCSREP），缺省 250ms / 33ms */
    unsigned rep_delay_ms;
    unsigned rep_period_ms;
    /* scancode -> keycode 覆盖表，0 = 未覆盖（用驱动缺省表） */
    uint16_t keycode_map[256];
    /* 绝对轴信息（EVIOCGABS），未设置时返回 -ENOENT */
    AbsInfo absinfo[kEvdevAbsMax];
    bool absinfo_valid[kEvdevAbsMax];
    /* EVIOCGRAB 抓持令牌（0 = 未抓持） */
    unsigned long long grab_token;
    /* 阻塞读等待队列 */
    sched::WaitQueue waiters;
    /* M11.8: 驱动回调（LED/重复率下发） */
    EvdevLedHandler led_handler;
    void* led_ctx;
    EvdevRepeatHandler repeat_handler;
    void* repeat_ctx;
    EvdevKeycodeLookup keycode_lookup;
    void* keycode_ctx;
};

EvdevDevice s_devices[kMaxEvdevDevices];

/* ================= 客户端级状态 ================= */

struct EvdevClient {
    unsigned long long token; /* 0 = 空闲 */
    int index;                /* 所属设备 */
    bool revoked;             /* EVIOCREVOKE 后置位，读返 -ENODEV */
    InputEvent queue[kEvdevClientQueueDepth];
    unsigned head;
    unsigned tail;
    unsigned count;
    unsigned dropped;
};

EvdevClient s_clients[kMaxEvdevClients];

/* ================= 辅助 ================= */

EvdevClient* find_client(unsigned long long token) {
    if (token == 0) return nullptr;
    for (unsigned i = 0; i < kMaxEvdevClients; i++) {
        if (s_clients[i].token == token) return &s_clients[i];
    }
    return nullptr;
}

EvdevClient* find_free_client() {
    for (unsigned i = 0; i < kMaxEvdevClients; i++) {
        if (s_clients[i].token == 0) return &s_clients[i];
    }
    return nullptr;
}

bool client_push(EvdevClient* c, const InputEvent& ev) {
    if (c->count >= kEvdevClientQueueDepth) {
        c->dropped++;
        return false;
    }
    c->queue[c->head] = ev;
    c->head = (c->head + 1) % kEvdevClientQueueDepth;
    c->count++;
    return true;
}

void client_clear(EvdevClient* c) {
    c->token = 0;
    c->index = -1;
    c->revoked = false;
    c->head = c->tail = c->count = c->dropped = 0;
}

/* ================= 设备注册 / 注销 / 能力 ================= */

int evdev_register(const char* name, const char* phys, uint16_t bustype, uint16_t vendor,
                   uint16_t product, uint16_t version) {
    unsigned long long flags = irq_save();
    int slot = -1;
    for (unsigned i = 0; i < kMaxEvdevDevices; i++) {
        if (!s_devices[i].used) { slot = static_cast<int>(i); break; }
    }
    if (slot < 0) { irq_restore(flags); return -WENKERNEL_ENOSPC; }
    EvdevDevice& d = s_devices[slot];
    memset(&d, 0, sizeof(d));
    d.used = true;
    str_copy(d.name, sizeof(d.name), name);
    str_copy(d.phys, sizeof(d.phys), phys);
    d.bustype = bustype;
    d.vendor = vendor;
    d.product = product;
    d.version = version;
    d.rep_delay_ms = 250;
    d.rep_period_ms = 33;
    d.led_handler = nullptr;
    d.led_ctx = nullptr;
    d.repeat_handler = nullptr;
    d.repeat_ctx = nullptr;
    d.keycode_lookup = nullptr;
    d.keycode_ctx = nullptr;
    sched::wait_queue_init(&d.waiters);
    irq_restore(flags);

    char evname[16];
    event_name(evname, sizeof(evname), static_cast<unsigned>(slot));
    (void)device::uevent_emit_virtual("add", "input", evname, "input",
                                      static_cast<int>(kInputMajor),
                                      static_cast<int>(kEventMinorBase) + slot, nullptr,
                                      nullptr, 0);

    serial_write_str("[evdev] ");
    serial_write_str(evname);
    serial_write_str(" \"");
    serial_write_str(d.name);
    serial_write_str("\"\r\n");
    return slot;
}

void evdev_unregister(int index) {
    if (!valid_index(index)) return;
    unsigned long long flags = irq_save();
    EvdevDevice& d = s_devices[index];
    if (!d.used) { irq_restore(flags); return; }
    /* 撤销所有客户端的抓持并标记 revoked */
    for (unsigned i = 0; i < kMaxEvdevClients; i++) {
        EvdevClient& c = s_clients[i];
        if (c.token != 0 && c.index == index) {
            c.revoked = true;
            if (d.grab_token == c.token) d.grab_token = 0;
        }
    }
    d.used = false;
    sched::wait_queue_wake_all(&d.waiters);
    irq_restore(flags);

    char evname[16];
    event_name(evname, sizeof(evname), static_cast<unsigned>(index));
    (void)device::uevent_emit_virtual("remove", "input", evname, "input",
                                      static_cast<int>(kInputMajor),
                                      static_cast<int>(kEventMinorBase) + index, nullptr,
                                      nullptr, 0);
}

void evdev_set_bit(int index, uint16_t ev_type, uint16_t code) {
    if (!valid_index(index)) return;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return; }
    switch (ev_type) {
        case kEvKey:
            if (code < sizeof(d.keybit) * 8) d.keybit[code >> 3] |= static_cast<uint8_t>(1u << (code & 7));
            break;
        case kEvRel:
            if (code < sizeof(d.relbit) * 8) d.relbit[code >> 3] |= static_cast<uint8_t>(1u << (code & 7));
            break;
        case kEvAbs:
            if (code < sizeof(d.absbit) * 8) d.absbit[code >> 3] |= static_cast<uint8_t>(1u << (code & 7));
            break;
        case kEvLed:
            if (code < sizeof(d.ledbit) * 8) d.ledbit[code >> 3] |= static_cast<uint8_t>(1u << (code & 7));
            break;
        default: break;
    }
    if (ev_type < sizeof(d.evbit) * 8) d.evbit[ev_type >> 3] |= static_cast<uint8_t>(1u << (ev_type & 7));
    irq_restore(flags);
}

/* ================= 事件投递（广播到客户端队列） ================= */

void evdev_emit(int index, uint16_t type, uint16_t code, int32_t value) {
    if (!valid_index(index)) return;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return; }

    /* 更新设备级按键状态（EVIOCGKEY 数据源） */
    if (type == kEvKey && code < sizeof(d.key_state) * 8) {
        if (value != 0) d.key_state[code >> 3] |= static_cast<uint8_t>(1u << (code & 7));
        else d.key_state[code >> 3] &= static_cast<uint8_t>(~(1u << (code & 7)));
    }

    InputEvent ev;
    timestamp(ev.tv_sec, ev.tv_usec);
    ev.type = type;
    ev.code = code;
    ev.value = value;

    const bool grabbed = (d.grab_token != 0);
    for (unsigned i = 0; i < kMaxEvdevClients; i++) {
        EvdevClient& c = s_clients[i];
        if (c.token == 0 || c.index != index || c.revoked) continue;
        if (grabbed && c.token != d.grab_token) continue; /* 抓持时只给抓持者 */
        client_push(&c, ev);
    }

    sched::wait_queue_wake_all(&d.waiters);
    irq_restore(flags);
}

/* ================= 客户端生命周期 ================= */

int evdev_client_attach(int index, unsigned long long token) {
    if (!valid_index(index) || token == 0) return -WENKERNEL_EINVAL;
    if (!s_devices[index].used) return -WENKERNEL_ENODEV;
    if (find_client(token) != nullptr) return -WENKERNEL_EINVAL;
    EvdevClient* c = find_free_client();
    if (c == nullptr) return -WENKERNEL_ENOSPC;
    c->token = token;
    c->index = index;
    c->revoked = false;
    c->head = c->tail = c->count = c->dropped = 0;
    return 0;
}

void evdev_client_release(unsigned long long token) {
    EvdevClient* c = find_client(token);
    if (c == nullptr) return;
    EvdevDevice& d = s_devices[c->index];
    if (d.grab_token == token) d.grab_token = 0; /* 释放抓持 */
    client_clear(c);
}

long evdev_client_read(int index, unsigned long long token, void* buf, unsigned len, bool nonblock) {
    if (!valid_index(index)) return -WENKERNEL_EINVAL;
    EvdevDevice& d = s_devices[index];
    if (!d.used) return -WENKERNEL_EINVAL;
    EvdevClient* c = find_client(token);
    if (c == nullptr || c->index != index) return -WENKERNEL_EINVAL;
    if (c->revoked) return -WENKERNEL_ENODEV;
    if (buf == nullptr || len < kEvdevEventSize) return -WENKERNEL_EINVAL;

    unsigned long long irq_flags = irq_save();
    sched::Task* waiter = sched::current();
    for (;;) {
        if (c->count > 0) {
            unsigned max_events = len / kEvdevEventSize;
            if (max_events > c->count) max_events = c->count;
            uint8_t* out = static_cast<uint8_t*>(buf);
            for (unsigned i = 0; i < max_events; i++) {
                memcpy(out + i * kEvdevEventSize, &c->queue[c->tail], kEvdevEventSize);
                c->tail = (c->tail + 1) % kEvdevClientQueueDepth;
                c->count--;
            }
            irq_restore(irq_flags);
            return static_cast<long>(max_events * kEvdevEventSize);
        }
        if (nonblock) { irq_restore(irq_flags); return -WENKERNEL_EAGAIN; }
        if (waiter && sched::signal_deliverable(waiter)) { irq_restore(irq_flags); return -WENKERNEL_EINTR; }
        if (waiter) waiter->sig_woken = false;
        if (!sched::wait_queue_sleep_locked(&d.waiters)) { irq_restore(irq_flags); return -WENKERNEL_EINTR; }
        if (waiter && waiter->sig_woken) { waiter->sig_woken = false; irq_restore(irq_flags); return -WENKERNEL_EINTR; }
        /* 被唤醒后循环重检：可能有新事件，也可能被 revoke */
        if (c->revoked) { irq_restore(irq_flags); return -WENKERNEL_ENODEV; }
    }
}

int evdev_client_ready(int index, unsigned long long token) {
    if (!valid_index(index)) return 0;
    EvdevClient* c = find_client(token);
    if (c == nullptr || c->index != index) return 0;
    unsigned long long flags = irq_save();
    bool ready = c->count > 0 || c->revoked;
    irq_restore(flags);
    return ready ? 1 : 0;
}

unsigned evdev_client_poll(int index, unsigned long long token, unsigned events) {
    if (!valid_index(index)) return 0;
    EvdevClient* c = find_client(token);
    if (c == nullptr || c->index != index) return 0;
    unsigned long long flags = irq_save();
    bool revoked = c->revoked;
    unsigned count = c->count;
    irq_restore(flags);
    if (revoked) return 0x08; /* POLLERR */
    unsigned revents = 0;
    if (count > 0) revents |= kPollIn;
    if ((events & kPollOut) != 0) revents |= kPollOut;
    return revents;
}

/* ================= 设备级读取 / 轮询（内核内部、不按客户端） ================= */

long evdev_read(int index, void* buf, unsigned len) {
    /* 设备级读取：不保留客户端语义，直接读设备队列（已废弃，保留供内部调用）。 */
    if (!valid_index(index)) return -WENKERNEL_EINVAL;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return -WENKERNEL_EINVAL; }
    (void)d; (void)buf; (void)len; (void)flags;
    return -WENKERNEL_EINVAL;
}

unsigned evdev_poll(int index, unsigned events) {
    if (!valid_index(index)) return 0;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    bool used = d.used;
    irq_restore(flags);
    if (!used) return 0;
    unsigned revents = 0;
    if ((events & kPollOut) != 0) revents |= kPollOut;
    return revents;
}

/* ================= 查询 ================= */

int evdev_info(int index, char* name, unsigned name_cap, char* phys, unsigned phys_cap,
               uint16_t* bustype, uint16_t* vendor, uint16_t* product, uint16_t* version) {
    if (!valid_index(index)) return -WENKERNEL_EINVAL;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return -WENKERNEL_EINVAL; }
    str_copy(name, name_cap, d.name);
    str_copy(phys, phys_cap, d.phys);
    if (bustype) *bustype = d.bustype;
    if (vendor) *vendor = d.vendor;
    if (product) *product = d.product;
    if (version) *version = d.version;
    irq_restore(flags);
    return 0;
}

int evdev_bits(int index, uint16_t ev_type, uint8_t* out, unsigned cap) {
    if (!valid_index(index) || out == nullptr || cap == 0) return 0;
    EvdevDevice& d = s_devices[index];
    const uint8_t* src = nullptr;
    unsigned src_len = 0;
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return 0; }
    switch (ev_type) {
        case 0: src = d.evbit; src_len = sizeof(d.evbit); break;
        case kEvKey: src = d.keybit; src_len = sizeof(d.keybit); break;
        case kEvRel: src = d.relbit; src_len = sizeof(d.relbit); break;
        case kEvAbs: src = d.absbit; src_len = sizeof(d.absbit); break;
        case kEvLed: src = d.ledbit; src_len = sizeof(d.ledbit); break;
        default: irq_restore(flags); return 0;
    }
    unsigned n = src_len < cap ? src_len : cap;
    memcpy(out, src, n);
    irq_restore(flags);
    return static_cast<int>(n);
}

unsigned evdev_count() {
    unsigned n = 0;
    unsigned long long flags = irq_save();
    for (unsigned i = 0; i < kMaxEvdevDevices; i++) {
        if (s_devices[i].used) n++;
    }
    irq_restore(flags);
    return n;
}

/* ================= EVIOC* 扩展查询 ================= */

int evdev_key_state(int index, uint8_t* out, unsigned cap) {
    if (!valid_index(index) || out == nullptr || cap == 0) return -WENKERNEL_EINVAL;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return -WENKERNEL_EINVAL; }
    unsigned n = sizeof(d.key_state) < cap ? sizeof(d.key_state) : cap;
    memcpy(out, d.key_state, n);
    irq_restore(flags);
    return static_cast<int>(n);
}

int evdev_led_state(int index, uint8_t* out, unsigned cap) {
    if (!valid_index(index) || out == nullptr || cap == 0) return -WENKERNEL_EINVAL;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return -WENKERNEL_EINVAL; }
    uint8_t led_byte = static_cast<uint8_t>(d.led_mask & 0xFFu);
    irq_restore(flags);
    if (cap < 1) return -WENKERNEL_EINVAL;
    out[0] = led_byte;
    return 1;
}

uint32_t evdev_led_mask(int index) {
    if (!valid_index(index)) return 0;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    uint32_t m = d.led_mask;
    irq_restore(flags);
    return m;
}

int evdev_set_led(int index, uint32_t led_mask) {
    if (!valid_index(index)) return -WENKERNEL_EINVAL;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return -WENKERNEL_EINVAL; }
    d.led_mask = led_mask;
    EvdevLedHandler handler = d.led_handler;
    void* ctx = d.led_ctx;
    irq_restore(flags);
    if (handler) handler(ctx, index, led_mask);
    return 0;
}

int evdev_get_repeat(int index, unsigned* delay_ms, unsigned* period_ms) {
    if (!valid_index(index)) return -WENKERNEL_EINVAL;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return -WENKERNEL_EINVAL; }
    if (delay_ms) *delay_ms = d.rep_delay_ms;
    if (period_ms) *period_ms = d.rep_period_ms;
    irq_restore(flags);
    return 0;
}

int evdev_set_repeat(int index, unsigned delay_ms, unsigned period_ms) {
    if (!valid_index(index)) return -WENKERNEL_EINVAL;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return -WENKERNEL_EINVAL; }
    d.rep_delay_ms = delay_ms;
    d.rep_period_ms = period_ms;
    EvdevRepeatHandler handler = d.repeat_handler;
    void* ctx = d.repeat_ctx;
    irq_restore(flags);
    if (handler) handler(ctx, index, delay_ms, period_ms);
    return 0;
}

int evdev_get_keycode(int index, uint16_t scancode, uint16_t* keycode) {
    if (!valid_index(index) || keycode == nullptr) return -WENKERNEL_EINVAL;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return -WENKERNEL_EINVAL; }
    uint16_t k = d.keycode_map[scancode & 0xFF];
    if (k != 0) { *keycode = k; irq_restore(flags); return 0; }
    /* 交给驱动缺省查表（若注册了 lookup 回调） */
    irq_restore(flags);
    return -WENKERNEL_ENOENT;
}

int evdev_set_keycode(int index, uint16_t scancode, uint16_t keycode) {
    if (!valid_index(index)) return -WENKERNEL_EINVAL;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return -WENKERNEL_EINVAL; }
    d.keycode_map[scancode & 0xFF] = keycode;
    irq_restore(flags);
    return 0;
}

int evdev_remap_keycode(int index, uint16_t scancode, uint16_t* keycode) {
    if (!valid_index(index) || keycode == nullptr) return -WENKERNEL_EINVAL;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return -WENKERNEL_EINVAL; }
    uint16_t k = d.keycode_map[scancode & 0xFF];
    if (k != 0) { *keycode = k; irq_restore(flags); return 0; }
    irq_restore(flags);
    return -WENKERNEL_ENOENT; /* 驱动自行按缺省表处理 */
}

int evdev_get_absinfo(int index, uint16_t code, AbsInfo* out) {
    if (!valid_index(index) || out == nullptr) return -WENKERNEL_EINVAL;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return -WENKERNEL_EINVAL; }
    if (code >= kEvdevAbsMax || !d.absinfo_valid[code]) {
        irq_restore(flags);
        return -WENKERNEL_ENOENT;
    }
    *out = d.absinfo[code];
    irq_restore(flags);
    return 0;
}

void evdev_set_absinfo(int index, uint16_t code, const AbsInfo* info) {
    if (!valid_index(index) || info == nullptr) return;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return; }
    if (code < kEvdevAbsMax) {
        d.absinfo[code] = *info;
        d.absinfo_valid[code] = true;
    }
    irq_restore(flags);
}

void evdev_set_led_handler(int index, EvdevLedHandler handler, void* ctx) {
    if (!valid_index(index)) return;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return; }
    d.led_handler = handler;
    d.led_ctx = ctx;
    irq_restore(flags);
}

void evdev_set_repeat_handler(int index, EvdevRepeatHandler handler, void* ctx) {
    if (!valid_index(index)) return;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return; }
    d.repeat_handler = handler;
    d.repeat_ctx = ctx;
    irq_restore(flags);
}

void evdev_set_keycode_lookup(int index, EvdevKeycodeLookup handler, void* ctx) {
    if (!valid_index(index)) return;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return; }
    d.keycode_lookup = handler;
    d.keycode_ctx = ctx;
    irq_restore(flags);
}

long evdev_client_read(int index, unsigned long long token, void* buf, unsigned len) {
    return evdev_client_read(index, token, buf, len, false);
}

/* ================= EVIOCGRAB / EVIOCREVOKE ================= */

int evdev_grab(int index, unsigned long long token) {
    if (!valid_index(index) || token == 0) return -WENKERNEL_EINVAL;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return -WENKERNEL_ENODEV; }
    if (d.grab_token != 0 && d.grab_token != token) { irq_restore(flags); return -WENKERNEL_EBUSY; }
    d.grab_token = token;
    irq_restore(flags);
    return 0;
}

int evdev_ungrab(int index, unsigned long long token) {
    if (!valid_index(index) || token == 0) return -WENKERNEL_EINVAL;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return -WENKERNEL_ENODEV; }
    if (d.grab_token != token) { irq_restore(flags); return -WENKERNEL_EINVAL; }
    d.grab_token = 0;
    irq_restore(flags);
    return 0;
}

int evdev_revoke(int index, unsigned long long token) {
    if (!valid_index(index) || token == 0) return -WENKERNEL_EINVAL;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    if (!d.used) { irq_restore(flags); return -WENKERNEL_ENODEV; }
    /* 只撤销 token 对自己这份 client 的访问权（Linux 语义：同一个 open 及其
     * dup 出的 fd 共享一个 evdev_client，撤销后这些 fd 读/轮询一律 -ENODEV）。
     * 早先这里写成 `c.token == token || c.index == index`，会把**同一设备上其他
     * 进程的 client 一起废掉**——那是 evdev_unregister() 的活，不是 EVIOCREVOKE。 */
    bool found = false;
    for (unsigned i = 0; i < kMaxEvdevClients; i++) {
        EvdevClient& c = s_clients[i];
        if (c.token != token || c.index != index) continue;
        c.revoked = true;
        found = true;
        break;
    }
    if (!found) { irq_restore(flags); return -WENKERNEL_EINVAL; }
    if (d.grab_token == token) d.grab_token = 0;
    sched::wait_queue_wake_all(&d.waiters);
    irq_restore(flags);
    return 0;
}

unsigned long long evdev_grab_token(int index) {
    if (!valid_index(index)) return 0;
    EvdevDevice& d = s_devices[index];
    unsigned long long flags = irq_save();
    uint64_t t = d.used ? d.grab_token : 0;
    irq_restore(flags);
    return t;
}

sched::WaitQueue* evdev_waiters(int index) {
    if (!valid_index(index)) return nullptr;
    return &s_devices[index].waiters;
}

/* ================= 设备级 fd 查找 ================= */

int evdev_fd_index(long fd) {
    char path[128];
    long n = wenkernel_vfs_fd_link(fd, path, sizeof(path));
    if (n <= 0) return -1;
    const char prefix[] = "/dev/input/event";
    unsigned plen = sizeof(prefix) - 1;
    for (unsigned i = 0; i < plen; i++) {
        if (path[i] != prefix[i]) return -1;
    }
    unsigned index = 0;
    unsigned pos = plen;
    if (path[pos] < '0' || path[pos] > '9') return -1;
    while (path[pos] >= '0' && path[pos] <= '9') {
        index = index * 10 + static_cast<unsigned>(path[pos] - '0');
        pos++;
    }
    if (path[pos] != '\0' || index >= kMaxEvdevDevices) return -1;
    return static_cast<int>(index);
}

/* ================= 自测 ================= */

#if WENKERNEL_SELFTEST
int evdev_selftest() {
    int index = evdev_register("evdev-selftest", "wenkernel/selftest", kBusVirtual, 0x0001, 0x0001,
                               0x0001);
    if (index < 0) {
        serial_puts_line("[evdev] selftest detail: register failed");
        return 0;
    }
    evdev_set_bit(index, kEvSyn, kSynReport);
    evdev_set_bit(index, kEvKey, 30 /* KEY_A */);
    evdev_set_bit(index, kEvLed, kLedNumLock);
    evdev_set_bit(index, kEvRel, kRelX);

    bool ok = true;

    /* 1) 两个打开文件描述 -> 独立队列：先 emit 只对第一个可见 */
    char path[64];
    unsigned pos = 0;
    const char* prefix = "/dev/input/event";
    while (prefix[pos] != '\0') { path[pos] = prefix[pos]; pos++; }
    pos += dec_str(path + pos, static_cast<unsigned>(index));
    path[pos] = '\0';

    long fd1 = wenkernel_vfs_open(path, 0, 0);
    if (fd1 < 0) {
        serial_puts_line("[evdev] selftest detail: open fd1 failed");
        evdev_unregister(index);
        return 0;
    }
    long fd2 = wenkernel_vfs_open(path, 0, 0);
    if (fd2 < 0) {
        serial_puts_line("[evdev] selftest detail: open fd2 failed");
        wenkernel_vfs_close(fd1);
        evdev_unregister(index);
        return 0;
    }

    /* fd1 应可读（emit 前没有事件 -> poll 不就绪，先 emit 再读） */
    evdev_emit(index, kEvKey, 30, 1);
    evdev_emit(index, kEvSyn, kSynReport, 0);
    evdev_emit(index, kEvKey, 30, 0);
    evdev_emit(index, kEvSyn, kSynReport, 0);

    long revents1 = wenkernel_vfs_poll(fd1, kPollIn);
    if ((revents1 & kPollIn) == 0) {
        serial_puts_line("[evdev] selftest detail: fd1 poll not ready");
        ok = false;
    }
    InputEvent evs[2];
    memset(evs, 0, sizeof(evs));
    long got = wenkernel_vfs_read(fd1, evs, sizeof(evs));
    if (got != static_cast<long>(2 * kEvdevEventSize) ||
        evs[0].type != kEvKey || evs[0].code != 30 || evs[0].value != 1 ||
        evs[1].type != kEvSyn || evs[1].code != kSynReport) {
        serial_puts_line("[evdev] selftest detail: fd1 read mismatch");
        ok = false;
    }

    /* fd2 应该也能读到相同事件（未抓持时广播） */
    long revents2 = wenkernel_vfs_poll(fd2, kPollIn);
    if ((revents2 & kPollIn) == 0) {
        serial_puts_line("[evdev] selftest detail: fd2 poll not ready");
        ok = false;
    }
    memset(evs, 0, sizeof(evs));
    got = wenkernel_vfs_read(fd2, evs, sizeof(evs));
    if (got != static_cast<long>(2 * kEvdevEventSize)) {
        serial_puts_line("[evdev] selftest detail: fd2 read size mismatch");
        ok = false;
    }

    /* 抓持前先把两个描述符的队列排空。上面一共 emit 了 4 条事件
     * （Key 1 / Syn / Key 0 / Syn），fd1 与 fd2 各只读了前 2 条，各自队列里
     * 还压着 Key 0 + Syn。不排空的话，下面"抓持后 fd2 不应就绪"的断言会被
     * 这些陈旧事件判为就绪——那是断言自己的漏洞，不是抓持过滤失效。 */
    {
        InputEvent drain[2];
        memset(drain, 0, sizeof(drain));
        const long want = static_cast<long>(2 * kEvdevEventSize);
        if (wenkernel_vfs_read(fd1, drain, sizeof(drain)) != want ||
            wenkernel_vfs_read(fd2, drain, sizeof(drain)) != want) {
            serial_puts_line("[evdev] selftest detail: drain before grab failed");
            ok = false;
        }
    }

    /* 2) EVIOCGRAB：fd1 抓持后 fd2 不再收到新事件 */
    unsigned long long t1 = wenkernel_vfs_file_token(fd1);
    unsigned long long t2 = wenkernel_vfs_file_token(fd2);
    int gr = wenkernel::input::evdev_grab(index, t1);
    if (gr != 0) {
        serial_puts_line("[evdev] selftest detail: grab failed");
        ok = false;
    } else {
        evdev_emit(index, kEvKey, 30, 1);
        evdev_emit(index, kEvSyn, kSynReport, 0);
        long revents2b = wenkernel_vfs_poll(fd2, kPollIn);
        if ((revents2b & kPollIn) != 0) {
            serial_puts_line("[evdev] selftest detail: fd2 should not be ready after grab");
            ok = false;
        }
        /* fd1 仍可读 */
        long revents1b = wenkernel_vfs_poll(fd1, kPollIn);
        if ((revents1b & kPollIn) == 0) {
            serial_puts_line("[evdev] selftest detail: fd1 poll not ready after grab");
            ok = false;
        }
        /* 第二个抓持者应 -EBUSY */
        int gr2 = wenkernel::input::evdev_grab(index, t2);
        if (gr2 != -WENKERNEL_EBUSY) {
            serial_puts_line("[evdev] selftest detail: second grab should be -EBUSY");
            ok = false;
        }
        /* 释放抓持 */
        wenkernel::input::evdev_ungrab(index, t1);
    }

    /* 3) LED 设置/查询 */
    wenkernel::input::evdev_set_led(index, (1u << kLedNumLock) | (1u << kLedCapsLock));
    uint32_t lm = wenkernel::input::evdev_led_mask(index);
    if (lm != ((1u << kLedNumLock) | (1u << kLedCapsLock))) {
        serial_puts_line("[evdev] selftest detail: led mask mismatch");
        ok = false;
    }

    /* 4) 重复率 */
    unsigned rd, rp;
    wenkernel::input::evdev_set_repeat(index, 500, 40);
    wenkernel::input::evdev_get_repeat(index, &rd, &rp);
    if (rd != 500 || rp != 40) {
        serial_puts_line("[evdev] selftest detail: repeat mismatch");
        ok = false;
    }

    /* 5) keycode 覆盖 */
    wenkernel::input::evdev_set_keycode(index, 0x3A, 123);
    uint16_t kc = 0;
    if (wenkernel::input::evdev_get_keycode(index, 0x3A, &kc) != 0 || kc != 123) {
        serial_puts_line("[evdev] selftest detail: keycode mismatch");
        ok = false;
    }

    /* 6) absinfo 未设置 -> -ENOENT */
    AbsInfo ai;
    if (wenkernel::input::evdev_get_absinfo(index, 0, &ai) != -WENKERNEL_ENOENT) {
        serial_puts_line("[evdev] selftest detail: absinfo should be -ENOENT");
        ok = false;
    }

    wenkernel_vfs_close(fd2);
    wenkernel_vfs_close(fd1);
    evdev_unregister(index);
    return ok ? 1 : 0;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::input

/* ================= C 桥 ================= */

extern "C" unsigned wenkernel_evdev_count() {
    return wenkernel::input::evdev_count();
}

extern "C" int wenkernel_evdev_info(int index, char* name, unsigned name_cap, char* phys,
                                unsigned phys_cap, unsigned short* bustype,
                                unsigned short* vendor, unsigned short* product,
                                unsigned short* version) {
    return wenkernel::input::evdev_info(index, name, name_cap, phys, phys_cap, bustype, vendor,
                                    product, version);
}

extern "C" long wenkernel_evdev_read(int index, void* buf, unsigned len) {
    return wenkernel::input::evdev_read(index, buf, len);
}

extern "C" unsigned wenkernel_evdev_poll(int index, unsigned events) {
    return wenkernel::input::evdev_poll(index, events);
}

extern "C" int wenkernel_evdev_bits(int index, unsigned ev_type, unsigned char* out,
                                unsigned cap) {
    return wenkernel::input::evdev_bits(index, static_cast<uint16_t>(ev_type), out, cap);
}

extern "C" int wenkernel_evdev_fd_index(long fd) {
    return wenkernel::input::evdev_fd_index(fd);
}

#if WENKERNEL_SELFTEST
extern "C" int wenkernel_evdev_selftest() {
    return wenkernel::input::evdev_selftest();
}
#endif /* WENKERNEL_SELFTEST */

/* M11.8：客户端级 C 桥（供 VFS 调用）。 */
extern "C" int wenkernel_evdev_client_attach(int index, unsigned long long token) {
    return wenkernel::input::evdev_client_attach(index, token);
}

extern "C" long wenkernel_evdev_client_read(int index, unsigned long long token, void* buf,
                                        unsigned len, bool nonblock) {
    return wenkernel::input::evdev_client_read(index, token, buf, len, nonblock);
}

extern "C" unsigned wenkernel_evdev_client_poll(int index, unsigned long long token,
                                            unsigned events) {
    return wenkernel::input::evdev_client_poll(index, token, events);
}

/* M11.8：VFS fileobj_put 回收钩子。释放对应的 evdev 客户端（若存在）。
 * 无输入设备或非 evdev token 时安全空转。 */
extern "C" void wenkernel_input_file_release(unsigned long long token) {
    wenkernel::input::evdev_client_release(token);
}

/* M11.8: evdev 设备级扩展查询/设置桥（EVIOC* 补全）。 */
extern "C" int wenkernel_evdev_get_repeat(int index, unsigned* delay_ms, unsigned* period_ms) {
    return wenkernel::input::evdev_get_repeat(index, delay_ms, period_ms);
}

extern "C" int wenkernel_evdev_set_repeat(int index, unsigned delay_ms, unsigned period_ms) {
    return wenkernel::input::evdev_set_repeat(index, delay_ms, period_ms);
}

extern "C" int wenkernel_evdev_get_keycode(int index, unsigned short scancode, unsigned short* keycode) {
    return wenkernel::input::evdev_get_keycode(index, static_cast<uint16_t>(scancode), keycode);
}

extern "C" int wenkernel_evdev_set_keycode(int index, unsigned short scancode, unsigned short keycode) {
    return wenkernel::input::evdev_set_keycode(index, static_cast<uint16_t>(scancode), static_cast<uint16_t>(keycode));
}

extern "C" unsigned wenkernel_evdev_led_mask(int index) {
    return wenkernel::input::evdev_led_mask(index);
}

extern "C" int wenkernel_evdev_set_led(int index, unsigned led_mask) {
    return wenkernel::input::evdev_set_led(index, static_cast<uint32_t>(led_mask));
}

extern "C" int wenkernel_evdev_get_absinfo(int index, unsigned short code, unsigned char* out) {
    if (out == nullptr) return -WENKERNEL_EINVAL;
    wenkernel::input::AbsInfo ai;
    int r = wenkernel::input::evdev_get_absinfo(index, static_cast<uint16_t>(code), &ai);
    if (r != 0) return r;
    memcpy(out, &ai, sizeof(wenkernel::input::AbsInfo));
    return 0;
}

extern "C" int wenkernel_evdev_grab(int index, unsigned long long token) {
    return wenkernel::input::evdev_grab(index, token);
}

extern "C" int wenkernel_evdev_ungrab(int index, unsigned long long token) {
    return wenkernel::input::evdev_ungrab(index, token);
}

extern "C" int wenkernel_evdev_revoke(int index, unsigned long long token) {
    return wenkernel::input::evdev_revoke(index, token);
}


