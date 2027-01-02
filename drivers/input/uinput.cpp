/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/input/uinput.h"

#include <cstdint>
#include "config/serial.h"
#include "drivers/input/evdev.h"
#include "kernel/lib/memory.h"

extern "C" unsigned long long wenkernel_copy_from_user_asm(void* dst,
                                                        const void* src,
                                                        unsigned long long len);
extern "C" unsigned long long wenkernel_copy_to_user_asm(void* dst,
                                                      const void* src,
                                                      unsigned long long len);
extern "C" unsigned long long wenkernel_uptime_ticks();
extern "C" unsigned long long wenkernel_timer_frequency();

/* M11.9：/dev/uinput 实现（Linux uinput 子集）。
 *
 * 设计：
 *  - s_slots[kMaxUinputDevices]：每个打开的 /dev/uinput 一份实例，键是 VFS
 *    FileObj token；位图/absinfo 在 UI_DEV_CREATE 之前累积，CREATE 时一次性
 *    注册到 evdev（于是 /dev/input/eventN 动态出现、uevent add 广播）；
 *  - write() 把 24B input_event 流逐个 evdev_emit（事件注入的唯一路径）；
 *  - LED / 重复率由 evdev 的 led_handler / repeat_handler 回调回灌到该实例
 *    的反馈队列，read() 以 input_event 形式取出（Linux uinput 的 EV_LED 回读）；
 *  - UI_DEV_DESTROY 调 evdev_unregister（吊销已打开者）并清 created，close 兜底。
 *
 * 偏差：只支持 Linux uinput 的位图/DEV_SETUP/ABS_SETUP/DESTROY 子集；无
 * FF（力反馈）效果上传、无 UI_SET_SNDBIT 的实际声音设备、无
 * UI_SET_FFBIT 的下发路径（位图照样记录，能力位可见）；一次 CREATE 之后
 * 不允许再改位图（返回 -EBUSY，与 Linux 一致）。 */

extern "C" unsigned long long wenkernel_vfs_file_token(long fd);

namespace wenkernel::input {

namespace {

constexpr unsigned kMaxUinputDevices = 8;
constexpr unsigned kMaxUinputClientsFb = 16; /* 反馈队列深度 */
constexpr unsigned kErrBusy = 16;
constexpr unsigned kErrInval = 22;
constexpr unsigned kErrNoSpc = 28;
constexpr unsigned kErrBadF = 9;

constexpr unsigned kPollIn = 0x01;
constexpr unsigned kPollOut = 0x04;

/* uapi/linux/uinput.h 的 ioctl 号（type='U'=0x55）。 */
constexpr unsigned int kUiDevCreate = 0x5501u;
constexpr unsigned int kUiDevDestroy = 0x5502u;
constexpr unsigned int kUiDevSetup = 0x405C5503u;
constexpr unsigned int kUiAbsSetup = 0x401C5504u;
constexpr unsigned int kUiGetVersion = 0x8004550Fu;
constexpr unsigned int kUiSetEvBit = 0x40045564u;
constexpr unsigned int kUiSetKeyBit = 0x40045565u;
constexpr unsigned int kUiSetRelBit = 0x40045566u;
constexpr unsigned int kUiSetAbsBit = 0x40045567u;
constexpr unsigned int kUiSetMscBit = 0x40045568u;
constexpr unsigned int kUiSetLedBit = 0x40045569u;
constexpr unsigned int kUiSetSndBit = 0x4004556Au;
constexpr unsigned int kUiSetFfBit = 0x4004556Bu;
constexpr unsigned int kUiSetPhys = 0x4008556Cu;
constexpr unsigned int kUiSetSwBit = 0x4004556Du;
constexpr unsigned int kUiSetPropBit = 0x4004556Eu;

/* 位图容量：Linux EV_MAX=0x1f、KEY_MAX=0x2ff、REL/ABS/MSC/LED/SND/FF/SW
 * 都远小于 0x100，PROP 只有几位。统一按 96 字节（768 位）存，
 * 超出范围的 code 在 ioctl 处返回 -EINVAL（与 Linux 一致）。 */
constexpr unsigned kBitBytes = 96;

struct UinputDevice {
    bool used;
    bool created;
    unsigned long long token;
    char name[80];
    char phys[80];
    uint16_t bustype;
    uint16_t vendor;
    uint16_t product;
    uint16_t version;
    int evdev_index; /* -1 = 未创建 */
    uint8_t evbit[kBitBytes];
    uint8_t keybit[kBitBytes];
    uint8_t relbit[kBitBytes];
    uint8_t absbit[kBitBytes];
    uint8_t mscbit[kBitBytes];
    uint8_t ledbit[kBitBytes];
    uint8_t sndbit[kBitBytes];
    uint8_t ffbit[kBitBytes];
    uint8_t swbit[kBitBytes];
    uint8_t propbit[kBitBytes];
    /* 绝对轴 absinfo：按 code 索引（未声明的 code 由 abs_set[] 标记）。 */
    AbsInfo absinfo[64];
    bool abs_set[64];
    /* 驱动回灌队列（EV_LED / EV_REP）。 */
    InputEvent fb[kMaxUinputClientsFb];
    unsigned fb_head;
    unsigned fb_count;
};

UinputDevice s_slots[kMaxUinputDevices];

UinputDevice* slot_find(unsigned long long token) {
    if (token == 0) {
        return nullptr;
    }
    for (unsigned i = 0; i < kMaxUinputDevices; i++) {
        if (s_slots[i].used && s_slots[i].token == token) {
            return &s_slots[i];
        }
    }
    return nullptr;
}

void set_bit(uint8_t* bits, unsigned code) {
    if (code >= kBitBytes * 8u) {
        return;
    }
    bits[code >> 3] |= static_cast<uint8_t>(1u << (code & 7u));
}

/* 把积累的位图一次性下发给 evdev。 */
void apply_bits(UinputDevice* d, int index) {
    struct Family {
        const uint8_t* bits;
        uint16_t ev_type;
    };
    const Family fams[] = {
        {d->keybit, 0x01 /* EV_KEY */},
        {d->relbit, 0x02 /* EV_REL */},
        {d->absbit, 0x03 /* EV_ABS */},
        {d->mscbit, 0x04 /* EV_MSC */},
        {d->swbit, 0x05 /* EV_SW */},
        {d->ledbit, 0x11 /* EV_LED */},
        {d->sndbit, 0x12 /* EV_SND */},
        {d->ffbit, 0x15 /* EV_FF */},
    };
    /* EV_SYN 恒声明（事件流以 SYN_REPORT 收尾）。EV_SYN 自己的位图没有
     * 语义，evbit 只用来判断「这个设备是不是输入设备」，不逐位下发。 */
    evdev_set_bit(index, 0x00, 0x00);
    for (unsigned f = 0; f < sizeof(fams) / sizeof(fams[0]); f++) {
        for (unsigned code = 0; code < kBitBytes * 8u; code++) {
            if ((fams[f].bits[code >> 3] & (1u << (code & 7u))) != 0) {
                evdev_set_bit(index, fams[f].ev_type, static_cast<uint16_t>(code));
            }
        }
    }
    for (unsigned code = 0; code < 64; code++) {
        if (d->abs_set[code]) {
            evdev_set_absinfo(index, static_cast<uint16_t>(code), &d->absinfo[code]);
        }
    }
}

void fb_push(UinputDevice* d, uint16_t type, uint16_t code, int32_t value) {
    if (d == nullptr) {
        return;
    }
    InputEvent e;
    memset(&e, 0, sizeof(e));
    const uint64_t hz = wenkernel_timer_frequency();
    const uint64_t us =
        hz == 0 ? 0 : wenkernel_uptime_ticks() * 1000000ull / hz;
    e.tv_sec = static_cast<int64_t>(us / 1000000ull);
    e.tv_usec = static_cast<int64_t>(us % 1000000ull);
    e.type = type;
    e.code = code;
    e.value = value;
    if (d->fb_count == kMaxUinputClientsFb) {
        d->fb_head = (d->fb_head + 1) % kMaxUinputClientsFb;
        d->fb_count--;
    }
    d->fb[(d->fb_head + d->fb_count) % kMaxUinputClientsFb] = e;
    d->fb_count++;
}

/* evdev 的 LED 回写回调：把 EVIOCSLED 的设置以 EV_LED 事件回灌给 uinput
 * 创建者（Linux 语义，只报 num/caps/scroll 三盏锁灯）。 */
void on_led(void* ctx, int /*index*/, uint32_t led_mask) {
    UinputDevice* d = static_cast<UinputDevice*>(ctx);
    for (unsigned code = 0; code < 3; code++) {
        fb_push(d, kEvLed, static_cast<uint16_t>(code),
                (led_mask & (1u << code)) != 0 ? 1 : 0);
    }
}

/* evdev 的重复率回调（EVIOCSREP）→ EV_REP 事件回灌。 */
void on_repeat(void* ctx, int /*index*/, unsigned delay_ms, unsigned period_ms) {
    UinputDevice* d = static_cast<UinputDevice*>(ctx);
    fb_push(d, kEvRep, 0x00 /* REP_DELAY */, static_cast<int32_t>(delay_ms));
    fb_push(d, kEvRep, 0x01 /* REP_PERIOD */, static_cast<int32_t>(period_ms));
}

/* 一次 UI_DEV_SETUP 的 uinput_setup 结构（92 字节）。 */
struct UinputSetup {
    uint16_t bustype;
    uint16_t vendor;
    uint16_t product;
    uint16_t version;
    char name[80];
    uint32_t ff_effects_max;
};
static_assert(sizeof(UinputSetup) == 92, "uinput_setup ABI");

/* UI_ABS_SETUP 的 uinput_abs_setup 结构（28 字节：code + 2 字节对齐 + absinfo）。 */
struct UinputAbsSetup {
    uint16_t code;
    uint16_t pad;
    AbsInfo info;
};
static_assert(sizeof(UinputAbsSetup) == 28, "uinput_abs_setup ABI");

/* 用户态拷贝：失败返回 false。 */
bool copy_in(void* dst, unsigned long long src, unsigned len) {
    if (src == 0 || len == 0) {
        return false;
    }
    return wenkernel_copy_from_user_asm(dst, reinterpret_cast<const void*>(src), len) == 0;
}

/* 复制用户态字符串（最多 cap-1 字节，末尾补 0）。 */
bool copy_name(char* dst, unsigned cap, unsigned long long src) {
    if (src == 0 || cap == 0) {
        return false;
    }
    char tmp[80];
    const unsigned want = cap < sizeof(tmp) ? cap : sizeof(tmp);
    if (wenkernel_copy_from_user_asm(tmp, reinterpret_cast<const void*>(src), want) != 0) {
        return false;
    }
    unsigned n = 0;
    while (n + 1 < cap && n < want && tmp[n] != 0) {
        dst[n] = tmp[n];
        n++;
    }
    dst[n] = 0;
    return true;
}

} // namespace

int uinput_open(unsigned long long token) {
    if (token == 0) {
        return -kErrInval;
    }
    if (slot_find(token) != nullptr) {
        return 0; /* 重复 open 同一描述符（不应发生）幂等 */
    }
    uint64_t flags = 0;
    __asm__ volatile("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
    int rc = -kErrNoSpc;
    for (unsigned i = 0; i < kMaxUinputDevices; i++) {
        if (!s_slots[i].used) {
            memset(&s_slots[i], 0, sizeof(s_slots[i]));
            s_slots[i].used = true;
            s_slots[i].created = false;
            s_slots[i].token = token;
            s_slots[i].bustype = 0x06; /* BUS_VIRTUAL */
            s_slots[i].evdev_index = -1;
            rc = 0;
            break;
        }
    }
    if ((flags & (1ULL << 9)) != 0) {
        __asm__ volatile("sti" ::: "memory");
    }
    return rc;
}

void uinput_release(unsigned long long token) {
    UinputDevice* d = slot_find(token);
    if (d == nullptr) {
        return;
    }
    uint64_t flags = 0;
    __asm__ volatile("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
    if (d->created && d->evdev_index >= 0) {
        evdev_unregister(d->evdev_index);
    }
    memset(d, 0, sizeof(*d));
    if ((flags & (1ULL << 9)) != 0) {
        __asm__ volatile("sti" ::: "memory");
    }
}

long long uinput_ioctl(unsigned long long token, unsigned int req,
                       unsigned long long arg) {
    UinputDevice* d = slot_find(token);
    if (d == nullptr) {
        return -kErrBadF;
    }
    switch (req) {
    case kUiGetVersion: {
        const uint32_t ver = 1;
        if (arg == 0 ||
            wenkernel_copy_to_user_asm(reinterpret_cast<void*>(arg), &ver, sizeof(ver)) != 0) {
            return -kErrBadF;
        }
        return 0;
    }

    case kUiSetEvBit:
    case kUiSetKeyBit:
    case kUiSetRelBit:
    case kUiSetAbsBit:
    case kUiSetMscBit:
    case kUiSetLedBit:
    case kUiSetSndBit:
    case kUiSetFfBit:
    case kUiSetSwBit:
    case kUiSetPropBit: {
        if (d->created) {
            return -kErrBusy;
        }
        if (arg >= kBitBytes * 8u) {
            return -kErrInval;
        }
        uint8_t* bits = d->evbit;
        if (req == kUiSetKeyBit) {
            bits = d->keybit;
        } else if (req == kUiSetRelBit) {
            bits = d->relbit;
        } else if (req == kUiSetAbsBit) {
            bits = d->absbit;
        } else if (req == kUiSetMscBit) {
            bits = d->mscbit;
        } else if (req == kUiSetLedBit) {
            bits = d->ledbit;
        } else if (req == kUiSetSndBit) {
            bits = d->sndbit;
        } else if (req == kUiSetFfBit) {
            bits = d->ffbit;
        } else if (req == kUiSetSwBit) {
            bits = d->swbit;
        } else if (req == kUiSetPropBit) {
            bits = d->propbit;
        }
        set_bit(bits, static_cast<unsigned>(arg));
        return 0;
    }

    case kUiSetPhys:
        if (d->created) {
            return -kErrBusy;
        }
        if (!copy_name(d->phys, sizeof(d->phys), arg)) {
            return -kErrInval;
        }
        return 0;

    case kUiAbsSetup: {
        if (d->created) {
            return -kErrBusy;
        }
        UinputAbsSetup s;
        if (!copy_in(&s, arg, sizeof(s))) {
            return -kErrInval;
        }
        if (s.code >= 64) {
            return -kErrInval;
        }
        d->absinfo[s.code] = s.info;
        d->abs_set[s.code] = true;
        /* Linux 隐含声明该轴存在。 */
        set_bit(d->absbit, s.code);
        return 0;
    }

    case kUiDevSetup: {
        if (d->created) {
            return -kErrBusy;
        }
        UinputSetup s;
        if (!copy_in(&s, arg, sizeof(s))) {
            return -kErrInval;
        }
        d->bustype = s.bustype;
        d->vendor = s.vendor;
        d->product = s.product;
        d->version = s.version;
        unsigned n = 0;
        while (n + 1 < sizeof(d->name) && s.name[n] != 0) {
            d->name[n] = s.name[n];
            n++;
        }
        d->name[n] = 0;
        return 0;
    }

    case kUiDevCreate: {
        if (d->created) {
            return -kErrBusy;
        }
        if (d->name[0] == 0) {
            /* 未做 DEV_SETUP 时给一个可辨认的缺省名。 */
            static const char kDefaultName[] = "uinput device";
            unsigned n = 0;
            while (n + 1 < sizeof(d->name) && kDefaultName[n] != 0) {
                d->name[n] = kDefaultName[n];
                n++;
            }
            d->name[n] = 0;
        }
        const int index = evdev_register(d->name, d->phys, d->bustype, d->vendor,
                                        d->product, d->version);
        if (index < 0) {
            serial_puts_line("[uinput] create: no free evdev slot");
            return -kErrNoSpc;
        }
        apply_bits(d, index);
        evdev_set_led_handler(index, on_led, d);
        evdev_set_repeat_handler(index, on_repeat, d);
        d->evdev_index = index;
        d->created = true;
        return 0;
    }

    case kUiDevDestroy: {
        if (!d->created) {
            return -kErrInval;
        }
        if (d->evdev_index >= 0) {
            evdev_unregister(d->evdev_index);
        }
        d->evdev_index = -1;
        d->created = false;
        return 0;
    }

    default:
        return -kErrInval;
    }
}

long long uinput_write(unsigned long long token, const void* buf,
                       unsigned long len) {
    UinputDevice* d = slot_find(token);
    if (d == nullptr) {
        return -kErrBadF;
    }
    if (!d->created) {
        return -kErrInval;
    }
    if (buf == nullptr || len == 0 || (len % kEvdevEventSize) != 0) {
        return -kErrInval;
    }
    const InputEvent* ev = static_cast<const InputEvent*>(buf);
    const unsigned n = len / kEvdevEventSize;
    for (unsigned i = 0; i < n; i++) {
        evdev_emit(d->evdev_index, ev[i].type, ev[i].code, ev[i].value);
    }
    return static_cast<long long>(len);
}

long long uinput_read(unsigned long long token, void* buf, unsigned long len) {
    UinputDevice* d = slot_find(token);
    if (d == nullptr) {
        return -kErrBadF;
    }
    if (buf == nullptr || len < kEvdevEventSize) {
        return -kErrInval;
    }
    uint64_t flags = 0;
    __asm__ volatile("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
    long long rc = -11; /* -EAGAIN */
    if (d->fb_count > 0) {
        unsigned want = static_cast<unsigned>(len / kEvdevEventSize);
        if (want > d->fb_count) {
            want = d->fb_count;
        }
        InputEvent* out = static_cast<InputEvent*>(buf);
        for (unsigned i = 0; i < want; i++) {
            out[i] = d->fb[d->fb_head];
            d->fb_head = (d->fb_head + 1) % kMaxUinputClientsFb;
        }
        d->fb_count -= want;
        if (d->fb_count == 0) {
            d->fb_head = 0;
        }
        rc = static_cast<long long>(want * kEvdevEventSize);
    }
    if ((flags & (1ULL << 9)) != 0) {
        __asm__ volatile("sti" ::: "memory");
    }
    return rc;
}

unsigned uinput_poll(unsigned long long token, unsigned events) {
    UinputDevice* d = slot_find(token);
    if (d == nullptr) {
        return 0;
    }
    unsigned revents = 0;
    if ((events & kPollOut) != 0) {
        revents |= kPollOut;
    }
    if ((events & kPollIn) != 0 && d->fb_count > 0) {
        revents |= kPollIn;
    }
    return revents;
}

#if WENKERNEL_SELFTEST
int uinput_selftest() {
    /* 固定假 token，避免与真实 fd 冲突（VFS token 是 世代<<32|槽 的低值段）。 */
    const unsigned long long token = 0x5E1F0001ull;
    if (uinput_open(token) != 0) {
        serial_puts_line("[uinput] self-test FAIL (open)");
        return 0;
    }

    /* DEV_SETUP / ABS_SETUP 需要用户指针，内核自测没有用户地址可传，因此
     * 只用缺省名 + UI_SET_*BIT 建一个最小键盘设备；这两条 ioctl 的用户态
     * 路径留给 QEMU 里的真实客户端验证。 */
    int rc = static_cast<int>(uinput_ioctl(token, kUiSetEvBit, kEvKey));
    if (rc == 0) {
        rc = static_cast<int>(uinput_ioctl(token, kUiSetKeyBit, 0x1Eu /* KEY_A */));
    }
    if (rc != 0) {
        serial_puts_line("[uinput] self-test FAIL (set bits)");
        uinput_release(token);
        return 0;
    }
    if (uinput_ioctl(token, kUiDevCreate, 0) != 0) {
        serial_puts_line("[uinput] self-test FAIL (dev create)");
        uinput_release(token);
        return 0;
    }
    const UinputDevice* d = slot_find(token);
    if (d == nullptr || !d->created || d->evdev_index < 0) {
        serial_puts_line("[uinput] self-test FAIL (device state)");
        uinput_release(token);
        return 0;
    }
    const int index = d->evdev_index;

    /* 内部读者挂在同一设备上读注入的事件。token 必须非 0：evdev 把 token 0
     * 定义为"无效"（`drivers/input/evdev.cpp::evdev_client_attach` 直接返
     * -EINVAL，find_client(0) 也永远不命中），早先这里传 0 使本自测恒在
     * "evdev attach" 一步失败。 */
    const unsigned long long reader = 0x5E1F0002ull;
    if (evdev_client_attach(index, reader) != 0) {
        serial_puts_line("[uinput] self-test FAIL (evdev attach)");
        uinput_release(token);
        return 0;
    }

    InputEvent out[2];
    memset(out, 0, sizeof(out));
    out[0].type = kEvKey;
    out[0].code = 0x1E;
    out[0].value = 1;
    out[1].type = kEvSyn;
    out[1].code = kSynReport;
    out[1].value = 0;
    if (uinput_write(token, out, sizeof(out)) != static_cast<long long>(sizeof(out))) {
        serial_puts_line("[uinput] self-test FAIL (write)");
        evdev_client_release(reader);
        uinput_release(token);
        return 0;
    }

    InputEvent rd[2];
    memset(rd, 0, sizeof(rd));
    const long got = evdev_client_read(index, reader, rd, sizeof(rd));
    bool ok = got == static_cast<long>(sizeof(rd)) && rd[0].type == kEvKey &&
              rd[0].code == 0x1E && rd[0].value == 1 && rd[1].type == kEvSyn;
    if (!ok) {
        serial_puts_line("[uinput] self-test FAIL (event roundtrip)");
        evdev_client_release(reader);
        uinput_release(token);
        return 0;
    }

    /* LED 回写：evdev 的 EVIOCSLED 等价路径 → uinput 反馈队列。 */
    ok = evdev_set_led(index, 1u << 1 /* caps lock */) == 0;
    InputEvent led[kMaxUinputClientsFb];
    memset(led, 0, sizeof(led));
    long lgot = 0;
    if (ok) {
        lgot = uinput_read(token, led, sizeof(led));
        ok = lgot > 0 && led[0].type == kEvLed;
    }
    if (!ok) {
        serial_puts_line("[uinput] self-test FAIL (led feedback)");
        evdev_client_release(reader);
        uinput_release(token);
        return 0;
    }

    evdev_client_release(reader);
    if (uinput_ioctl(token, kUiDevDestroy, 0) != 0) {
        serial_puts_line("[uinput] self-test FAIL (dev destroy)");
        uinput_release(token);
        return 0;
    }
    char nm[8];
    char ph[4];
    uint16_t bt = 0, vn = 0, pd = 0, vr = 0;
    if (evdev_info(index, nm, sizeof(nm), ph, sizeof(ph), &bt, &vn, &pd, &vr) == 0) {
        serial_puts_line("[uinput] self-test FAIL (device still present)");
        uinput_release(token);
        return 0;
    }
    uinput_release(token);
    serial_puts_line("[uinput] self-test PASS (create/inject/read/led/destroy)");
    return 1;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::input

/* ================= C 桥（VFS / syscall 入口） ================= */

extern "C" int wenkernel_uinput_open(unsigned long long token) {
    return wenkernel::input::uinput_open(token);
}

extern "C" void wenkernel_uinput_release(unsigned long long token) {
    wenkernel::input::uinput_release(token);
}

extern "C" long long wenkernel_uinput_write(unsigned long long token, const void* buf,
                                        unsigned long len) {
    return wenkernel::input::uinput_write(token, buf, len);
}

extern "C" long long wenkernel_uinput_read(unsigned long long token, void* buf, unsigned long len) {
    return wenkernel::input::uinput_read(token, buf, len);
}

extern "C" unsigned wenkernel_uinput_poll(unsigned long long token, unsigned events) {
    return wenkernel::input::uinput_poll(token, events);
}

/* sys_ioctl 的 'U' 族入口：fd → 打开文件描述 token。非 uinput 的 fd
 * （token 无效或该描述没有 uinput 实例）由 uinput_ioctl 统一返回 -EBADF。 */
extern "C" long long wenkernel_uinput_ioctl(int fd, unsigned int req, unsigned long long arg) {
    const unsigned long long token = wenkernel_vfs_file_token(static_cast<long>(fd));
    if (token == 0ULL) {
        return -9; /* -EBADF */
    }
    return wenkernel::input::uinput_ioctl(token, req, arg);
}

#if WENKERNEL_SELFTEST
extern "C" int wenkernel_uinput_selftest() {
    return wenkernel::input::uinput_selftest();
}
#endif /* WENKERNEL_SELFTEST */


