/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/virtio/virtio_input.h"

#include "config/serial.h"
#include "drivers/fb/fb.h"
#include "drivers/virtio/virtio_pci.h"
#include "kernel/device/device.h"
#include "kernel/mm/dma.h"
#include "kernel/tty/tty.h"

namespace wenkernel::virtio {

namespace {

/* virtio-input 的 PCI device id：transitional 0x1012 / modern-only 0x1052
 * （VIRTIO_ID_INPUT = 18）。键盘、鼠标、平板共用同一 device id，设备类型
 * 由 device config 支持的事件位描述；本驱动只处理 EV_KEY。 */
constexpr uint16_t kVendorId = 0x1AF4;
constexpr uint16_t kDeviceIdLegacy = 0x1012;
constexpr uint16_t kDeviceIdModern = 0x1052;

constexpr unsigned kQueueSize = 8;
constexpr unsigned kDescOff = 0x000;
constexpr unsigned kAvailOff = 0x100;
constexpr unsigned kUsedOff = 0x200;
constexpr unsigned kEventOff = 0x400;
constexpr unsigned kEventStride = 16; /* 8B 事件按 16B 对齐，便于对读。 */
constexpr unsigned kDmaBytes = kEventOff + kQueueSize * kEventStride;

constexpr uint16_t kEvKey = 1;
constexpr uint16_t kEvRel = 2;
constexpr uint16_t kEvAbs = 3;

/* linux/input-event-codes.h 的 EV_KEY 码（只列本驱动需要的）。 */
constexpr uint16_t kKeyEsc = 1;
constexpr uint16_t kKey1 = 2;
constexpr uint16_t kKey0 = 11;
constexpr uint16_t kKeyMinus = 12;
constexpr uint16_t kKeyEqual = 13;
constexpr uint16_t kKeyBackspace = 14;
constexpr uint16_t kKeyTab = 15;
constexpr uint16_t kKeyQ = 16;
constexpr uint16_t kKeyP = 25;
constexpr uint16_t kKeyLeftBrace = 26;
constexpr uint16_t kKeyRightBrace = 27;
constexpr uint16_t kKeyEnter = 28;
constexpr uint16_t kKeyLeftCtrl = 29;
constexpr uint16_t kKeyA = 30;
constexpr uint16_t kKeyL = 38;
constexpr uint16_t kKeySemicolon = 39;
constexpr uint16_t kKeyApostrophe = 40;
constexpr uint16_t kKeyGrave = 41;
constexpr uint16_t kKeyLeftShift = 42;
constexpr uint16_t kKeyBackslash = 43;
constexpr uint16_t kKeyZ = 44;
constexpr uint16_t kKeyC = 46;
constexpr uint16_t kKeyM = 50;
constexpr uint16_t kKeyComma = 51;
constexpr uint16_t kKeyDot = 52;
constexpr uint16_t kKeySlash = 53;
constexpr uint16_t kKeyRightShift = 54;
constexpr uint16_t kKeyLeftAlt = 56;
constexpr uint16_t kKeySpace = 57;
constexpr uint16_t kKeyCapsLock = 58;
constexpr uint16_t kKeyRightCtrl = 97;
constexpr uint16_t kKeyRightAlt = 100;
/* 翻页/方向键（Shift 组合用于回看滚动历史）。 */
constexpr uint16_t kKeyPageUp = 104;
constexpr uint16_t kKeyPageDown = 109;
constexpr uint16_t kKeyUp = 103;
constexpr uint16_t kKeyDown = 108;

struct KeyState {
    bool shift;
    bool ctrl;
    bool alt;
    bool caps;
};

struct KeyMap {
    uint16_t code;
    char plain;
    char shifted;
};

/* 标准 US 键盘布局，与小节 3 的 Linux 键码一一对应。 */
constexpr KeyMap kKeyMap[] = {
    {kKeyQ, 'q', 'Q'}, {17, 'w', 'W'}, {18, 'e', 'E'}, {19, 'r', 'R'},
    {20, 't', 'T'}, {21, 'y', 'Y'}, {22, 'u', 'U'}, {23, 'i', 'I'},
    {24, 'o', 'O'}, {kKeyP, 'p', 'P'},
    {kKeyA, 'a', 'A'}, {31, 's', 'S'}, {32, 'd', 'D'}, {33, 'f', 'F'},
    {34, 'g', 'G'}, {35, 'h', 'H'}, {36, 'j', 'J'}, {37, 'k', 'K'},
    {kKeyL, 'l', 'L'},
    {kKeyZ, 'z', 'Z'}, {45, 'x', 'X'}, {46, 'c', 'C'}, {47, 'v', 'V'},
    {48, 'b', 'B'}, {49, 'n', 'N'}, {kKeyM, 'm', 'M'},
    {kKey1, '1', '!'}, {3, '2', '@'}, {4, '3', '#'}, {5, '4', '$'},
    {6, '5', '%'}, {7, '6', '^'}, {8, '7', '&'}, {9, '8', '*'},
    {10, '9', '('}, {kKey0, '0', ')'},
    {kKeyMinus, '-', '_'}, {kKeyEqual, '=', '+'},
    {kKeyLeftBrace, '[', '{'}, {kKeyRightBrace, ']', '}'},
    {kKeySemicolon, ';', ':'}, {kKeyApostrophe, '\'', '"'},
    {kKeyGrave, '`', '~'}, {kKeyBackslash, '\\', '|'},
    {kKeyComma, ',', '<'}, {kKeyDot, '.', '>'}, {kKeySlash, '/', '?'},
    {kKeySpace, ' ', ' '},
};

struct VirtioInput {
    PciTransport transport;
    wenkernel::mm::DmaBuffer dma;

    volatile VqDesc* desc;
    volatile VqAvailElem* avail;
    volatile VqUsed* used;
    unsigned char* events; /* kQueueSize 个 16B 事件槽。 */
    uint16_t last_used;
    bool in_use;
    KeyState keys;
    char name[64];
};

VirtioInput g_input;

inline void barrier() {
    __asm__ volatile("" ::: "memory");
}

/* 纯解码：不触碰设备状态，自测可独立构造 KeyState 调用。
 * 返回 true 时 *out 是应注入 TTY 的字节；修饰键与未映射键返回 false。 */
bool translate_event(KeyState* st, uint16_t type, uint16_t code, uint32_t value,
                     char* out) {
    if (out != nullptr) {
        *out = 0;
    }
    if (st == nullptr || type != kEvKey) {
        return false;
    }

    const bool pressed = value != 0;
    switch (code) {
    case kKeyLeftShift:
    case kKeyRightShift:
        st->shift = pressed;
        return false;
    case kKeyLeftCtrl:
    case kKeyRightCtrl:
        st->ctrl = pressed;
        return false;
    case kKeyLeftAlt:
    case kKeyRightAlt:
        st->alt = pressed;
        return false;
    case kKeyCapsLock:
        /* M26：CapsLock 是"按一次翻一次"，不是按住生效。 */
        if (pressed) {
            st->caps = !st->caps;
        }
        return false;
    default:
        break;
    }
    if (!pressed) {
        return false;
    }

    char c = 0;
    if (code == kKeyEnter) {
        c = '\r';
    } else if (code == kKeyBackspace) {
        c = 0x7F;
    } else if (code == kKeyTab) {
        c = '\t';
    } else if (code == kKeyEsc) {
        return false; /* 行规程会吞 ESC 引导序列，单发 ESC 无意义。 */
    } else {
        for (const KeyMap& entry : kKeyMap) {
            if (entry.code == code) {
                /* 字母：Shift 与 CapsLock 异或；数字/符号只受 Shift 影响
                 * （entry.plain 是字母才允许 Caps 提升）。 */
                const bool letter = entry.plain >= 'a' && entry.plain <= 'z';
                const bool upper = letter ? (st->shift != st->caps) : st->shift;
                c = upper ? entry.shifted : entry.plain;
                break;
            }
        }
    }
    if (c == 0) {
        return false;
    }

    if (st->ctrl) {
        if (c >= 'a' && c <= 'z') {
            c = static_cast<char>(c - 'a' + 1);
        } else if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 1);
        } else if (c == ' ' || c == '@') {
            return false; /* Ctrl-Space/Ctrl-@ 生成 NUL，内核 TTY 无消费者。 */
        }
    }

    if (out != nullptr) {
        *out = c;
    }
    return true;
}

void read_device_name(VirtioInput* input) {
    input->name[0] = 0;
    if (input->transport.device_cfg == nullptr ||
        input->transport.device_cfg_len < 9) {
        return;
    }
    /* struct virtio_input_config：select(0) subsel(1) size(2)
     * reserved(3..7) union(8...)。CFG_ID_NAME = 0x01。 */
    input->transport.device_cfg[0] = 0x01;
    input->transport.device_cfg[1] = 0;
    barrier();
    unsigned size = input->transport.device_cfg[2];
    if (size > sizeof(input->name) - 1) {
        size = sizeof(input->name) - 1;
    }
    if (8 + size > input->transport.device_cfg_len) {
        size = input->transport.device_cfg_len - 8;
    }
    for (unsigned i = 0; i < size; ++i) {
        input->name[i] = static_cast<char>(input->transport.device_cfg[8 + i]);
    }
    input->name[size] = 0;
}

void release(VirtioInput* input) {
    if (input == nullptr) {
        return;
    }
    if (input->transport.ready) {
        (void)pci_transport_reset(input->transport);
    }
    if (input->dma.valid) {
        wenkernel::mm::dma_free(&input->dma);
    }
    input->in_use = false;
}

bool match(const wenkernel::device::Device& device) {
    if (device.vendor_id != kVendorId) {
        return false;
    }
    return device.device_id == kDeviceIdLegacy ||
           device.device_id == kDeviceIdModern;
}

bool probe(wenkernel::device::Device& device) {
    if (g_input.in_use) {
        serial_puts_line("[virtio] input device slot already in use");
        return false;
    }
    VirtioInput input{};
    input.desc = nullptr;
    input.avail = nullptr;
    input.used = nullptr;
    input.events = nullptr;
    input.last_used = 0;
    input.keys = KeyState{false, false, false, false};

    if (!pci_transport_init(device, &input.transport, 0)) {
        return false;
    }
    if (!wenkernel::mm::dma_alloc(kDmaBytes, &input.dma)) {
        serial_puts_line("[virtio] input dma_alloc failed");
        input.transport.ready = false;
        return false;
    }

    unsigned char* base = static_cast<unsigned char*>(input.dma.virt);
    input.desc = reinterpret_cast<volatile VqDesc*>(base + kDescOff);
    input.avail = reinterpret_cast<volatile VqAvailElem*>(base + kAvailOff);
    input.used = reinterpret_cast<volatile VqUsed*>(base + kUsedOff);
    input.events = base + kEventOff;

    if (!pci_transport_setup_queue(input.transport, 0,
                                   input.dma.phys + kDescOff,
                                   input.dma.phys + kAvailOff,
                                   input.dma.phys + kUsedOff, kQueueSize) ||
        input.transport.queues[0].size != kQueueSize) {
        serial_puts_line("[virtio] input queue setup failed");
        release(&input);
        return false;
    }

    /* 事件队列挂满 device-writable 描述符；每个描述符一个 8B 事件槽。 */
    for (unsigned i = 0; i < kQueueSize; ++i) {
        input.desc[i].addr = input.dma.phys + kEventOff + i * kEventStride;
        input.desc[i].len = 8;
        input.desc[i].flags = kVqDescWrite;
        input.desc[i].next = 0;
        input.avail->ring[i] = static_cast<uint16_t>(i);
    }
    barrier();
    input.avail->flags = 0;
    input.avail->idx = kQueueSize;

    /* 先落到全局槽再编程中断（handler ctx 必须是稳定地址）。 */
    g_input = input;
    (void)pci_transport_enable_irq(g_input.transport, device, 1, "virtio-input");
    if (!pci_transport_start(g_input.transport)) {
        serial_puts_line("[virtio] input DRIVER_OK failed");
        release(&g_input);
        return false;
    }

    g_input.in_use = true;
    device.driver_data = &g_input;
    /* 描述符在 DRIVER_OK 之前已挂好；再通知一次让设备立即取走事件缓冲。 */
    pci_transport_notify_queue(g_input.transport, 0);
    read_device_name(&g_input);
    serial_write_str("[virtio] input ready: name=\"");
    serial_write_str(g_input.name[0] != 0 ? g_input.name : "unknown");
    serial_write_str("\" irq=");
    serial_write_str(pci_transport_irq_mode(g_input.transport));
    serial_write_str("\r\n");

    /* tty::init() 晚于 device_init()；attach 会被挂起并在 init 末尾套用。 */
    wenkernel_tty_attach_input_source("virtio-input");
    return true;
}

void remove(wenkernel::device::Device& device) {
    if (device.driver_data == &g_input) {
        release(&g_input);
        device.driver_data = nullptr;
    }
}

const wenkernel::device::Driver kDriver{"virtio-input", match, probe, remove};

} // namespace

void register_input_driver() {
    (void)wenkernel::device::driver_register(&kDriver);
}

void input_poll() {
    VirtioInput* input = &g_input;
    if (!input->in_use || input->avail == nullptr || input->used == nullptr ||
        input->events == nullptr) {
        return;
    }

    bool requeued = false;
    while (input->last_used != input->used->idx) {
        const uint16_t slot = input->last_used % kQueueSize;
        const volatile VqUsedElem& elem = input->used->ring[slot];
        const unsigned id = elem.id;
        if (id < kQueueSize) {
            const unsigned char* p = input->events + id * kEventStride;
            barrier();
            const uint16_t type = static_cast<uint16_t>(p[0] | (p[1] << 8));
            const uint16_t code = static_cast<uint16_t>(p[2] | (p[3] << 8));
            const uint32_t value = static_cast<uint32_t>(p[4]) |
                                   (static_cast<uint32_t>(p[5]) << 8) |
                                   (static_cast<uint32_t>(p[6]) << 16) |
                                   (static_cast<uint32_t>(p[7]) << 24);
            char c = 0;
            /* M26：Shift+PageUp/PageDown/Up/Down 翻滚动历史。必须早于行规程：
             * cooked 模式会把 ESC 引导序列整体丢弃，方向键到不了应用。 */
            if (type == kEvKey && value != 0 && input->keys.shift &&
                (code == kKeyPageUp || code == kKeyPageDown ||
                 code == kKeyUp || code == kKeyDown)) {
                if (code == kKeyPageUp) {
                    wenkernel_fb_scroll_pages(1);
                } else if (code == kKeyPageDown) {
                    wenkernel_fb_scroll_pages(-1);
                } else if (code == kKeyUp) {
                    wenkernel_fb_scroll_lines(1);
                } else {
                    wenkernel_fb_scroll_lines(-1);
                }
            } else if (translate_event(&input->keys, type, code, value, &c) && c != 0) {
                /* M26：有字符输入就回实时屏（翻着历史打字看不到回显）。 */
                wenkernel_fb_scroll_bottom();
                wenkernel_tty_inject_char(c);
            }
            input->avail->ring[input->avail->idx % kQueueSize] =
                static_cast<uint16_t>(id);
            barrier();
            input->avail->idx = static_cast<uint16_t>(input->avail->idx + 1);
            requeued = true;
        }
        input->last_used = static_cast<uint16_t>(input->last_used + 1);
    }
    if (requeued) {
        pci_transport_notify_queue(input->transport, 0);
    }
}

#if WENKERNEL_SELFTEST
int input_selftest() {
    if (!g_input.in_use) {
        return -1;
    }
    if (g_input.avail == nullptr || g_input.desc == nullptr ||
        g_input.avail->idx < kQueueSize) {
        return 0;
    }

    KeyState st{false, false, false, false};
    char c = 0;
    bool ok = true;
    ok = ok && translate_event(&st, kEvKey, kKeyQ, 1, &c) && c == 'q';
    ok = ok && translate_event(&st, kEvKey, kKeyLeftShift, 1, &c) && c == 0;
    ok = ok && translate_event(&st, kEvKey, kKeyA, 1, &c) && c == 'A';
    ok = ok && translate_event(&st, kEvKey, kKeyLeftShift, 0, &c) && c == 0;
    /* M26：CapsLock 翻转 + Shift 异或；Caps 不影响数字/符号。 */
    ok = ok && translate_event(&st, kEvKey, kKeyCapsLock, 1, &c) && c == 0 && st.caps;
    ok = ok && translate_event(&st, kEvKey, kKeyA, 1, &c) && c == 'A';
    ok = ok && translate_event(&st, kEvKey, kKeyLeftShift, 1, &c) && c == 0;
    ok = ok && translate_event(&st, kEvKey, kKeyA, 1, &c) && c == 'a';
    ok = ok && translate_event(&st, kEvKey, kKey1, 1, &c) && c == '!';
    ok = ok && translate_event(&st, kEvKey, kKeyLeftShift, 0, &c) && c == 0;
    ok = ok && translate_event(&st, kEvKey, kKey1, 1, &c) && c == '1';
    ok = ok && translate_event(&st, kEvKey, kKeyCapsLock, 0, &c) && c == 0 && st.caps;
    ok = ok && translate_event(&st, kEvKey, kKeyCapsLock, 1, &c) && c == 0 && !st.caps;
    ok = ok && translate_event(&st, kEvKey, kKeyA, 1, &c) && c == 'a';
    ok = ok && translate_event(&st, kEvKey, kKeyLeftCtrl, 1, &c) && c == 0;
    ok = ok && translate_event(&st, kEvKey, kKeyC, 1, &c) && c == 0x03;
    ok = ok && translate_event(&st, kEvKey, kKeyLeftCtrl, 0, &c) && c == 0;
    ok = ok && translate_event(&st, kEvKey, kKeyEnter, 1, &c) && c == '\r';
    ok = ok && translate_event(&st, kEvKey, kKeyBackspace, 1, &c) &&
         static_cast<unsigned char>(c) == 0x7F;
    ok = ok && !translate_event(&st, kEvRel, 0, 1, &c);
    ok = ok && !translate_event(&st, kEvAbs, 0, 1, &c);
    return ok ? 1 : 0;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::virtio


