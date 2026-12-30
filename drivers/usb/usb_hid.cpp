/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "drivers/usb/usb.h"

#include "config/serial.h"
#include "drivers/fb/fb.h"
#include "drivers/input/evdev.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/dma.h"

extern "C" void wenkernel_tty_inject_char(char c);

namespace wenkernel::usb {

namespace {

using namespace wenkernel::input;

constexpr unsigned kMaxHidStates = 8;
constexpr unsigned kMaxFields = 40;

/* 报告描述符解析出的一个输入字段。 */
struct HidField {
    uint8_t report_id;
    uint16_t bit_offset;
    uint8_t bit_size;
    uint8_t report_count; /* array：本字段含几个 usage 项；variable 拆开后恒 1 */
    uint8_t flags;        /* 1 = variable，2 = array，4 = relative */
    uint8_t page;       /* usage page（低 8 位，够 HID 常用页） */
    uint16_t usage_min; /* variable：本字段的 usage；array：usage 下界 */
    uint16_t usage_max; /* array 上界（0 = 未知） */
    int32_t logical_min;
};

struct HidState {
    bool used;
    unsigned device;
    int evdev;
    uint8_t kind; /* 1 = keyboard，2 = mouse */
    bool boot;    /* true = 用 boot 协议 8/3 字节报告 */
    bool uses_report_id;
    uint8_t report_id;
    bool fields_ready;
    bool shift;
    bool ctrl;
    bool alt;
    bool caps;
    uint8_t mod_bits;
    uint8_t keys[6];
    unsigned key_count;
    uint32_t buttons;
    int last_x;
    int last_y;
    mm::DmaBuffer dma;
    unsigned buffer_length;
    HidField fields[kMaxFields];
    unsigned field_count;
};

HidState s_states[kMaxHidStates];

/* ---------------- HID usage → Linux 键码 ---------------- */
/* 覆盖 Keyboard/Keypad 页（0x07）0x04..0x67 与 0xE0..0xE7 修饰键。
 * 表值是该 usage 对应的 Linux KEY_*（uapi/linux/input-event-codes.h）。 */
constexpr uint16_t kUsageToKey[0x68 - 0x04] = {
    30,  48,  46,  32,  18,  33,  34,  35,  23,  36,  37,  38,  50,  49,
    24,  25,  16,  19,  31,  20,  22,  47,  17,  45,  21,  44,  2,   3,
    4,   5,   6,   7,   8,   9,   10,  11,  28,  1,   14,  15,  57,  12,
    13,  26,  27,  43,  86,  39,  40,  41,  51,  52,  53,  58,  59,  60,
    61,  62,  63,  64,  65,  66,  67,  68,  87,  88,  99,  70,  119, 110,
    102, 104, 111, 107, 109, 106, 105, 108, 103, 69,  98,  55,  74,  78,
    96,  79,  80,  81,  75,  76,  77,  71,  72,  73,  82,  83,  86,  127,
    116, 117,
};

uint16_t usage_to_key(uint16_t usage) {
    if (usage >= 0x04 && usage <= 0x67) {
        return kUsageToKey[usage - 0x04];
    }
    if (usage >= 0xE0 && usage <= 0xE7) {
        static const uint16_t mods[8] = {29, 42, 56, 125, 97, 54, 100, 126};
        return mods[usage - 0xE0];
    }
    return 0;
}

/* ---------------- usage → TTY ASCII（与 PS/2 行规程同款注入） ---------------- */
/* caps：CapsLock 状态。只有字母受它影响（与 Shift 异或），数字/符号只看 shift。 */
char usage_ascii(uint16_t usage, bool shift, bool caps) {
    if (usage >= 0x04 && usage <= 0x1D) { /* a..z */
        char c = static_cast<char>('a' + (usage - 0x04));
        const bool upper = shift != caps;
        return upper ? static_cast<char>(c - 'a' + 'A') : c;
    }
    if (usage >= 0x1E && usage <= 0x27) { /* 1..9, 0 */
        const uint16_t digit = usage == 0x27 ? 0 : (usage - 0x1E + 1);
        if (!shift) {
            return static_cast<char>('0' + digit);
        }
        static const char shifted[10] = {')', '!', '@', '#', '$', '%', '^',
                                         '&', '*', '('};
        return shifted[digit];
    }
    switch (usage) {
    case 0x28: return '\r';
    case 0x29: return 0x1B;
    case 0x2A: return '\b';
    case 0x2B: return '\t';
    case 0x2C: return ' ';
    case 0x2D: return shift ? '_' : '-';
    case 0x2E: return shift ? '+' : '=';
    case 0x2F: return shift ? '{' : '[';
    case 0x30: return shift ? '}' : ']';
    case 0x31: return shift ? '|' : '\\';
    case 0x32: return shift ? '~' : '#';
    case 0x33: return shift ? ':' : ';';
    case 0x34: return shift ? '"' : '\'';
    case 0x35: return shift ? '~' : '\x60';
    case 0x36: return shift ? '<' : ',';
    case 0x37: return shift ? '>' : '.';
    case 0x38: return shift ? '?' : '/';
    default: return 0;
    }
}

HidState* state_for(unsigned device) {
    for (unsigned i = 0; i < kMaxHidStates; i++) {
        if (s_states[i].used && s_states[i].device == device) {
            return &s_states[i];
        }
    }
    return nullptr;
}

HidState* state_free() {
    for (unsigned i = 0; i < kMaxHidStates; i++) {
        if (!s_states[i].used) {
            return &s_states[i];
        }
    }
    return nullptr;
}

/* ---------------- 报告描述符解析 ---------------- */
bool add_field(HidState& s, uint32_t usage_page, uint32_t report_size,
               uint32_t report_count, uint32_t flags, uint16_t usage_min,
               uint16_t usage_max, uint8_t report_id, int32_t logical_min) {
    if (report_size == 0 || report_count == 0 || report_count > 64) {
        return true;
    }
    if (s.field_count >= kMaxFields) {
        return false;
    }
    HidField& f = s.fields[s.field_count++];
    f.report_id = report_id;
    f.bit_size = static_cast<uint8_t>(report_size > 32 ? 32 : report_size);
    f.report_count = static_cast<uint8_t>(report_count > 32 ? 32 : report_count);
    f.flags = static_cast<uint8_t>(flags);
    f.page = static_cast<uint8_t>(usage_page & 0xFFu);
    f.usage_min = usage_min;
    f.usage_max = usage_max;
    f.logical_min = logical_min;
    f.bit_offset = 0; /* 稍后由调用方按位游标赋值 */
    return true;
}

/* 把报告描述符解析成 HidField 列表（variable 字段已按 usage 拆开）。 */
bool parse_report_descriptor(HidState& s, const uint8_t* desc, unsigned length) {
    s.field_count = 0;
    s.uses_report_id = false;
    s.report_id = 0;

    uint32_t usage_page = 0;
    uint32_t report_size = 0;
    uint32_t report_count = 0;
    uint32_t current_id = 0;
    int32_t logical_min = 0;
    uint32_t usages[32];
    unsigned usage_count = 0;
    int32_t usage_min = -1;
    int32_t usage_max = -1;
    uint32_t bit_pos[16];
    for (unsigned i = 0; i < 16; i++) {
        bit_pos[i] = 0;
    }

    unsigned i = 0;
    while (i < length) {
        const uint8_t prefix = desc[i++];
        unsigned data_size = prefix & 0x3u;
        if (data_size == 3) {
            data_size = 4;
        }
        const unsigned tag = (prefix >> 4) & 0xFu;
        const unsigned type = (prefix >> 2) & 0x3u;
        if (i + data_size > length) {
            return false;
        }
        uint32_t data = 0;
        for (unsigned k = 0; k < data_size; k++) {
            data |= static_cast<uint32_t>(desc[i + k]) << (8u * k);
        }
        i += data_size;

        if (type == 1) { /* Global */
            switch (tag) {
            case 0: usage_page = data; break;
            case 1: logical_min = static_cast<int32_t>(data); break;
            case 7: report_size = data; break;
            case 8:
                current_id = data;
                if (data > 0 && data < 16) {
                    s.uses_report_id = true;
                } else if (data >= 16) {
                    return false;
                }
                break;
            case 9: report_count = data; break;
            default: break;
            }
        } else if (type == 2) { /* Local */
            switch (tag) {
            case 0:
                if (usage_count < 32) {
                    usages[usage_count++] = data;
                }
                break;
            case 1: usage_min = static_cast<int32_t>(data); break;
            case 2: usage_max = static_cast<int32_t>(data); break;
            default: break;
            }
        } else if (type == 0) { /* Main */
            if (tag == 8 /* Input */) {
                const bool constant = (data & 0x01u) != 0;
                const bool variable = (data & 0x02u) != 0;
                const bool relative = (data & 0x04u) != 0;
                const uint32_t base = bit_pos[current_id & 0xF];
                if (!constant && report_size <= 32) {
                    uint8_t flags = 0;
                    if (variable) flags |= 1;
                    if (!variable) flags |= 2;
                    if (relative) flags |= 4;
                    if (variable) {
                        /* 每个 usage 一个字段；report_count 多出的位是填充。 */
                        const unsigned limit = report_count < usage_count
                                                   ? report_count
                                                   : usage_count;
                        for (unsigned k = 0; k < limit; k++) {
                            if (!add_field(s, usage_page, report_size, 1, flags,
                                           static_cast<uint16_t>(usages[k]), 0,
                                           static_cast<uint8_t>(current_id),
                                           logical_min)) {
                                return false;
                            }
                            s.fields[s.field_count - 1].bit_offset =
                                static_cast<uint16_t>(base + k * report_size);
                        }
                        if (usage_count == 0 && usage_min >= 0) {
                            for (unsigned k = 0; k < report_count; k++) {
                                if (!add_field(s, usage_page, report_size, 1,
                                               flags,
                                               static_cast<uint16_t>(usage_min + k),
                                               0,
                                               static_cast<uint8_t>(current_id),
                                               logical_min)) {
                                    return false;
                                }
                                s.fields[s.field_count - 1].bit_offset =
                                    static_cast<uint16_t>(base + k * report_size);
                            }
                        }
                    } else {
                        if (!add_field(s, usage_page, report_size, report_count,
                                       flags,
                                       usage_min >= 0
                                           ? static_cast<uint16_t>(usage_min)
                                           : static_cast<uint16_t>(usages[0]),
                                       usage_max >= 0
                                           ? static_cast<uint16_t>(usage_max)
                                           : 0,
                                       static_cast<uint8_t>(current_id),
                                       logical_min)) {
                            return false;
                        }
                        s.fields[s.field_count - 1].bit_offset =
                            static_cast<uint16_t>(base);
                    }
                }
                bit_pos[current_id & 0xF] = base + report_size * report_count;
                usage_count = 0;
                usage_min = -1;
                usage_max = -1;
            } else if (tag == 9 /* Output */ || tag == 11 /* Feature */) {
                bit_pos[current_id & 0xF] =
                    bit_pos[current_id & 0xF] + report_size * report_count;
                usage_count = 0;
                usage_min = -1;
                usage_max = -1;
            } else if (tag == 10 /* Collection */ || tag == 12 /* End Collection */) {
                usage_count = 0;
                usage_min = -1;
                usage_max = -1;
            }
        }
    }
    s.fields_ready = s.field_count > 0;
    return s.fields_ready;
}

/* ---------------- 位提取 ---------------- */
int32_t extract_bits(const uint8_t* data, unsigned length, unsigned bit_offset,
                     unsigned bit_size, bool signed_value) {
    if (bit_size == 0 || bit_size > 32) {
        return 0;
    }
    unsigned byte = bit_offset / 8u;
    unsigned shift = bit_offset % 8u;
    if (byte >= length) {
        return 0;
    }
    uint64_t chunk = 0;
    for (unsigned k = 0; k < 5 && byte + k < length; k++) {
        chunk |= static_cast<uint64_t>(data[byte + k]) << (8u * k);
    }
    const uint64_t mask = (1ull << bit_size) - 1ull;
    uint64_t value = (chunk >> shift) & mask;
    if (signed_value && bit_size < 32 && (value & (1ull << (bit_size - 1u))) != 0) {
        value |= ~mask;
    }
    return static_cast<int32_t>(value);
}

/* ---------------- 键盘 ---------------- */
void keyboard_emit(HidState& s, uint8_t mod_bits, const uint8_t* keys,
                   unsigned key_count) {
    const uint8_t changed = static_cast<uint8_t>(mod_bits ^ s.mod_bits);
    s.mod_bits = mod_bits;
    for (unsigned bit = 0; bit < 8; bit++) {
        if ((changed & (1u << bit)) == 0) {
            continue;
        }
        const bool pressed = (mod_bits & (1u << bit)) != 0;
        const uint16_t key = usage_to_key(static_cast<uint16_t>(0xE0 + bit));
        evdev_emit(s.evdev, kEvKey, key, pressed ? 1 : 0);
        if (bit == 1 || bit == 5) {
            s.shift = pressed;
        } else if (bit == 0 || bit == 4) {
            s.ctrl = pressed;
        } else if (bit == 2 || bit == 6) {
            s.alt = pressed;
        }
    }

    /* 新键按下。 */
    for (unsigned i = 0; i < key_count; i++) {
        const uint8_t usage = keys[i];
        if (usage == 0) {
            continue;
        }
        bool seen = false;
        for (unsigned k = 0; k < s.key_count; k++) {
            if (s.keys[k] == usage) {
                seen = true;
                break;
            }
        }
        if (seen) {
            continue;
        }
        const uint16_t key = usage_to_key(usage);
        if (key == 0) {
            continue;
        }
        evdev_emit(s.evdev, kEvKey, key, 1);
        /* M26：CapsLock（usage 0x39）是切换而不是按住生效；翻页键在 Shift
         * 组合下翻滚动历史（先于行规程，cooked 模式会吞 ESC 序列）。 */
        if (usage == 0x39) {
            s.caps = !s.caps;
            continue;
        }
        if (s.shift) {
            if (usage == 0x4B) {
                wenkernel_fb_scroll_pages(1);
                continue;
            }
            if (usage == 0x4E) {
                wenkernel_fb_scroll_pages(-1);
                continue;
            }
            if (usage == 0x52) {
                wenkernel_fb_scroll_lines(1);
                continue;
            }
            if (usage == 0x51) {
                wenkernel_fb_scroll_lines(-1);
                continue;
            }
        }
        char ch = usage_ascii(usage, s.shift, s.caps);
        if (ch != 0) {
            if (s.ctrl && !s.alt) {
                if (ch >= 'a' && ch <= 'z') {
                    ch = static_cast<char>(ch - 'a' + 1);
                } else if (ch >= 'A' && ch <= 'Z') {
                    ch = static_cast<char>(ch - 'A' + 1);
                }
            }
            /* M26：有字符输入就回实时屏（翻着历史打字看不到回显）。 */
            wenkernel_fb_scroll_bottom();
            wenkernel_tty_inject_char(ch);
        }
    }

    /* 旧键释放。 */
    for (unsigned k = 0; k < s.key_count; k++) {
        const uint8_t usage = s.keys[k];
        if (usage == 0) {
            continue;
        }
        bool still = false;
        for (unsigned i = 0; i < key_count; i++) {
            if (keys[i] == usage) {
                still = true;
                break;
            }
        }
        if (still) {
            continue;
        }
        const uint16_t key = usage_to_key(usage);
        if (key != 0) {
            evdev_emit(s.evdev, kEvKey, key, 0);
        }
    }

    for (unsigned i = 0; i < 6; i++) {
        s.keys[i] = i < key_count ? keys[i] : 0;
    }
    s.key_count = key_count > 6 ? 6 : key_count;
    evdev_emit(s.evdev, kEvSyn, kSynReport, 0);
}

void decode_boot_keyboard(HidState& s, const uint8_t* data, unsigned length) {
    if (length < 8) {
        return;
    }
    uint8_t keys[6];
    unsigned count = 0;
    for (unsigned i = 2; i < 8; i++) {
        if (data[i] == 0) {
            continue;
        }
        bool dup = false;
        for (unsigned k = 0; k < count; k++) {
            if (keys[k] == data[i]) {
                dup = true;
                break;
            }
        }
        if (!dup && count < 6) {
            keys[count++] = data[i];
        }
    }
    keyboard_emit(s, data[0], keys, count);
}

void decode_field_keyboard(HidState& s, const uint8_t* data, unsigned length) {
    uint8_t mods = 0;
    uint8_t keys[6];
    unsigned count = 0;

    for (unsigned i = 0; i < s.field_count; i++) {
        const HidField& f = s.fields[i];
        if (f.page != 0x07) {
            continue;
        }
        if (f.flags & 2) { /* array：每项是一个 usage */
            unsigned entries = f.report_count;
            if (entries == 0) {
                entries = 6;
            }
            if (entries > 6) {
                entries = 6;
            }
            for (unsigned k = 0; k < entries; k++) {
                const uint32_t value = static_cast<uint32_t>(extract_bits(
                    data, length, f.bit_offset + k * f.bit_size, f.bit_size,
                    false));
                if (value == 0) {
                    continue;
                }
                uint32_t usage = value;
                if (f.usage_min != 0) {
                    usage = static_cast<uint32_t>(f.usage_min + value -
                                                  static_cast<uint32_t>(f.logical_min));
                }
                if (f.usage_max != 0 && usage > f.usage_max) {
                    continue;
                }
                if (count < 6) {
                    bool dup = false;
                    for (unsigned q = 0; q < count; q++) {
                        if (keys[q] == usage) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) {
                        keys[count++] = static_cast<uint8_t>(usage);
                    }
                }
            }
        } else if (f.bit_size == 1) {
            const int32_t value =
                extract_bits(data, length, f.bit_offset, 1, false);
            if (value != 0 && f.usage_min >= 0xE0 && f.usage_min <= 0xE7) {
                mods |= static_cast<uint8_t>(1u << (f.usage_min - 0xE0));
            }
        }
    }
    keyboard_emit(s, mods, keys, count);
}

/* ---------------- 鼠标 ---------------- */
void mouse_emit(HidState& s, uint32_t buttons, int dx, int dy, int wheel) {
    const uint32_t changed = buttons ^ s.buttons;
    s.buttons = buttons;
    for (unsigned bit = 0; bit < 8; bit++) {
        if ((changed & (1u << bit)) == 0) {
            continue;
        }
        const uint16_t code = static_cast<uint16_t>(kBtnLeft + bit);
        evdev_emit(s.evdev, kEvKey, code, (buttons & (1u << bit)) != 0 ? 1 : 0);
    }
    if (dx != 0) {
        evdev_emit(s.evdev, kEvRel, kRelX, dx);
    }
    if (dy != 0) {
        evdev_emit(s.evdev, kEvRel, kRelY, dy);
    }
    if (wheel != 0) {
        evdev_emit(s.evdev, kEvRel, 8 /* REL_WHEEL */, wheel);
    }
    evdev_emit(s.evdev, kEvSyn, kSynReport, 0);
}

void decode_boot_mouse(HidState& s, const uint8_t* data, unsigned length) {
    if (length < 3) {
        return;
    }
    const uint32_t buttons = data[0] & 0x07u;
    const int dx = static_cast<int8_t>(data[1]);
    /* HID boot 鼠标的 Y 正值向下，与 Linux REL_Y 同向，不要再取反
     * （PS/2 才是正值向上，两套坐标约定相反）。 */
    const int dy = static_cast<int8_t>(data[2]);
    const int wheel = length >= 4 ? static_cast<int8_t>(data[3]) : 0;
    mouse_emit(s, buttons, dx, dy, wheel);
}

void decode_field_mouse(HidState& s, const uint8_t* data, unsigned length) {
    uint32_t buttons = 0;
    int dx = 0;
    int dy = 0;
    int wheel = 0;
    for (unsigned i = 0; i < s.field_count; i++) {
        const HidField& f = s.fields[i];
        if (f.page == 0x09 && (f.flags & 1) != 0 && f.bit_size == 1) {
            const int32_t value =
                extract_bits(data, length, f.bit_offset, 1, false);
            if (value != 0 && f.usage_min >= 1 && f.usage_min <= 8) {
                buttons |= 1u << (f.usage_min - 1);
            }
        } else if (f.page == 0x01 && (f.flags & 1) != 0 && f.bit_size > 1) {
            const int32_t value = extract_bits(data, length, f.bit_offset,
                                               f.bit_size, true);
            if (f.usage_min == 0x30) {
                dx += value;
            } else if (f.usage_min == 0x31) {
                dy += value;
            } else if (f.usage_min == 0x38) {
                wheel += value;
            }
        }
    }
    mouse_emit(s, buttons, dx, dy, wheel);
}

/* ---------------- LED 回写（EVIOCSLED → SET_REPORT） ---------------- */
void hid_led_handler(void* ctx, int index, uint32_t led_mask) {
    (void)index;
    HidState* s = static_cast<HidState*>(ctx);
    if (s == nullptr || !s->used) {
        return;
    }
    const DeviceInfo* info = device_info(s->device);
    if (info == nullptr) {
        return;
    }
    uint8_t report = 0;
    if ((led_mask & (1u << kLedNumLock)) != 0) {
        report |= 0x01;
    }
    if ((led_mask & (1u << kLedCapsLock)) != 0) {
        report |= 0x02;
    }
    if ((led_mask & (1u << kLedScrollLock)) != 0) {
        report |= 0x04;
    }
    /* SET_REPORT（输出报告，report type = 2），数据 1 字节。 */
    (void)control_out(s->device, 0x21, 9, 0x0200, info->interface_number,
                      &report, 1, 200);
}

void resubmit(HidState& s) {
    if (!s.used || s.dma.virt == nullptr) {
        return;
    }
    const int rc = interrupt_in_submit(s.device,
                                       static_cast<unsigned char*>(s.dma.virt),
                                       s.buffer_length, hid_report);
    if (rc < 0) {
        static bool warned = false;
        if (!warned) {
            warned = true;
            serial_puts_line("[usb] hid resubmit failed");
        }
    }
}

} // namespace

void hid_report(unsigned device, const unsigned char* data, unsigned length) {
    HidState* s = state_for(device);
    if (s == nullptr) {
        return;
    }
    /* 带 Report ID 的描述符设备：报告首字节是 ID，不匹配的报告直接丢弃。 */
    const unsigned char* payload = data;
    unsigned payload_length = length;
    if (!s->boot && s->fields_ready && s->uses_report_id) {
        if (payload_length < 1 || payload[0] != s->report_id) {
            resubmit(*s);
            return;
        }
        payload++;
        payload_length--;
    }

    if (s->boot) {
        if (s->kind == 1) {
            decode_boot_keyboard(*s, payload, payload_length);
        } else {
            decode_boot_mouse(*s, payload, payload_length);
        }
    } else if (s->fields_ready) {
        if (s->kind == 1) {
            decode_field_keyboard(*s, payload, payload_length);
        } else {
            decode_field_mouse(*s, payload, payload_length);
        }
    }
    resubmit(*s);
}

void hid_attach(unsigned device) {
    const DeviceInfo* info = device_info(device);
    if (info == nullptr || info->interface_class != 3 || info->ep_in_address == 0) {
        return;
    }
    HidState* s = state_free();
    if (s == nullptr) {
        serial_puts_line("[usb] hid state table full");
        return;
    }
    memset(s, 0, sizeof(*s));
    s->used = true;
    s->device = device;
    s->evdev = -1;

    const bool boot_capable = info->interface_subclass == 1;
    /* protocol 1/2 才声明「boot 键盘/鼠标」；protocol 0 是 none，必须走描述符。 */
    const bool boot_protocol =
        boot_capable &&
        (info->interface_protocol == 1 || info->interface_protocol == 2);
    uint8_t kind = 0;
    if (boot_capable && info->interface_protocol == 1) {
        kind = 1;
    } else if (boot_capable && info->interface_protocol == 2) {
        kind = 2;
    }

    /* 非 boot 设备（或 boot 类别不明）解析报告描述符。 */
    if (kind == 0) {
        uint8_t report_desc[kMaxReportBytes];
        const int rc = control_in(device, 0x81, 6, 0x2200,
                                  info->interface_number, report_desc,
                                  sizeof(report_desc), 500);
        if (rc <= 0) {
            serial_puts_line("[usb] hid report descriptor failed");
            s->used = false;
            return;
        }
        if (!parse_report_descriptor(*s, report_desc,
                                     static_cast<unsigned>(rc))) {
            serial_puts_line("[usb] hid report descriptor unsupported");
            s->used = false;
            return;
        }
        for (unsigned i = 0; i < s->field_count; i++) {
            if (s->fields[i].page == 0x07) {
                kind = 1;
                break;
            }
            if (s->fields[i].page == 0x01 &&
                (s->fields[i].usage_min == 0x30 ||
                 s->fields[i].usage_min == 0x31)) {
                kind = 2;
            }
        }
        if (kind == 0) {
            for (unsigned i = 0; i < s->field_count; i++) {
                if (s->fields[i].page == 0x09) {
                    kind = 2;
                    break;
                }
            }
        }
    }

    if (kind == 0) {
        serial_write_str("[usb] hid interface unsupported class=");
        serial_write_dec(info->interface_class);
        serial_write_str("/");
        serial_write_dec(info->interface_subclass);
        serial_write_str("/");
        serial_write_dec(info->interface_protocol);
        serial_write_str("\r\n");
        s->used = false;
        return;
    }
    s->kind = kind;
    s->boot = false;
    if (s->fields_ready && s->uses_report_id) {
        s->report_id = s->fields[0].report_id;
    }

    /* boot 协议：SET_PROTOCOL(0)；失败则退回报告描述符解析。 */
    if (boot_protocol) {
        const int rc = control_out(device, 0x21, 0x0B, 0, info->interface_number,
                                   nullptr, 0, 200);
        if (rc >= 0) {
            s->boot = true;
        } else if (!s->fields_ready) {
            uint8_t report_desc[kMaxReportBytes];
            const int rc2 = control_in(device, 0x81, 6, 0x2200,
                                       info->interface_number, report_desc,
                                       sizeof(report_desc), 500);
            if (rc2 > 0) {
                (void)parse_report_descriptor(*s, report_desc,
                                              static_cast<unsigned>(rc2));
            }
        }
    }

    char name[64];
    if (info->product_name[0] != '\0') {
        unsigned i = 0;
        for (; info->product_name[i] != '\0' && i + 1 < sizeof(name); i++) {
            name[i] = info->product_name[i];
        }
        name[i] = '\0';
    } else if (kind == 1) {
        const char* fallback = "USB HID keyboard";
        unsigned i = 0;
        for (; fallback[i] != '\0' && i + 1 < sizeof(name); i++) {
            name[i] = fallback[i];
        }
        name[i] = '\0';
    } else {
        const char* fallback = "USB HID mouse";
        unsigned i = 0;
        for (; fallback[i] != '\0' && i + 1 < sizeof(name); i++) {
            name[i] = fallback[i];
        }
        name[i] = '\0';
    }

    s->evdev = evdev_register(name, "usb", 0x03 /* BUS_USB */, info->vendor,
                              info->product, info->release);
    if (s->evdev < 0) {
        serial_puts_line("[usb] evdev register failed");
        s->used = false;
        return;
    }

    if (kind == 1) {
        for (uint16_t usage = 0x04; usage <= 0x67; usage++) {
            const uint16_t key = usage_to_key(usage);
            if (key != 0) {
                evdev_set_bit(s->evdev, kEvKey, key);
            }
        }
        for (uint16_t usage = 0xE0; usage <= 0xE7; usage++) {
            evdev_set_bit(s->evdev, kEvKey, usage_to_key(usage));
        }
        evdev_set_bit(s->evdev, kEvLed, kLedNumLock);
        evdev_set_bit(s->evdev, kEvLed, kLedCapsLock);
        evdev_set_bit(s->evdev, kEvLed, kLedScrollLock);
        evdev_set_bit(s->evdev, kEvSyn, kSynReport);
        evdev_set_led_handler(s->evdev, hid_led_handler, s);
    } else {
        evdev_set_bit(s->evdev, kEvKey, kBtnLeft);
        evdev_set_bit(s->evdev, kEvKey, kBtnRight);
        evdev_set_bit(s->evdev, kEvKey, kBtnMiddle);
        for (uint16_t i = 0; i < 5; i++) {
            evdev_set_bit(s->evdev, kEvKey, static_cast<uint16_t>(0x113 + i));
        }
        evdev_set_bit(s->evdev, kEvRel, kRelX);
        evdev_set_bit(s->evdev, kEvRel, kRelY);
        evdev_set_bit(s->evdev, kEvRel, 8);
        evdev_set_bit(s->evdev, kEvSyn, kSynReport);
    }

    unsigned buffer_length = info->ep_in_max_packet;
    if (buffer_length < 8) {
        buffer_length = 8;
    }
    if (buffer_length > 64) {
        buffer_length = 64;
    }
    if (!mm::dma_alloc(4096, &s->dma)) {
        serial_puts_line("[usb] hid dma alloc failed");
        evdev_unregister(s->evdev);
        s->used = false;
        return;
    }
    memset(s->dma.virt, 0, s->dma.size);
    s->buffer_length = buffer_length;

    serial_write_str("[usb] hid ");
    serial_write_str(kind == 1 ? "keyboard" : "mouse");
    serial_write_str(" evdev=");
    serial_write_dec(static_cast<unsigned>(s->evdev));
    serial_write_str(" protocol=");
    serial_write_str(s->boot ? "boot" : "report");
    serial_write_str("\r\n");

    resubmit(*s);
}

void hid_detach(unsigned device) {
    HidState* s = state_for(device);
    if (s == nullptr) {
        return;
    }
    if (s->evdev >= 0) {
        evdev_unregister(s->evdev);
    }
    if (s->dma.virt != nullptr) {
        (void)mm::dma_free(&s->dma);
    }
    memset(s, 0, sizeof(*s));
}

} // namespace wenkernel::usb

