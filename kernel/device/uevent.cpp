/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kernel/device/uevent.h"

#include "config/serial.h"
#include "kernel/device/device.h"
#include "kernel/lib/memory.h"
#include "net/netlink.h"

namespace wenkernel::device {

namespace {

unsigned str_len(const char* s) {
    if (s == nullptr) {
        return 0;
    }
    unsigned n = 0;
    while (s[n] != 0) {
        ++n;
    }
    return n;
}

bool str_eq(const char* a, const char* b) {
    if (a == nullptr || b == nullptr) {
        return a == b;
    }
    unsigned i = 0;
    while (a[i] != 0 && b[i] != 0) {
        if (a[i] != b[i]) {
            return false;
        }
        ++i;
    }
    return a[i] == b[i];
}

bool append_char(char* buf, unsigned* len, unsigned cap, char c) {
    if (*len >= cap) {
        return false;
    }
    buf[*len] = c;
    ++*len;
    return true;
}

bool append_str(char* buf, unsigned* len, unsigned cap, const char* s) {
    const unsigned n = str_len(s);
    if (*len + n > cap) {
        return false;
    }
    if (n != 0) {
        memcpy(buf + *len, s, n);
    }
    *len += n;
    return true;
}

/* 十进制格式化（非负）；调用方保证 v >= 0。 */
bool append_dec(char* buf, unsigned* len, unsigned cap, unsigned v) {
    char tmp[12];
    unsigned n = 0;
    if (v == 0) {
        tmp[n++] = '0';
    } else {
        while (v > 0 && n < sizeof(tmp)) {
            tmp[n++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
    }
    if (*len + n > cap) {
        return false;
    }
    for (unsigned i = 0; i < n; ++i) {
        buf[*len + i] = tmp[n - 1 - i];
    }
    *len += n;
    return true;
}

bool append_kv(char* buf, unsigned* len, unsigned cap, const char* key,
               const char* value) {
    return append_str(buf, len, cap, key) && append_char(buf, len, cap, '=') &&
           append_str(buf, len, cap, value) &&
           append_char(buf, len, cap, '\0');
}

bool append_kv_dec(char* buf, unsigned* len, unsigned cap, const char* key,
                   unsigned value) {
    return append_str(buf, len, cap, key) && append_char(buf, len, cap, '=') &&
           append_dec(buf, len, cap, value) &&
           append_char(buf, len, cap, '\0');
}

void hex2(char* out, unsigned v) {
    constexpr char kDigits[] = "0123456789abcdef";
    out[0] = kDigits[(v >> 4) & 0xF];
    out[1] = kDigits[v & 0xF];
}

/* 在 haystack 里找 needle（含结尾 NUL 的完整键值行）。 */
bool contains(const char* haystack, unsigned hay_len, const char* needle) {
    const unsigned nlen = str_len(needle);
    if (nlen == 0 || nlen > hay_len) {
        return false;
    }
    for (unsigned i = 0; i + nlen <= hay_len; ++i) {
        unsigned j = 0;
        while (j < nlen && haystack[i + j] == needle[j]) {
            ++j;
        }
        if (j == nlen) {
            return true;
        }
    }
    return false;
}

} // namespace

int uevent_emit(const char* action, const char* devpath,
                const char* subsystem, const char* devname,
                int major, int minor, const char* devtype,
                const char* interface_name, int ifindex) {
    if (action == nullptr || devpath == nullptr) {
        return 0;
    }
    char buf[512];
    unsigned len = 0;
    const unsigned cap = sizeof(buf) - 1; /* 预留结尾空行 NUL */

    /* 首行：action@devpath */
    if (!append_str(buf, &len, cap, action) ||
        !append_char(buf, &len, cap, '@') ||
        !append_str(buf, &len, cap, devpath) ||
        !append_char(buf, &len, cap, '\0')) {
        return 0;
    }
    if (!append_kv(buf, &len, cap, "ACTION", action) ||
        !append_kv(buf, &len, cap, "DEVPATH", devpath)) {
        return 0;
    }
    if (subsystem != nullptr &&
        !append_kv(buf, &len, cap, "SUBSYSTEM", subsystem)) {
        return 0;
    }
    if (major >= 0 && !append_kv_dec(buf, &len, cap, "MAJOR",
                                     static_cast<unsigned>(major))) {
        return 0;
    }
    if (minor >= 0 && !append_kv_dec(buf, &len, cap, "MINOR",
                                     static_cast<unsigned>(minor))) {
        return 0;
    }
    if (devname != nullptr &&
        !append_kv(buf, &len, cap, "DEVNAME", devname)) {
        return 0;
    }
    if (devtype != nullptr &&
        !append_kv(buf, &len, cap, "DEVTYPE", devtype)) {
        return 0;
    }
    if (interface_name != nullptr &&
        !append_kv(buf, &len, cap, "INTERFACE", interface_name)) {
        return 0;
    }
    if (ifindex > 0 && !append_kv_dec(buf, &len, cap, "IFINDEX",
                                      static_cast<unsigned>(ifindex))) {
        return 0;
    }
    /* 结束空行（udev/mdev 按空行判定消息结束）。 */
    if (!append_char(buf, &len, cap, '\0')) {
        return 0;
    }
    return net::netlink_kobject_broadcast(buf, len);
}

int uevent_emit_device(const Device& dev, const char* action) {
    /* /devices/pci0000:00/0000:bb:dd.f */
    char path[64];
    unsigned len = 0;
    const char* prefix = "/devices/pci0000:00/";
    while (prefix[len] != 0) {
        path[len] = prefix[len];
        ++len;
    }
    constexpr char kHex[] = "0123456789abcdef";
    path[len++] = '0';
    path[len++] = '0';
    path[len++] = '0';
    path[len++] = '0';
    path[len++] = ':';
    path[len++] = kHex[(dev.bus_number >> 4) & 0xF];
    path[len++] = kHex[dev.bus_number & 0xF];
    path[len++] = ':';
    path[len++] = kHex[(dev.device_number >> 4) & 0xF];
    path[len++] = kHex[dev.device_number & 0xF];
    path[len++] = '.';
    path[len++] = kHex[dev.function_number & 0xF];
    path[len] = 0;
    return uevent_emit(action, path, "pci", nullptr, -1, -1, nullptr, nullptr,
                       0);
}

int uevent_emit_virtual(const char* action, const char* cls, const char* name,
                        const char* subsystem, int major, int minor,
                        const char* devtype, const char* interface_name,
                        int ifindex) {
    if (cls == nullptr || name == nullptr) {
        return 0;
    }
    char path[96];
    unsigned len = 0;
    const unsigned cap = sizeof(path) - 1;
    if (!append_str(path, &len, cap, "/devices/virtual/") ||
        !append_str(path, &len, cap, cls) ||
        !append_char(path, &len, cap, '/') ||
        !append_str(path, &len, cap, name)) {
        return 0;
    }
    path[len] = 0;
    return uevent_emit(action, path, subsystem, name, major, minor, devtype,
                       interface_name, ifindex);
}

int uevent_selftest() {
    const int id = net::netlink_socket(2 /* SOCK_DGRAM */,
                                       net::kNetlinkKobjectUevent);
    if (id < 0) {
        serial_puts_line("[uevent] selftest detail: socket failed");
        return 0;
    }
    if (net::netlink_bind(id, 0x1234, net::kUeventGroup) != 0) {
        serial_puts_line("[uevent] selftest detail: bind failed");
        net::netlink_close(id);
        return 0;
    }
    const int delivered = uevent_emit("add", "/devices/virtual/wenkernel-test",
                                      "wenkernel", "test0", 240, 7, "misc",
                                      nullptr, 3);
    if (delivered < 1) {
        serial_puts_line("[uevent] selftest detail: broadcast not delivered");
        net::netlink_close(id);
        return 0;
    }

    char buf[1024];
    unsigned out_len = 0;
    const int rc = net::netlink_recv(id, buf, sizeof(buf), &out_len, 0);
    bool ok = rc > 0 && out_len > 0 && out_len <= sizeof(buf);
    if (ok) {
        ok = contains(buf, out_len, "add@/devices/virtual/wenkernel-test") &&
             contains(buf, out_len, "ACTION=add") &&
             contains(buf, out_len, "DEVPATH=/devices/virtual/wenkernel-test") &&
             contains(buf, out_len, "SUBSYSTEM=wenkernel") &&
             contains(buf, out_len, "MAJOR=240") &&
             contains(buf, out_len, "MINOR=7") &&
             contains(buf, out_len, "DEVNAME=test0") &&
             contains(buf, out_len, "DEVTYPE=misc") &&
             contains(buf, out_len, "IFINDEX=3");
    }
    if (!ok) {
        serial_puts_line("[uevent] selftest detail: message mismatch");
    }

    /* 只收不发：uevent socket 的 send 必须 -EOPNOTSUPP。 */
    const char dummy[16] = {0};
    if (ok && net::netlink_send(id, dummy, sizeof(dummy), 0) != -95) {
        serial_puts_line("[uevent] selftest detail: send not rejected");
        ok = false;
    }
    net::netlink_close(id);
    return ok ? 1 : 0;
}

} // namespace wenkernel::device


/* M36：sysfs uevent 写面的 C 桥（rust/wenkernel-sys/src/sysfs.rs 调用）。
 * udev 的 coldplug 通过向 /sys/class/<class>/<name>/uevent 写 "add" 触发广播；
 * 参数与 uevent_emit 一一对应，devpath 不带 /sys 前缀。 */
extern "C" int wenkernel_device_uevent_emit(const char* action, const char* devpath,
                                            const char* subsystem, const char* devname,
                                            int major, int minor, const char* devtype,
                                            const char* interface_name, int ifindex) {
    return wenkernel::device::uevent_emit(action, devpath, subsystem, devname, major, minor,
                                          devtype, interface_name, ifindex);
}
