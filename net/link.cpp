/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "net/link.h"

#include "config/serial.h"
#include "kernel/device/uevent.h"
#include "kernel/driver/guardian.h"
#include "kernel/fs/poll_wq.h"
#include "net/accel.h"
#include "kernel/lib/memory.h"
#include "kernel/res/wrc_account.h"

namespace wenkernel::net {

namespace {

NetInterface s_interfaces[kMaxInterfaces] = {};
unsigned s_interface_count = 0;
bool s_initialized = false;
RxHandler s_rx_handler = nullptr;
void* s_rx_ctx = nullptr;

bool valid_index(unsigned index) {
    return index < kMaxInterfaces && s_interfaces[index].used;
}

/* 隔离（Failed）的驱动不再接收/发送帧；0 句柄表示接口无守护者。 */
bool guardian_available(const NetInterface& iface) {
    if (iface.guardian == wenkernel::guardian::kInvalidHandle) {
        return true;
    }
    return wenkernel::guardian::state(iface.guardian) !=
           wenkernel::guardian::State::Failed;
}

/* Guardian 自动登记的网络接口句柄；槽位复用后只有 ctx 匹配才注销。
 * ctx 为空表示接口没有可辨识的驱动私有指针，不能作为匹配键。 */
void release_tracked_interface(void* ctx) {
    if (ctx == nullptr) {
        return;
    }
    for (unsigned i = 0; i < kMaxInterfaces; i++) {
        if (s_interfaces[i].used && s_interfaces[i].ctx == ctx) {
            if_unregister(i);
            return;
        }
    }
}

void copy_name(char* dst, unsigned dst_len, const char* src) {
    unsigned i = 0;
    if (src != nullptr) {
        for (; i + 1 < dst_len && src[i] != '\0'; i++) {
            dst[i] = src[i];
        }
    }
    dst[i] = '\0';
}

bool loopback_transmit(void* ctx, const void* frame, unsigned length) {
    const unsigned index =
        static_cast<unsigned>(reinterpret_cast<uintptr_t>(ctx));
    receive(index, frame, length);
    return true;
}

const LinkOps kLoopbackOps = {loopback_transmit, nullptr};

/* 接收帧的公共入口：校验长度、更新统计、交给上层。 */
void deliver(unsigned index, const void* frame, unsigned length) {
    NetInterface& iface = s_interfaces[index];
    if (frame == nullptr || length < kEthHeaderLen || length > kEthMaxFrame) {
        iface.stats.rx_dropped++;
        iface.stats.rx_errors++;
        return;
    }
    iface.stats.rx_frames++;
    iface.stats.rx_bytes += length;
    if (s_rx_handler != nullptr) {
        s_rx_handler(index, frame, length, s_rx_ctx);
    }
    /* M26：入包即唤醒等待者。此前 socket 层没有任何异步唤醒点，recv 只能
     * 靠 1 tick（10 ms）超时轮询，ping 的 RTT 因此恒为 10 ms 的整数倍。
     * poll_signal 自己保存/恢复中断状态，可在 BH/IRQ 上下文调用。 */
    wenkernel_poll_signal();
}

struct Capture {
    unsigned count;
    unsigned length;
    unsigned char data[kEthMaxFrame];
};

void capture_frame(unsigned ifindex, const void* frame, unsigned length,
                   void* ctx) {
    (void)ifindex;
    Capture* capture = static_cast<Capture*>(ctx);
    if (capture == nullptr || length > sizeof(capture->data)) {
        return;
    }
    capture->count++;
    capture->length = length;
    memcpy(capture->data, frame, length);
}

bool bytes_equal(const unsigned char* a, const unsigned char* b, unsigned len) {
    for (unsigned i = 0; i < len; i++) {
        if (a[i] != b[i]) {
            return false;
        }
    }
    return true;
}

} // namespace

bool mac_is_zero(const MacAddress& mac) {
    for (unsigned i = 0; i < kEthAddrLen; i++) {
        if (mac.bytes[i] != 0) {
            return false;
        }
    }
    return true;
}

bool mac_is_broadcast(const MacAddress& mac) {
    for (unsigned i = 0; i < kEthAddrLen; i++) {
        if (mac.bytes[i] != 0xFF) {
            return false;
        }
    }
    return true;
}

bool mac_equal(const MacAddress& a, const MacAddress& b) {
    return bytes_equal(a.bytes, b.bytes, kEthAddrLen);
}

const char* mac_to_string(const MacAddress& mac, char* out, unsigned out_len) {
    static const char kHex[] = "0123456789abcdef";
    if (out == nullptr || out_len < 18) {
        return nullptr;
    }
    unsigned pos = 0;
    for (unsigned i = 0; i < kEthAddrLen; i++) {
        out[pos++] = kHex[(mac.bytes[i] >> 4) & 0xF];
        out[pos++] = kHex[mac.bytes[i] & 0xF];
        if (i + 1 < kEthAddrLen) {
            out[pos++] = ':';
        }
    }
    out[pos] = '\0';
    return out;
}

bool eth_parse(const void* frame, unsigned length, EthernetHeader* out) {
    if (frame == nullptr || out == nullptr || length < kEthHeaderLen) {
        return false;
    }
    memcpy(out, frame, sizeof(EthernetHeader));
    return true;
}

bool eth_type_of(const void* frame, unsigned length, uint16_t* type) {
    if (frame == nullptr || type == nullptr || length < kEthHeaderLen) {
        return false;
    }
    const auto* header = static_cast<const EthernetHeader*>(frame);
    *type = from_be16(header->type);
    return true;
}

bool init() {
    if (s_initialized) {
        return true;
    }
    memset(s_interfaces, 0, sizeof(s_interfaces));
    s_interface_count = 0;
    s_rx_handler = nullptr;
    s_rx_ctx = nullptr;
    s_initialized = true;
    accel::init();
    /* 这行以前把"未启用"一律写成 WENKERNEL_NO_ACCEL，而实际有三个来源：
     * 构建期 WENKERNEL_NO_ACCEL、accel 模块未加载（trampoline 无 ops）、
     * 运行时 auto-disabled。日志里那句话会误导排障，故改成中性表述。 */
    serial_puts_line(accel::enabled()
                         ? "[accel] datapath enabled"
                         : "[accel] datapath DISABLED (module not loaded or WENKERNEL_NO_ACCEL)");

    const MacAddress loopback_mac{{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}};
    const int index = if_register("lo", loopback_mac, kEthMaxFrame - kEthHeaderLen,
                                  true, &kLoopbackOps, nullptr);
    if (index < 0) {
        s_initialized = false;
        return false;
    }
    /* loopback 驱动从 ctx 取接口索引。 */
    s_interfaces[index].ctx =
        reinterpret_cast<void*>(static_cast<uintptr_t>(index));
    return true;
}

int if_register(const char* name, const MacAddress& mac, unsigned mtu,
                bool loopback, const LinkOps* ops, void* ctx) {
    if (!s_initialized || name == nullptr || name[0] == '\0' ||
        ops == nullptr || ops->transmit == nullptr) {
        return -1;
    }
    if (!loopback && mac_is_zero(mac)) {
        return -1;
    }
    if (mtu < 576 || mtu > kEthMaxFrame - kEthHeaderLen) {
        return -1;
    }

    unsigned slot = kMaxInterfaces;
    for (unsigned i = 0; i < kMaxInterfaces; i++) {
        if (!s_interfaces[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == kMaxInterfaces) {
        return -1;
    }

    NetInterface& iface = s_interfaces[slot];
    memset(&iface, 0, sizeof(iface));
    copy_name(iface.name, sizeof(iface.name), name);
    iface.mac = mac;
    iface.mtu = mtu;
    iface.link_up = true;
    iface.loopback = loopback;
    iface.used = true;
    iface.ops = ops;
    iface.ctx = ctx;
    iface.guardian = wenkernel::guardian::current_handle();

    if (!wenkernel::wrc::account::net_interface_registered()) {
        memset(&iface, 0, sizeof(iface));
        return -1;
    }

    if (slot >= s_interface_count) {
        s_interface_count = slot + 1;
    }
    (void)wenkernel::guardian::track_resource(
        wenkernel::guardian::ResourceKind::DeviceHandle,
        static_cast<uint64_t>(slot), release_tracked_interface, ctx);
    /* M11.6：接口注册即发 add uevent（INTERFACE + IFINDEX）。 */
    (void)wenkernel::device::uevent_emit_virtual(
        "add", "net", iface.name, "net", -1, -1, nullptr, iface.name,
        static_cast<int>(slot) + 1);
    return static_cast<int>(slot);
}

void if_unregister(unsigned index) {
    if (!valid_index(index)) {
        return;
    }
    char name[sizeof(s_interfaces[index].name)];
    memcpy(name, s_interfaces[index].name, sizeof(name));
    name[sizeof(name) - 1] = 0;
    const unsigned ifindex = index + 1;
    memset(&s_interfaces[index], 0, sizeof(s_interfaces[index]));
    wenkernel::wrc::account::net_interface_unregistered();
    while (s_interface_count > 0 &&
           !s_interfaces[s_interface_count - 1].used) {
        s_interface_count--;
    }
    (void)wenkernel::device::uevent_emit_virtual(
        "remove", "net", name, "net", -1, -1, nullptr, name,
        static_cast<int>(ifindex));
}

unsigned if_count() {
    unsigned count = 0;
    for (unsigned i = 0; i < kMaxInterfaces; i++) {
        if (s_interfaces[i].used) {
            count++;
        }
    }
    return count;
}

NetInterface* if_at(unsigned index) {
    return valid_index(index) ? &s_interfaces[index] : nullptr;
}

unsigned link_up_count() {
    unsigned count = 0;
    for (unsigned i = 0; i < kMaxInterfaces; i++) {
        if (s_interfaces[i].used && !s_interfaces[i].loopback &&
            s_interfaces[i].link_up && !s_interfaces[i].admin_down) {
            count++;
        }
    }
    return count;
}

int if_find(const char* name) {
    if (name == nullptr) {
        return -1;
    }
    for (unsigned i = 0; i < kMaxInterfaces; i++) {
        if (!s_interfaces[i].used) {
            continue;
        }
        const char* a = s_interfaces[i].name;
        const char* b = name;
        while (*a != '\0' && *a == *b) {
            a++;
            b++;
        }
        if (*a == '\0' && *b == '\0') {
            return static_cast<int>(i);
        }
    }
    return -1;
}

void if_set_link(unsigned index, bool up) {
    if (!valid_index(index)) {
        return;
    }
    s_interfaces[index].link_up = up;
}

void if_set_mac(unsigned index, const MacAddress& mac) {
    if (!valid_index(index)) {
        return;
    }
    s_interfaces[index].mac = mac;
}

bool transmit(unsigned index, const void* frame, unsigned length) {
    if (!valid_index(index)) {
        return false;
    }
    NetInterface& iface = s_interfaces[index];
    if (!guardian_available(iface)) {
        iface.stats.tx_dropped++;
        return false;
    }
    if (!iface.link_up || iface.admin_down || iface.ops == nullptr ||
        iface.ops->transmit == nullptr || frame == nullptr ||
        length < kEthHeaderLen || length > kEthMaxFrame) {
        iface.stats.tx_dropped++;
        return false;
    }
    bool sent = false;
    if (accel::available(index)) {
        sent = accel::transmit(index, frame, length);
    } else {
        /* 加速设备缺席或全部队列停止时走通用驱动路径。 */
        sent = iface.ops->transmit(iface.ctx, frame, length);
    }
    if (!sent) {
        iface.stats.tx_dropped++;
        return false;
    }
    iface.stats.tx_frames++;
    iface.stats.tx_bytes += length;
    return true;
}

void receive(unsigned index, const void* frame, unsigned length) {
    if (!valid_index(index)) {
        return;
    }
    if (!guardian_available(s_interfaces[index])) {
        return;
    }
    if (accel::available(index)) {
        accel::receive(index, frame, length);
        return;
    }
    deliver(index, frame, length);
}

void receive_staged(unsigned index, const void* frame, unsigned length) {
    if (!valid_index(index)) {
        return;
    }
    deliver(index, frame, length);
}

void set_rx_handler(RxHandler handler, void* ctx) {
    s_rx_handler = handler;
    s_rx_ctx = ctx;
}

RxHandler rx_handler() {
    return s_rx_handler;
}

void* rx_handler_ctx() {
    return s_rx_ctx;
}

void poll() {
    if (!s_initialized) {
        return;
    }
    for (unsigned i = 0; i < kMaxInterfaces; i++) {
        NetInterface& iface = s_interfaces[i];
        if (!iface.used) {
            continue;
        }
        if (accel::available(i)) {
            /* 加速器推进驱动完成项并排空接收暂存环。 */
            (void)accel::poll(i);
        } else if (iface.ops != nullptr && iface.ops->poll != nullptr) {
            iface.ops->poll(iface.ctx);
        }
    }
}

const NetStats& stats(unsigned index) {
    static const NetStats kEmpty = {};
    return valid_index(index) ? s_interfaces[index].stats : kEmpty;
}

#if WENKERNEL_SELFTEST
bool selftest() {
    if (!s_initialized) {
        return false;
    }

    const int loopback_index = if_find("lo");
    if (loopback_index < 0) {
        return false;
    }
    const unsigned index = static_cast<unsigned>(loopback_index);
    NetInterface* iface = if_at(index);
    if (iface == nullptr || !iface->loopback || !iface->link_up ||
        iface->mtu != kEthMaxFrame - kEthHeaderLen) {
        return false;
    }

    char mac_text[18];
    if (mac_to_string(iface->mac, mac_text, sizeof(mac_text)) == nullptr ||
        mac_text[0] != '0' || mac_text[1] != '2') {
        return false;
    }

    unsigned char frame[kEthMinFrame + 4];
    for (unsigned i = 0; i < sizeof(frame); i++) {
        frame[i] = static_cast<unsigned char>((i * 7 + 3) & 0xFF);
    }
    /* 合法的实验以太网帧：广播 + 本机 MAC + 0x88B5（本地实验类型）。 */
    for (unsigned i = 0; i < kEthAddrLen; i++) {
        frame[i] = 0xFF;
    }
    for (unsigned i = 0; i < kEthAddrLen; i++) {
        frame[kEthAddrLen + i] = iface->mac.bytes[i];
    }
    frame[12] = 0x88;
    frame[13] = 0xB5;

    Capture capture{};
    const RxHandler saved_handler = s_rx_handler;
    void* const saved_ctx = s_rx_ctx;
    set_rx_handler(capture_frame, &capture);

    const uint64_t tx_before = iface->stats.tx_frames;
    const uint64_t rx_before = iface->stats.rx_frames;
    bool ok = transmit(index, frame, sizeof(frame));
    ok = ok && capture.count == 1 && capture.length == sizeof(frame) &&
         bytes_equal(capture.data, frame, sizeof(frame));
    ok = ok && iface->stats.tx_frames == tx_before + 1 &&
         iface->stats.rx_frames == rx_before + 1;

    EthernetHeader header{};
    uint16_t type = 0;
    ok = ok && eth_parse(frame, sizeof(frame), &header) &&
         eth_type_of(frame, sizeof(frame), &type) && type == 0x88B5 &&
         mac_is_broadcast(header.dst) && mac_equal(header.src, iface->mac);

    /* 长度错误：小于以太网头的帧必须被拒绝并计 tx_dropped。 */
    const uint64_t drop_before = iface->stats.tx_dropped;
    ok = ok && !transmit(index, frame, kEthHeaderLen - 1);
    ok = ok && iface->stats.tx_dropped == drop_before + 1;

    /* 链路 down：发送必须失败并计数，恢复后重新可用。 */
    if_set_link(index, false);
    ok = ok && !transmit(index, frame, sizeof(frame));
    ok = ok && iface->stats.tx_dropped == drop_before + 2;
    if_set_link(index, true);
    ok = ok && iface->link_up;

    set_rx_handler(saved_handler, saved_ctx);
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::net

/* M11.5：sysfs（rust/wenkernel-sys/src/sysfs.rs）查询网络接口表的 C 桥。
 * MAC 由 mac_to_string 格式化成 "xx:xx:xx:xx:xx:xx"。 */
extern "C" unsigned wenkernel_net_if_count(void) {
    return wenkernel::net::if_count();
}

extern "C" int wenkernel_net_if_info(unsigned index, char* name, unsigned name_cap,
                                 char* mac_out, unsigned mac_cap, unsigned* mtu,
                                 int* link_up, int* admin_down, int* loopback) {
    const wenkernel::net::NetInterface* iface = wenkernel::net::if_at(index);
    if (iface == nullptr || !iface->used) {
        return -19; /* ENODEV */
    }
    if (name != nullptr && name_cap > 0) {
        unsigned n = 0;
        while (n + 1 < name_cap && n < sizeof(iface->name) && iface->name[n] != '\0') {
            name[n] = iface->name[n];
            n++;
        }
        name[n] = '\0';
    }
    if (mac_out != nullptr && mac_cap > 0) {
        mac_out[0] = '\0';
        if (wenkernel::net::mac_to_string(iface->mac, mac_out, mac_cap) == nullptr) {
            return -34; /* ERANGE */
        }
    }
    if (mtu != nullptr) {
        *mtu = iface->mtu;
    }
    if (link_up != nullptr) {
        *link_up = iface->link_up ? 1 : 0;
    }
    if (admin_down != nullptr) {
        *admin_down = iface->admin_down ? 1 : 0;
    }
    if (loopback != nullptr) {
        *loopback = iface->loopback ? 1 : 0;
    }
    return 0;
}


