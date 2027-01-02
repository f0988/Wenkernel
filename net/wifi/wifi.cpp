/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "net/wifi/wifi.h"

#include "kernel/lib/memory.h"

namespace wenkernel::wifi {

namespace {

constexpr unsigned kInvalidIf = 0xFFFFFFFFu;

struct WifiDev {
    bool used;
    unsigned ifindex;
    const WifiDevOps* ops;
    void* ctx;
    State state;
    State prev_state; /* 扫描结束后恢复的状态 */
    int last_error;
    char ssid[kSsidMaxLen + 1];
    MacAddress bssid;
    uint64_t polls;
    uint64_t deadline;
    bool has_deadline;
    ScanResult results[kMaxScanResults];
    unsigned result_count;
    WifiStats stats;
};

WifiDev s_devs[kMaxWifiDevs] = {};
bool s_initialized = false;

WifiDev* dev_at(unsigned dev) {
    return dev < kMaxWifiDevs && s_devs[dev].used ? &s_devs[dev] : nullptr;
}

void copy_ssid(char* dst, const char* src) {
    unsigned i = 0;
    if (src != nullptr) {
        for (; i < kSsidMaxLen && src[i] != '\0'; i++) {
            dst[i] = src[i];
        }
    }
    dst[i] = '\0';
}

bool ssid_equal(const char* a, const char* b) {
    for (unsigned i = 0; i <= kSsidMaxLen; i++) {
        if (a[i] != b[i]) {
            return false;
        }
        if (a[i] == '\0') {
            return true;
        }
    }
    return true;
}

bool bytes_equal(const unsigned char* a, const unsigned char* b,
                 unsigned len) {
    for (unsigned i = 0; i < len; i++) {
        if (a[i] != b[i]) {
            return false;
        }
    }
    return true;
}

void set_link(const WifiDev& w, bool up) {
    if (w.ifindex != kInvalidIf) {
        net::if_set_link(w.ifindex, up);
    }
}

void cancel_deadline(WifiDev& w) {
    w.has_deadline = false;
}

/* ---- LinkOps trampoline：ctx = 设备号 + 1（0 留给空指针） ---- */

unsigned ctx_dev(void* ctx) {
    const uintptr_t value = reinterpret_cast<uintptr_t>(ctx);
    return value == 0 ? kMaxWifiDevs : static_cast<unsigned>(value - 1);
}

bool link_transmit(void* ctx, const void* frame, unsigned length) {
    WifiDev* w = dev_at(ctx_dev(ctx));
    if (w == nullptr) {
        return false;
    }
    if (w->state != State::Connected || frame == nullptr ||
        length < net::kEthHeaderLen || length > net::kEthMaxFrame ||
        w->ops->send_frame == nullptr) {
        w->stats.tx_dropped++;
        return false;
    }
    if (!w->ops->send_frame(w->ctx, frame, length)) {
        w->stats.tx_dropped++;
        return false;
    }
    w->stats.tx_frames++;
    return true;
}

/* 超时判定：poll 计数到达 deadline。 */
void check_deadline(WifiDev& w) {
    if (!w.has_deadline || w.polls < w.deadline) {
        return;
    }
    cancel_deadline(w);
    if (w.state == State::Scanning) {
        w.stats.scan_timeouts++;
        w.last_error = kWErrTimeout;
        if (w.ops->disconnect != nullptr) {
            w.ops->disconnect(w.ctx);
        }
        w.state = w.prev_state;
    } else if (w.state == State::Connecting) {
        w.stats.connect_timeouts++;
        w.last_error = kWErrTimeout;
        if (w.ops->disconnect != nullptr) {
            w.ops->disconnect(w.ctx);
        }
        w.state = State::Disconnected;
        set_link(w, false);
    }
}

void link_poll(void* ctx) {
    WifiDev* w = dev_at(ctx_dev(ctx));
    if (w == nullptr) {
        return;
    }
    w->polls++;
    if (w->ops->poll != nullptr) {
        w->ops->poll(w->ctx);
    }
    check_deadline(*w);
}

const net::LinkOps kWifiLinkOps = {link_transmit, link_poll};

} // namespace

bool init() {
    if (s_initialized) {
        return true;
    }
    memset(s_devs, 0, sizeof(s_devs));
    s_initialized = true;
    return true;
}

int register_dev(const char* name, const MacAddress& mac,
                 const WifiDevOps* ops, void* ctx) {
    if (!s_initialized || name == nullptr || name[0] == '\0' ||
        ops == nullptr || ops->scan_start == nullptr ||
        ops->send_frame == nullptr || net::mac_is_zero(mac)) {
        return -1;
    }
    unsigned slot = kMaxWifiDevs;
    for (unsigned i = 0; i < kMaxWifiDevs; i++) {
        if (!s_devs[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == kMaxWifiDevs) {
        return -1;
    }

    WifiDev& w = s_devs[slot];
    memset(&w, 0, sizeof(w));
    const int ifindex =
        net::if_register(name, mac, net::kEthMaxFrame - net::kEthHeaderLen,
                         false, &kWifiLinkOps,
                         reinterpret_cast<void*>(static_cast<uintptr_t>(slot) +
                                                1));
    if (ifindex < 0) {
        return -1;
    }
    w.used = true;
    w.ifindex = static_cast<unsigned>(ifindex);
    w.ops = ops;
    w.ctx = ctx;
    w.state = State::Disconnected;
    w.prev_state = State::Disconnected;
    w.last_error = kWErrOk;
    set_link(w, false);
    return static_cast<int>(slot);
}

void unregister_dev(unsigned dev) {
    WifiDev* w = dev_at(dev);
    if (w == nullptr) {
        return;
    }
    if (w->ops->disconnect != nullptr) {
        w->ops->disconnect(w->ctx);
    }
    if (w->ifindex != kInvalidIf) {
        net::if_unregister(w->ifindex);
    }
    /* 设备号不紧凑化：已分发出去的 dev 号保持稳定。 */
    memset(w, 0, sizeof(*w));
}

unsigned dev_count() {
    unsigned count = 0;
    for (unsigned i = 0; i < kMaxWifiDevs; i++) {
        if (s_devs[i].used) {
            count++;
        }
    }
    return count;
}

int if_index(unsigned dev) {
    const WifiDev* w = dev_at(dev);
    if (w == nullptr || w->ifindex == kInvalidIf) {
        return -1;
    }
    return static_cast<int>(w->ifindex);
}

int scan(unsigned dev) {
    WifiDev* w = dev_at(dev);
    if (w == nullptr) {
        return kWErrNoDevice;
    }
    if (w->state == State::Scanning || w->state == State::Connecting) {
        return kWErrBusy;
    }
    if (w->ops->scan_start == nullptr) {
        return kWErrUnsupported;
    }
    w->result_count = 0;
    w->prev_state = w->state;
    w->state = State::Scanning;
    w->last_error = kWErrOk;
    w->stats.scans++;
    const int err = w->ops->scan_start(w->ctx);
    if (err != kWErrOk) {
        w->state = w->prev_state;
        w->last_error = kWErrIo;
        return kWErrIo;
    }
    if (w->state == State::Scanning) {
        w->has_deadline = true;
        w->deadline = w->polls + kDefaultScanTimeoutPolls;
    }
    return kWErrOk;
}

void on_scan_result(unsigned dev, const ScanResult* result) {
    WifiDev* w = dev_at(dev);
    if (w == nullptr || w->state != State::Scanning || result == nullptr) {
        return;
    }
    if (result->ssid[0] == '\0' || net::mac_is_zero(result->bssid)) {
        return;
    }
    if (w->result_count >= kMaxScanResults) {
        return;
    }
    w->results[w->result_count++] = *result;
    w->stats.scan_results++;
}

void scan_done(unsigned dev, int err) {
    WifiDev* w = dev_at(dev);
    if (w == nullptr || w->state != State::Scanning) {
        return;
    }
    cancel_deadline(*w);
    if (err != kWErrOk) {
        w->last_error = err;
    }
    w->state = w->prev_state;
}

unsigned scan_result_count(unsigned dev) {
    const WifiDev* w = dev_at(dev);
    return w != nullptr ? w->result_count : 0;
}

const ScanResult* scan_result_at(unsigned dev, unsigned index) {
    const WifiDev* w = dev_at(dev);
    if (w == nullptr || index >= w->result_count) {
        return nullptr;
    }
    return &w->results[index];
}

int connect(unsigned dev, const char* ssid, const char* key,
            unsigned timeout_polls) {
    WifiDev* w = dev_at(dev);
    if (w == nullptr) {
        return kWErrNoDevice;
    }
    if (ssid == nullptr || ssid[0] == '\0') {
        return kWErrInvalid;
    }
    if (w->state == State::Scanning || w->state == State::Connecting) {
        return kWErrBusy;
    }
    if (w->state == State::Connected) {
        return kWErrState;
    }
    if (w->ops->connect == nullptr) {
        return kWErrUnsupported;
    }
    /* 取最新一条匹配结果（后上报的优先）。 */
    const ScanResult* target = nullptr;
    for (unsigned i = w->result_count; i > 0; i--) {
        if (ssid_equal(w->results[i - 1].ssid, ssid)) {
            target = &w->results[i - 1];
            break;
        }
    }
    if (target == nullptr) {
        return kWErrNotFound;
    }

    copy_ssid(w->ssid, ssid);
    w->state = State::Connecting;
    w->last_error = kWErrOk;
    w->stats.connects++;
    const int err = w->ops->connect(w->ctx, target, key);
    if (err != kWErrOk) {
        w->state = State::Disconnected;
        w->last_error = kWErrIo;
        return kWErrIo;
    }
    if (w->state == State::Connecting) {
        w->has_deadline = true;
        w->deadline =
            w->polls + (timeout_polls != 0 ? timeout_polls
                                           : kDefaultConnectTimeoutPolls);
    }
    return kWErrOk;
}

int disconnect(unsigned dev) {
    WifiDev* w = dev_at(dev);
    if (w == nullptr) {
        return kWErrNoDevice;
    }
    if (w->state != State::Connected && w->state != State::Connecting) {
        return kWErrState;
    }
    cancel_deadline(*w);
    if (w->ops->disconnect != nullptr) {
        w->ops->disconnect(w->ctx);
    }
    if (w->state == State::Connecting) {
        w->stats.connect_failures++;
    }
    w->state = State::Disconnected;
    w->last_error = kWErrOk;
    set_link(*w, false);
    return kWErrOk;
}

void on_connected(unsigned dev, const MacAddress& bssid) {
    WifiDev* w = dev_at(dev);
    if (w == nullptr || w->state != State::Connecting) {
        return;
    }
    cancel_deadline(*w);
    w->state = State::Connected;
    w->last_error = kWErrOk;
    w->bssid = bssid;
    set_link(*w, true);
}

void on_connect_failed(unsigned dev, int err) {
    WifiDev* w = dev_at(dev);
    if (w == nullptr || w->state != State::Connecting) {
        return;
    }
    cancel_deadline(*w);
    w->stats.connect_failures++;
    w->last_error = err;
    w->state = State::Disconnected;
    set_link(*w, false);
}

int get_status(unsigned dev, Status* out) {
    const WifiDev* w = dev_at(dev);
    if (w == nullptr || out == nullptr) {
        return kWErrInvalid;
    }
    out->state = w->state;
    out->last_error = w->last_error;
    copy_ssid(out->ssid, w->ssid);
    out->bssid = w->bssid;
    return kWErrOk;
}

void on_rx_frame(unsigned dev, const void* frame, unsigned length) {
    WifiDev* w = dev_at(dev);
    if (w == nullptr || frame == nullptr) {
        return;
    }
    if (w->state != State::Connected || length < net::kEthHeaderLen ||
        length > net::kEthMaxFrame || w->ifindex == kInvalidIf) {
        w->stats.rx_dropped++;
        return;
    }
    w->stats.rx_frames++;
    net::receive(w->ifindex, frame, length);
}

const WifiStats& stats(unsigned dev) {
    static const WifiStats kEmpty = {};
    const WifiDev* w = dev_at(dev);
    return w != nullptr ? w->stats : kEmpty;
}

/* ---- 自测：内建假驱动 ---- */

namespace {

struct FakeDev {
    unsigned dev;
    bool scan_completes;
    bool connect_completes;
    bool connect_ok;
    int fail_err;
    bool connect_pending;
    unsigned connect_polls;
    char connect_ssid[kSsidMaxLen + 1];
    char connect_key[64];
    unsigned disconnect_count;
    unsigned tx_count;
    unsigned tx_len;
    unsigned char tx_data[net::kEthMaxFrame];
};

#if WENKERNEL_SELFTEST
int fake_scan_start(void* ctx) {
    FakeDev* f = static_cast<FakeDev*>(ctx);
    if (!f->scan_completes) {
        return kWErrOk; /* 不上报，等待超时 */
    }
    ScanResult a{};
    copy_ssid(a.ssid, "wenkernel-open");
    const unsigned char bssid_a[net::kEthAddrLen] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x01};
    for (unsigned i = 0; i < net::kEthAddrLen; i++) {
        a.bssid.bytes[i] = bssid_a[i];
    }
    a.channel = 6;
    a.rssi = -40;
    a.auth = Auth::Open;
    on_scan_result(f->dev, &a);

    ScanResult b{};
    copy_ssid(b.ssid, "wenkernel-wpa");
    const unsigned char bssid_b[net::kEthAddrLen] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x02};
    for (unsigned i = 0; i < net::kEthAddrLen; i++) {
        b.bssid.bytes[i] = bssid_b[i];
    }
    b.channel = 11;
    b.rssi = -55;
    b.auth = Auth::Wpa2Psk;
    on_scan_result(f->dev, &b);
    scan_done(f->dev, kWErrOk);
    return kWErrOk;
}
#endif /* WENKERNEL_SELFTEST */

#if WENKERNEL_SELFTEST
int fake_connect(void* ctx, const ScanResult* target, const char* key) {
    FakeDev* f = static_cast<FakeDev*>(ctx);
    copy_ssid(f->connect_ssid, target->ssid);
    copy_ssid(f->connect_key, key);
    f->connect_pending = f->connect_completes;
    f->connect_polls = 0;
    return kWErrOk;
}
#endif /* WENKERNEL_SELFTEST */

#if WENKERNEL_SELFTEST
int fake_disconnect(void* ctx) {
    static_cast<FakeDev*>(ctx)->disconnect_count++;
    return kWErrOk;
}
#endif /* WENKERNEL_SELFTEST */

#if WENKERNEL_SELFTEST
bool fake_send_frame(void* ctx, const void* frame, unsigned length) {
    FakeDev* f = static_cast<FakeDev*>(ctx);
    if (frame == nullptr || length > sizeof(f->tx_data)) {
        return false;
    }
    memcpy(f->tx_data, frame, length);
    f->tx_len = length;
    f->tx_count++;
    return true;
}
#endif /* WENKERNEL_SELFTEST */

#if WENKERNEL_SELFTEST
void fake_poll(void* ctx) {
    FakeDev* f = static_cast<FakeDev*>(ctx);
    if (!f->connect_pending) {
        return;
    }
    if (++f->connect_polls < 2) {
        return;
    }
    f->connect_pending = false;
    MacAddress bssid{};
    for (unsigned i = 0; i < net::kEthAddrLen; i++) {
        bssid.bytes[i] = static_cast<unsigned char>(0x02 + i);
    }
    if (f->connect_ok) {
        on_connected(f->dev, bssid);
    } else {
        on_connect_failed(f->dev, f->fail_err);
    }
}
#endif /* WENKERNEL_SELFTEST */

#if WENKERNEL_SELFTEST
const WifiDevOps kFakeOps = {fake_scan_start, fake_connect, fake_disconnect,
                             fake_send_frame, fake_poll};

struct FrameCapture {
    unsigned count;
    unsigned length;
    unsigned char data[net::kEthMaxFrame];
};

void capture_frame(unsigned ifindex, const void* frame, unsigned length,
                   void* ctx) {
    (void)ifindex;
    FrameCapture* capture = static_cast<FrameCapture*>(ctx);
    if (capture == nullptr || length > sizeof(capture->data)) {
        return;
    }
    capture->count++;
    capture->length = length;
    memcpy(capture->data, frame, length);
}
#endif /* WENKERNEL_SELFTEST */

#if WENKERNEL_SELFTEST
void build_test_frame(unsigned char* frame, unsigned len) {
    for (unsigned i = 0; i < len; i++) {
        frame[i] = static_cast<unsigned char>((i * 13 + 5) & 0xFF);
    }
    for (unsigned i = 0; i < net::kEthAddrLen; i++) {
        frame[i] = 0xFF;
    }
    frame[12] = 0x88;
    frame[13] = 0xB5;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace

#if WENKERNEL_SELFTEST
bool selftest() {
    if (!init()) {
        return false;
    }

    FakeDev fake{};
    const MacAddress mac{{0x02, 0x00, 0x57, 0x4C, 0x30, 0x00}};
    const int dev = register_dev("wl0", mac, &kFakeOps, &fake);
    if (dev < 0) {
        return false;
    }
    const unsigned d = static_cast<unsigned>(dev);
    bool ok = dev_count() == 1 && if_index(d) >= 0 &&
              if_index(d) == net::if_find("wl0");

    net::NetInterface* iface =
        net::if_at(static_cast<unsigned>(if_index(d)));
    ok = ok && iface != nullptr && !iface->loopback && !iface->link_up;

    Status status{};
    ok = ok && get_status(d, &status) == kWErrOk &&
             status.state == State::Disconnected &&
             status.last_error == kWErrOk;

    /* 未扫描先连接：kWErrNotFound。 */
    ok = ok && connect(d, "wenkernel-open", nullptr) == kWErrNotFound;

    /* 扫描（假驱动同步完成）。 */
    ok = ok && scan(d) == kWErrOk;
    ok = ok && scan_result_count(d) == 2;
    const ScanResult* r0 = scan_result_at(d, 0);
    const ScanResult* r1 = scan_result_at(d, 1);
    ok = ok && r0 != nullptr && r1 != nullptr &&
         ssid_equal(r0->ssid, "wenkernel-open") && r0->auth == Auth::Open &&
         ssid_equal(r1->ssid, "wenkernel-wpa") && r1->auth == Auth::Wpa2Psk;
    ok = ok && get_status(d, &status) == kWErrOk &&
             status.state == State::Disconnected;

    /* 连接未加密网络失败路径：驱动报认证失败。 */
    fake.connect_completes = true;
    fake.connect_ok = false;
    fake.fail_err = kWErrAuthFailed;
    ok = ok && connect(d, "wenkernel-wpa", "secret") == kWErrOk;
    ok = ok && get_status(d, &status) == kWErrOk &&
             status.state == State::Connecting;
    net::poll();
    net::poll();
    net::poll();
    ok = ok && get_status(d, &status) == kWErrOk &&
             status.state == State::Disconnected &&
             status.last_error == kWErrAuthFailed;
    ok = ok && stats(d).connect_failures == 1 && !iface->link_up;

    /* 连接超时路径：假驱动不上报完成。 */
    fake.connect_completes = false;
    const uint64_t timeouts_before = stats(d).connect_timeouts;
    ok = ok && connect(d, "wenkernel-open", nullptr, 8) == kWErrOk;
    for (unsigned i = 0; i < 10; i++) {
        net::poll();
    }
    ok = ok && get_status(d, &status) == kWErrOk &&
             status.state == State::Disconnected &&
             status.last_error == kWErrTimeout &&
             stats(d).connect_timeouts == timeouts_before + 1;

    /* 连接成功路径：状态机、链路置位。 */
    fake.connect_completes = true;
    fake.connect_ok = true;
    ok = ok && connect(d, "wenkernel-open", nullptr) == kWErrOk;
    net::poll();
    net::poll();
    net::poll();
    ok = ok && get_status(d, &status) == kWErrOk &&
             status.state == State::Connected &&
             status.last_error == kWErrOk &&
             ssid_equal(status.ssid, "wenkernel-open") && iface->link_up;

    /* 已连接再连接：kWErrState。 */
    ok = ok && connect(d, "wenkernel-open", nullptr) == kWErrState;

    /* 数据面下行：net::transmit → wifi trampoline → 驱动。 */
    unsigned char frame[net::kEthMinFrame];
    build_test_frame(frame, sizeof(frame));
    const uint64_t tx_before = stats(d).tx_frames;
    ok = ok && net::transmit(static_cast<unsigned>(if_index(d)), frame,
                             sizeof(frame));
    ok = ok && stats(d).tx_frames == tx_before + 1 && fake.tx_count == 1 &&
         fake.tx_len == sizeof(frame) &&
         bytes_equal(fake.tx_data, frame, sizeof(frame));

    /* 数据面上行：驱动 on_rx_frame → net::receive → RX handler。 */
    FrameCapture capture{};
    net::RxHandler saved_handler = net::rx_handler();
    void* saved_ctx = nullptr;
    net::set_rx_handler(capture_frame, &capture);
    on_rx_frame(d, frame, sizeof(frame));
    ok = ok && capture.count == 1 && capture.length == sizeof(frame) &&
         bytes_equal(capture.data, frame, sizeof(frame));

    /* 未连接时上行被丢弃。 */
    ok = ok && disconnect(d) == kWErrOk;
    ok = ok && get_status(d, &status) == kWErrOk &&
             status.state == State::Disconnected && !iface->link_up;
    const uint64_t rx_dropped_before = stats(d).rx_dropped;
    on_rx_frame(d, frame, sizeof(frame));
    ok = ok && stats(d).rx_dropped == rx_dropped_before + 1 &&
         capture.count == 1;
    ok = ok && !net::transmit(static_cast<unsigned>(if_index(d)), frame,
                              sizeof(frame));
    net::set_rx_handler(saved_handler, saved_ctx);

    /* 扫描超时路径：假驱动不上报。 */
    fake.scan_completes = false;
    const uint64_t scan_timeouts_before = stats(d).scan_timeouts;
    ok = ok && scan(d) == kWErrOk;
    for (unsigned i = 0; i < kDefaultScanTimeoutPolls + 2; i++) {
        net::poll();
    }
    ok = ok && get_status(d, &status) == kWErrOk &&
             status.state == State::Disconnected &&
             status.last_error == kWErrTimeout &&
             stats(d).scan_timeouts == scan_timeouts_before + 1;

    unregister_dev(d);
    ok = ok && dev_count() == 0 && if_index(d) < 0 &&
         net::if_find("wl0") < 0;
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::wifi

