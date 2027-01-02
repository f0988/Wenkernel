/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/usb/usb.h"

#include "arch/x86_64/mm/pagetable.h"
#include "arch/x86_64/pci/pci.h"
#include "config/serial.h"
#include "kernel/device/device.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/dma.h"
#include "kernel/time/timer.h"

namespace wenkernel::usb {

namespace {

/* 与 kernel/fs/vfs.h 的 WENKERNEL_E* 数值一致；这里只用到这几个，避免头文件耦合。 */
constexpr int kErrIo = 5;
constexpr int kErrNoMem = 12;
constexpr int kErrBusy = 16;
constexpr int kErrNoDev = 19;
constexpr int kErrInval = 22;

/* ---------------- 能力寄存器（依据 xHCI 1.1 公开规范） ---------------- */
constexpr unsigned kCapCaplength = 0x00;   /* u8 */
constexpr unsigned kCapHciversion = 0x02;  /* u16 */
constexpr unsigned kCapHcsparams1 = 0x04;  /* u32: MaxSlots[7:0] MaxIntrs[15:8] MaxPorts[31:24] */
constexpr unsigned kCapHcsparams2 = 0x08;  /* u32: ERST Max[7:4] MaxScratchpadHi[25:21] MaxScratchpadLo[31:27] */
constexpr unsigned kCapHccparams1 = 0x10;  /* u32: AC64[0] CSZ[2] PPC[3] xECP[31:16] */
constexpr unsigned kCapDboff = 0x14;       /* u32 */
constexpr unsigned kCapRtsoff = 0x18;      /* u32 */

/* ---------------- 运行寄存器（距 op base） ---------------- */
constexpr unsigned kOpUsbcmd = 0x00;
constexpr unsigned kOpUsbsts = 0x04;
constexpr unsigned kOpDnctrl = 0x14;
constexpr unsigned kOpCrcr = 0x18;     /* u64 */
constexpr unsigned kOpDcbaap = 0x30;   /* u64 */
constexpr unsigned kOpConfig = 0x38;
constexpr unsigned kOpPortBase = 0x400;
constexpr unsigned kOpPortStride = 0x10;

constexpr uint32_t kUsbCmdRs = 1u << 0;
constexpr uint32_t kUsbCmdHcrst = 1u << 1;
constexpr uint32_t kUsbStsHch = 1u << 0;
constexpr uint32_t kUsbStsCnt = 1u << 11;  /* Controller Not Ready */
constexpr uint32_t kUsbStsHce = 1u << 12;  /* Host Controller Error */

/* PORTSC 位。 */
constexpr uint32_t kPortCcs = 1u << 0;
constexpr uint32_t kPortPed = 1u << 1;
constexpr uint32_t kPortPr = 1u << 4;
constexpr uint32_t kPortPlsShift = 5;
constexpr uint32_t kPortPlsMask = 0xFu;
constexpr uint32_t kPortPp = 1u << 9;
constexpr uint32_t kPortPsivShift = 10;
constexpr uint32_t kPortPsivMask = 0xFu;
constexpr uint32_t kPortCsc = 1u << 17;
constexpr uint32_t kPortPrc = 1u << 21;
constexpr uint32_t kPortPlc = 1u << 22;

constexpr uint32_t kPlsU0 = 0;

/* ---------------- 中断器寄存器（距 runtime base，中断器 0） ---------------- */
constexpr unsigned kIrStride = 0x20;
constexpr unsigned kIrIman = 0x00;
constexpr unsigned kIrErstsz = 0x08;
constexpr unsigned kIrErstba = 0x10;  /* u64 */
constexpr unsigned kIrErdp = 0x18;    /* u64 */

/* ---------------- TRB ---------------- */
struct Trb {
    uint32_t dw0;
    uint32_t dw1;
    uint32_t dw2;
    uint32_t dw3;
};
static_assert(sizeof(Trb) == 16, "xHCI TRB must be 16 bytes");

constexpr unsigned kTrbNormal = 1;
constexpr unsigned kTrbSetup = 2;
constexpr unsigned kTrbData = 3;
constexpr unsigned kTrbStatus = 4;
constexpr unsigned kTrbLink = 6;
constexpr unsigned kTrbEnableSlot = 9;
constexpr unsigned kTrbDisableSlot = 10;
constexpr unsigned kTrbAddressDevice = 11;
constexpr unsigned kTrbConfigureEndpoint = 12;
constexpr unsigned kTrbEvaluateContext = 13;
constexpr unsigned kTrbNoop = 23;

constexpr unsigned kTrbTypeShift = 10;
constexpr unsigned kTrbTypeMask = 0x3Fu;
constexpr uint32_t kTrbFlagIoc = 1u << 5;
constexpr uint32_t kTrbFlagIdt = 1u << 6;
constexpr uint32_t kTrbFlagTc = 1u << 1;
constexpr uint32_t kTrbFlagDirIn = 1u << 16;
constexpr uint32_t kTrbFlagCycle = 1u;

constexpr unsigned kEventTransfer = 32;
constexpr unsigned kEventCommandComplete = 33;
constexpr unsigned kEventPortStatusChange = 34;

constexpr uint32_t kCompletionSuccess = 1;

/* ---------------- 上下文布局（CSZ=0：每项 32 字节） ---------------- */
constexpr unsigned kContextSize = 32;
constexpr unsigned kInputCtrlOffset = 0;
constexpr unsigned kSlotCtxOffset = 32;
constexpr unsigned kEpCtxOffset = 64; /* DCI 1 */

constexpr unsigned kEpTypeControl = 4;
constexpr unsigned kEpTypeInterruptIn = 7;

constexpr unsigned kRingBytes = 4096;

struct Ring {
    Trb* trb;
    mm::DmaBuffer buf;
    unsigned size;   /* TRB 个数 */
    unsigned index;  /* 下一个写入位置 */
    unsigned cycle;  /* 当前生产周期位 */
    uint64_t phys;
};

struct Device {
    bool used;
    DeviceInfo info;
    Ring ep0;
    Ring ep_in;
    mm::DmaBuffer dev_ctx;     /* 设备上下文页（DCBAA[slot] 指向它） */
    bool ep_in_ready;
    bool busy;                 /* 控制传输串行化 */
    unsigned char* int_buffer;
    unsigned int_length;
    unsigned int_dci;
    InterruptInHandler int_handler;
    bool int_pending;
};

Device s_devices[kMaxDevices];

bool s_ready = false;
uint8_t* s_cap = nullptr;
uint8_t* s_op = nullptr;
uint8_t* s_run = nullptr;
uint8_t* s_db = nullptr;
unsigned s_max_slots = 0;
unsigned s_max_ports = 0;
bool s_ppc = false;
bool s_port_supported[16];

Ring s_cmd;
Ring s_ev;
mm::DmaBuffer s_erst;
mm::DmaBuffer s_dcbaa;
mm::DmaBuffer s_input_ctx;
mm::DmaBuffer s_ctrl_buf;
mm::DmaBuffer s_scratch;
uint64_t s_scratch_array_phys = 0;
unsigned s_scratch_count = 0;

bool s_cmd_done = false;
uint32_t s_cmd_code = 0;

bool s_ctrl_done = false;
uint32_t s_ctrl_code = 0;
uint32_t s_ctrl_residual = 0;
unsigned s_ctrl_events_left = 0;
bool s_ctrl_saw_data = false;
uint32_t s_ctrl_data_len = 0;
/* 控制传输串行化标志（见 ctrl_acquire 注释）：1 = 有上下文正在做控制传输。 */
volatile int s_ctrl_active = 0;

bool s_port_pending[16];
unsigned s_port_slot[16]; /* 端口 → 槽（0 = 空闲） */

/* ---------------- 寄存器读写 ---------------- */
inline uint32_t rd32(const uint8_t* base, unsigned off) {
    return *reinterpret_cast<volatile uint32_t*>(const_cast<uint8_t*>(base) + off);
}
inline void wr32(const uint8_t* base, unsigned off, uint32_t value) {
    *reinterpret_cast<volatile uint32_t*>(const_cast<uint8_t*>(base) + off) = value;
}
inline uint64_t rd64(const uint8_t* base, unsigned off) {
    const uint64_t lo = rd32(base, off);
    const uint64_t hi = rd32(base, off + 4);
    return lo | (hi << 32);
}
inline void wr64(const uint8_t* base, unsigned off, uint64_t value) {
    wr32(base, off, static_cast<uint32_t>(value));
    wr32(base, off + 4, static_cast<uint32_t>(value >> 32));
}

inline uint8_t* port_base(unsigned port) {
    return s_op + kOpPortBase + kOpPortStride * (port - 1);
}
inline uint8_t* ir_base() {
    return s_run + kIrStride * 0;
}

/* PORTSC 回写。PED（bit1，Port Enabled/Disabled）是 RW 位，**写 0 会禁用端口**；
 * 原先各处的写法 `(sc & ~kPortPed) | 变更位` 把 PED 清掉，结果是端口刚 reset
 * 成功、PED 刚被控制器置 1，就又被自己这一次回写关掉，随后 Enable Slot /
 * Address Device 全对着一个已禁用端口跑（QEMU 下表现为枚举必失败）。写 1 到
 * PED 按规范是无副作用的 no-op，所以回写一律「按读回值原样写回 + 置位」。PP/PLS
 * 等 RW 位同理，清掉会把端口断电或改链路状态。 */
inline void port_write(uint8_t* pb, uint32_t sc, uint32_t set_bits) {
    wr32(pb, 0, sc | set_bits);
}

uint64_t deadline_ticks(unsigned ms) {
    const uint64_t freq = time::timer_frequency();
    if (freq == 0) {
        return 0;
    }
    const uint64_t delta = (freq * ms) / 1000;
    return time::timer_ticks() + (delta == 0 ? 1 : delta);
}

/* 控制传输的串行化。`s_ctrl_buf` 与 `s_ctrl_done/code/residual/events_left/
 * saw_data` 都是**控制器级共享**的（只有一个控制 bounce 缓冲、一套完成标志），
 * 而调用方来自两个上下文：idle 的 poll() 经 handle_port_change 枚举端口，任务
 * 上下文的 EVIOCSLED 经 evdev led_handler 发 SET_REPORT。两侧同时进
 * control_transfer 会互相踩状态（枚举读回垃圾、LED 写到别的设备、完成标志被
 * 提前清掉）。持锁方在等待环里自己 pump_events，所以另一方只需等它收尾；
 * poll() 在标志置位期间不 pump，免得抢走别人控制传输的 Transfer 事件。 */
bool ctrl_acquire(unsigned timeout_ms) {
    const uint64_t deadline = deadline_ticks(timeout_ms);
    for (unsigned spins = 0;; spins++) {
        if (__atomic_exchange_n(&s_ctrl_active, 1, __ATOMIC_ACQ_REL) == 0) {
            return true;
        }
        /* IF=0 的调用方 tick 不前进，deadline 之外再留一个自旋上限兜底。 */
        if (deadline != 0 && time::timer_ticks() >= deadline) {
            return false;
        }
        if (spins > 4000000u) {
            return false;
        }
        __asm__ volatile("pause");
    }
}

inline void ctrl_release() {
    __atomic_store_n(&s_ctrl_active, 0, __ATOMIC_RELEASE);
}

/* ---------------- 环 ---------------- */
bool ring_alloc(Ring& ring) {
    if (ring.trb != nullptr) {
        return true;
    }
    if (!mm::dma_alloc(kRingBytes, &ring.buf)) {
        return false;
    }
    ring.trb = reinterpret_cast<Trb*>(ring.buf.virt);
    ring.phys = ring.buf.phys;
    ring.size = static_cast<unsigned>(ring.buf.size / sizeof(Trb));
    ring.index = 0;
    ring.cycle = 1;
    memset(ring.trb, 0, ring.buf.size);
    return true;
}

void ring_release(Ring& ring) {
    if (ring.trb == nullptr) {
        return;
    }
    (void)mm::dma_free(&ring.buf);
    ring.trb = nullptr;
    ring.phys = 0;
    ring.size = 0;
    ring.index = 0;
    ring.cycle = 1;
}

/* 取下一个 TRB 槽位；最后一个 TRB 固定作为 Link（TC=1）回指环首。 */
Trb* ring_next(Ring& ring, unsigned* cycle_out) {
    if (ring.trb == nullptr || ring.size < 3) {
        return nullptr;
    }
    if (ring.index + 1 >= ring.size) {
        Trb* link = &ring.trb[ring.size - 1];
        link->dw0 = static_cast<uint32_t>(ring.phys & 0xFFFFFFFFull);
        link->dw1 = static_cast<uint32_t>(ring.phys >> 32);
        link->dw2 = 0;
        link->dw3 = kTrbFlagTc | (kTrbLink << kTrbTypeShift) | (ring.cycle & 1u);
        __sync_synchronize();
        ring.index = 0;
        ring.cycle ^= 1u;
    }
    Trb* trb = &ring.trb[ring.index++];
    trb->dw0 = 0;
    trb->dw1 = 0;
    trb->dw2 = 0;
    trb->dw3 = 0;
    if (cycle_out != nullptr) {
        *cycle_out = ring.cycle;
    }
    return trb;
}

/* ---------------- 事件环 ---------------- */
Trb* event_peek() {
    if (s_ev.trb == nullptr) {
        return nullptr;
    }
    Trb* trb = &s_ev.trb[s_ev.index];
    if ((trb->dw3 & kTrbFlagCycle) != (s_ev.cycle & 1u)) {
        return nullptr;
    }
    return trb;
}

void event_pop() {
    if (s_ev.trb == nullptr) {
        return;
    }
    s_ev.index++;
    if (s_ev.index >= s_ev.size) {
        s_ev.index = 0;
        s_ev.cycle ^= 1u;
    }
    /* ERDP：dequeue | EHB（写 1 清）；低 4 位保留，dequeue 天然 16 字节对齐。 */
    wr64(ir_base(), kIrErdp,
         (s_ev.phys + static_cast<uint64_t>(s_ev.index) * sizeof(Trb)) | (1ull << 3));
}

/* ---------------- 输入上下文 ---------------- */
void build_slot_context(uint32_t* ctx, const DeviceInfo& info, unsigned entries) {
    for (unsigned i = 0; i < 8; i++) {
        ctx[i] = 0;
    }
    ctx[0] = (static_cast<uint32_t>(info.speed) << 20) |
             ((entries & 0x1Fu) << 27);
    ctx[1] = static_cast<uint32_t>(info.port & 0xFFu) << 16;
}

void build_ep_context(uint32_t* ctx, unsigned type, uint64_t ring_phys,
                      unsigned max_packet, unsigned interval, unsigned cerr) {
    for (unsigned i = 0; i < 8; i++) {
        ctx[i] = 0;
    }
    ctx[0] = (interval & 0xFFu) << 16;
    ctx[1] = ((cerr & 0x7u) << 1) | ((type & 0x7u) << 3);
    ctx[2] = static_cast<uint32_t>(ring_phys & ~0xFull) | 1u; /* DCS */
    ctx[3] = static_cast<uint32_t>(ring_phys >> 32);
    ctx[4] = max_packet & 0xFFFFu;
}

unsigned endpoint_dci(uint8_t address) {
    const unsigned number = address & 0x0Fu;
    const unsigned dir_in = (address & 0x80u) != 0;
    return number * 2 + (dir_in ? 1u : 0u);
}

/* bInterval → Endpoint Context.Interval（周期 = 2^Interval × 125µs）。 */
unsigned interval_field(uint8_t bInterval, uint8_t speed) {
    if (bInterval == 0) {
        return 1;
    }
    if (speed == kSpeedHigh || speed == kSpeedSuper) {
        /* HS/SS 的 bInterval 直接就是 2 的幂指数域（1..16）。 */
        return bInterval > 16 ? 16 : bInterval;
    }
    /* FS/LS：bInterval 是帧数（1 帧 = 8 个 125µs 微帧），向上取整到 2 的幂。 */
    unsigned units = static_cast<unsigned>(bInterval) * 8u;
    if (units > 4096u) {
        units = 4096u;
    }
    unsigned exponent = 1;
    while ((1u << exponent) < units && exponent < 16) {
        exponent++;
    }
    return exponent;
}

/* ---------------- 事件泵 ---------------- */
void dispatch_interrupt_event(unsigned slot, unsigned dci, uint32_t code,
                              uint32_t residual) {
    for (unsigned i = 0; i < kMaxDevices; i++) {
        Device& dev = s_devices[i];
        if (!dev.used || dev.info.slot != slot || !dev.int_pending) {
            continue;
        }
        if (dev.int_dci != dci) {
            continue;
        }
        dev.int_pending = false;
        unsigned length = dev.int_length;
        if (code == kCompletionSuccess) {
            if (residual <= length) {
                length -= residual;
            }
        } else {
            /* 失败（stall/取消）也回调一次 0 长度：上层据此重新挂队列，
             * 否则 pending 已清、传输不再提交，HID 输入会永久停摆。 */
            length = 0;
        }
        if (dev.int_handler != nullptr) {
            dev.int_handler(i, dev.int_buffer, length);
        }
        return;
    }
}

void pump_events(unsigned max_events) {
    unsigned processed = 0;
    for (;;) {
        Trb* trb = event_peek();
        if (trb == nullptr) {
            return;
        }
        const unsigned type = (trb->dw3 >> kTrbTypeShift) & kTrbTypeMask;
        const uint32_t status = trb->dw2;
        const unsigned slot = (trb->dw3 >> 24) & 0xFFu;
        const unsigned dci = (trb->dw3 >> 16) & 0x1Fu;
        if (type == kEventCommandComplete) {
            s_cmd_code = status >> 24;
            s_cmd_done = true;
        } else if (type == kEventTransfer) {
            const uint32_t code = status >> 24;
            const uint32_t residual = status & 0xFFFFFFu;
            if (dci == 1) {
                if (!s_ctrl_saw_data) {
                    s_ctrl_saw_data = true;
                    s_ctrl_code = code;
                    s_ctrl_residual = residual;
                }
                if (s_ctrl_events_left > 0) {
                    s_ctrl_events_left--;
                }
                /* 失败（尤其数据段 STALL）后不会再产生状态段事件，
                 * 立刻判完成，避免白等到超时。 */
                if (s_ctrl_events_left == 0 || code != kCompletionSuccess) {
                    s_ctrl_done = true;
                }
            } else {
                dispatch_interrupt_event(slot, dci, code, residual);
            }
        } else if (type == kEventPortStatusChange) {
            const unsigned port = (trb->dw0 >> 24) & 0xFFu;
            if (port < 16) {
                s_port_pending[port] = true;
            }
        }
        event_pop();
        if (++processed >= max_events) {
            return;
        }
    }
}

/* ---------------- 命令 ---------------- */
bool command_submit(unsigned type, uint64_t param, unsigned slot, uint32_t status,
                    uint32_t flags) {
    unsigned cycle = 0;
    Trb* trb = ring_next(s_cmd, &cycle);
    if (trb == nullptr) {
        return false;
    }
    trb->dw0 = static_cast<uint32_t>(param & 0xFFFFFFFFull);
    trb->dw1 = static_cast<uint32_t>(param >> 32);
    trb->dw2 = status;
    trb->dw3 = (static_cast<uint32_t>(slot & 0xFFu) << 24) |
               (type << kTrbTypeShift) | flags | (cycle & 1u);
    __sync_synchronize();
    wr32(s_db, 0, 0); /* Host Controller Doorbell，target 0 */
    return true;
}

int command_wait(unsigned type, uint64_t param, unsigned slot, uint32_t status,
                 uint32_t flags, uint32_t* out_slot, unsigned timeout_ms) {
    s_cmd_done = false;
    s_cmd_code = 0;
    if (!command_submit(type, param, slot, status, flags)) {
        return -kErrIo;
    }
    const uint64_t deadline = deadline_ticks(timeout_ms);
    unsigned spins = 0;
    while (!s_cmd_done) {
        pump_events(16);
        if (s_cmd_done) {
            break;
        }
        if (deadline != 0 && time::timer_ticks() >= deadline) {
            break;
        }
        if (++spins > 20000000u) {
            break;
        }
        __asm__ volatile("pause");
    }
    if (!s_cmd_done) {
        return -kErrIo;
    }
    if (s_cmd_code != kCompletionSuccess) {
        return -kErrIo;
    }
    if (out_slot != nullptr) {
        /* 命令完成事件的 Slot ID 在 dw3[31:24]，Enable Slot 用它返回分配结果。 */
        *out_slot = 0;
    }
    return 0;
}

/* Enable Slot 需要读完成事件里的 slot id；单独实现一次。 */
int enable_slot(unsigned* out_slot, unsigned timeout_ms) {
    s_cmd_done = false;
    s_cmd_code = 0;
    if (!command_submit(kTrbEnableSlot, 0, 0, 0, 0)) {
        return -kErrIo;
    }
    const uint64_t deadline = deadline_ticks(timeout_ms);
    unsigned spins = 0;
    unsigned slot = 0;
    while (!s_cmd_done) {
        /* 这里必须自己处理事件以拿到 slot id，不能复用 command_wait。 */
        Trb* trb = event_peek();
        if (trb != nullptr) {
            const unsigned type = (trb->dw3 >> kTrbTypeShift) & kTrbTypeMask;
            if (type == kEventCommandComplete) {
                s_cmd_code = trb->dw2 >> 24;
                slot = (trb->dw3 >> 24) & 0xFFu;
                s_cmd_done = true;
            } else if (type == kEventTransfer) {
                const uint32_t status = trb->dw2;
                dispatch_interrupt_event((trb->dw3 >> 24) & 0xFFu,
                                         (trb->dw3 >> 16) & 0x1Fu,
                                         status >> 24, status & 0xFFFFFFu);
            } else if (type == kEventPortStatusChange) {
                const unsigned port = (trb->dw0 >> 24) & 0xFFu;
                if (port < 16) {
                    s_port_pending[port] = true;
                }
            }
            event_pop();
            continue;
        }
        if (deadline != 0 && time::timer_ticks() >= deadline) {
            break;
        }
        if (++spins > 20000000u) {
            break;
        }
        __asm__ volatile("pause");
    }
    if (!s_cmd_done || s_cmd_code != kCompletionSuccess) {
        return -kErrIo;
    }
    *out_slot = slot;
    return 0;
}

/* ---------------- 控制传输 ---------------- */
int control_transfer(unsigned index, bool in, uint8_t request_type,
                     uint8_t request, uint16_t value, uint16_t req_index,
                     const void* out_data, void* in_data, unsigned length,
                     unsigned timeout_ms) {
    if (!s_ready || index >= kMaxDevices || !s_devices[index].used) {
        return -kErrNoDev;
    }
    Device& dev = s_devices[index];
    if (dev.busy) {
        return -kErrBusy;
    }
    if (length > s_ctrl_buf.size) {
        return -kErrInval;
    }
    /* s_ctrl_buf 是控制器级共享的 bounce 缓冲，写入前必须先拿到控制通道。 */
    if (!ctrl_acquire(timeout_ms)) {
        return -kErrBusy;
    }
    if (!in && length > 0 && out_data != nullptr) {
        memcpy(s_ctrl_buf.virt, out_data, length);
    }

    dev.busy = true;
    s_ctrl_done = false;
    s_ctrl_code = kCompletionSuccess;
    s_ctrl_residual = 0;
    s_ctrl_saw_data = false;
    s_ctrl_data_len = 0;
    s_ctrl_events_left = length > 0 ? 2u : 1u;

    const uint8_t packet[8] = {
        request_type,
        request,
        static_cast<uint8_t>(value & 0xFFu),
        static_cast<uint8_t>(value >> 8),
        static_cast<uint8_t>(req_index & 0xFFu),
        static_cast<uint8_t>(req_index >> 8),
        static_cast<uint8_t>(length & 0xFFu),
        static_cast<uint8_t>((length >> 8) & 0xFFu),
    };

    unsigned cycle = 0;
    Trb* setup = ring_next(dev.ep0, &cycle);
    if (setup == nullptr) {
        dev.busy = false;
        ctrl_release();
        return -kErrIo;
    }
    setup->dw0 = static_cast<uint32_t>(packet[0]) |
                 (static_cast<uint32_t>(packet[1]) << 8) |
                 (static_cast<uint32_t>(packet[2]) << 16) |
                 (static_cast<uint32_t>(packet[3]) << 24);
    setup->dw1 = static_cast<uint32_t>(packet[4]) |
                 (static_cast<uint32_t>(packet[5]) << 8) |
                 (static_cast<uint32_t>(packet[6]) << 16) |
                 (static_cast<uint32_t>(packet[7]) << 24);
    setup->dw2 = 8;
    const unsigned trt = length == 0 ? 0u : (in ? 3u : 2u);
    setup->dw3 = (kTrbSetup << kTrbTypeShift) | kTrbFlagIdt |
                 (trt << 16) | (cycle & 1u);

    if (length > 0) {
        Trb* data = ring_next(dev.ep0, &cycle);
        if (data == nullptr) {
            dev.busy = false;
            ctrl_release();
            return -kErrIo;
        }
        data->dw0 = static_cast<uint32_t>(s_ctrl_buf.phys & 0xFFFFFFFFull);
        data->dw1 = static_cast<uint32_t>(s_ctrl_buf.phys >> 32);
        data->dw2 = length;
        data->dw3 = (kTrbData << kTrbTypeShift) | kTrbFlagIoc |
                    (in ? kTrbFlagDirIn : 0u) | (cycle & 1u);
    }

    Trb* status = ring_next(dev.ep0, &cycle);
    if (status == nullptr) {
        dev.busy = false;
        ctrl_release();
        return -kErrIo;
    }
    const bool status_in = !(length > 0 && in);
    status->dw0 = 0;
    status->dw1 = 0;
    status->dw2 = 0;
    status->dw3 = (kTrbStatus << kTrbTypeShift) | kTrbFlagIoc |
                  (status_in ? kTrbFlagDirIn : 0u) | (cycle & 1u);

    __sync_synchronize();
    wr32(s_db, static_cast<unsigned>(dev.info.slot) * 4u, 1);

    const uint64_t deadline = deadline_ticks(timeout_ms);
    unsigned spins = 0;
    while (!s_ctrl_done) {
        pump_events(16);
        if (s_ctrl_done) {
            break;
        }
        if (deadline != 0 && time::timer_ticks() >= deadline) {
            break;
        }
        if (++spins > 20000000u) {
            break;
        }
        __asm__ volatile("pause");
    }

    int result = 0;
    if (!s_ctrl_done || s_ctrl_code != kCompletionSuccess) {
        /* 超时/失败后让环从当前生产位置继续：下一条命令会覆盖未消费的 TRB。 */
        result = -kErrIo;
    } else {
        s_ctrl_data_len = length;
        if (in && s_ctrl_residual <= length) {
            s_ctrl_data_len = length - s_ctrl_residual;
        }
        if (in && in_data != nullptr && length > 0) {
            memcpy(in_data, s_ctrl_buf.virt, s_ctrl_data_len);
        }
        result = static_cast<int>(s_ctrl_data_len);
    }
    dev.busy = false;
    ctrl_release();
    return result;
}

/* ---------------- 设备上下文 ---------------- */
bool dcbaa_set_slot(unsigned slot, uint64_t ctx_phys) {
    if (s_dcbaa.virt == nullptr || slot == 0 || slot > s_max_slots) {
        return false;
    }
    auto* table = reinterpret_cast<uint64_t*>(s_dcbaa.virt);
    table[slot] = ctx_phys;
    return true;
}

void input_context_clear() {
    if (s_input_ctx.virt != nullptr) {
        memset(s_input_ctx.virt, 0, s_input_ctx.size);
    }
}

uint32_t* input_slot_ctx() {
    return reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(s_input_ctx.virt) +
                                       kSlotCtxOffset);
}

uint32_t* input_ep_ctx(unsigned dci) {
    return reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(s_input_ctx.virt) +
                                       kEpCtxOffset + (dci - 1) * kContextSize);
}

void input_add_flags(uint32_t flags) {
    auto* ctrl = reinterpret_cast<uint32_t*>(s_input_ctx.virt);
    ctrl[1] |= flags;
}

int address_device(unsigned index, unsigned mps, unsigned timeout_ms) {
    Device& dev = s_devices[index];
    input_context_clear();
    input_add_flags(1u | (1u << 1)); /* A0 + A1(EP0) */
    build_slot_context(input_slot_ctx(), dev.info, 1);
    build_ep_context(input_ep_ctx(1), kEpTypeControl, dev.ep0.phys, mps, 0, 3);
    return command_wait(kTrbAddressDevice, s_input_ctx.phys,
                        static_cast<unsigned>(dev.info.slot), 0, 0, nullptr,
                        timeout_ms);
}

int evaluate_ep0(unsigned index, unsigned mps, unsigned timeout_ms) {
    Device& dev = s_devices[index];
    input_context_clear();
    input_add_flags(1u | (1u << 1));
    build_slot_context(input_slot_ctx(), dev.info, 1);
    build_ep_context(input_ep_ctx(1), kEpTypeControl, dev.ep0.phys, mps, 0, 3);
    return command_wait(kTrbEvaluateContext, s_input_ctx.phys,
                        static_cast<unsigned>(dev.info.slot), 0, 0, nullptr,
                        timeout_ms);
}

int configure_ep_in(unsigned index, unsigned mps, unsigned interval,
                    unsigned timeout_ms) {
    Device& dev = s_devices[index];
    input_context_clear();
    input_add_flags(1u | (1u << dev.info.ep_in_dci));
    build_slot_context(input_slot_ctx(), dev.info, dev.info.ep_in_dci);
    build_ep_context(input_ep_ctx(dev.info.ep_in_dci), kEpTypeInterruptIn,
                     dev.ep_in.phys, mps, interval, 3);
    return command_wait(kTrbConfigureEndpoint, s_input_ctx.phys,
                        static_cast<unsigned>(dev.info.slot), 0, 0, nullptr,
                        timeout_ms);
}

/* ---------------- 描述符解析 ---------------- */
struct FoundEndpoint {
    uint8_t address;
    uint8_t attributes;
    uint16_t max_packet;
    uint8_t interval;
};

void parse_configuration(Device& dev, const uint8_t* cfg, unsigned length) {
    unsigned offset = 0;
    bool have_interface = false;
    FoundEndpoint ep_in{};
    FoundEndpoint ep_out{};
    bool found_in = false;
    bool found_out = false;

    unsigned best_iface_number = 0;
    unsigned best_iface_class = 0;
    unsigned best_iface_sub = 0;
    unsigned best_iface_proto = 0;

    while (offset + 2 <= length) {
        const unsigned dlength = cfg[offset];
        const unsigned dtype = cfg[offset + 1];
        if (dlength < 2 || offset + dlength > length) {
            break;
        }
        if (dtype == 4 && dlength >= 9) { /* INTERFACE */
            const unsigned iface_number = cfg[offset + 2];
            const unsigned alt = cfg[offset + 3];
            const unsigned cls = cfg[offset + 5];
            const unsigned sub = cfg[offset + 6];
            const unsigned proto = cfg[offset + 7];
            if (alt == 0) {
                const bool candidate =
                    (!have_interface) || (cls == 3 && best_iface_class != 3);
                if (candidate) {
                    have_interface = true;
                    best_iface_number = iface_number;
                    best_iface_class = cls;
                    best_iface_sub = sub;
                    best_iface_proto = proto;
                    found_in = false;
                    found_out = false;
                }
            }
        } else if (dtype == 5 && dlength >= 7) { /* ENDPOINT */
            const uint8_t address = cfg[offset + 2];
            const uint8_t attributes = cfg[offset + 3];
            const uint16_t mps = static_cast<uint16_t>(
                cfg[offset + 4] | (cfg[offset + 5] << 8));
            const uint8_t interval = cfg[offset + 6];
            const unsigned transfer_type = attributes & 0x3u;
            if (transfer_type == 3) { /* interrupt */
                if ((address & 0x80u) != 0 && !found_in) {
                    ep_in = FoundEndpoint{address, attributes, mps, interval};
                    found_in = true;
                } else if ((address & 0x80u) == 0 && !found_out) {
                    ep_out = FoundEndpoint{address, attributes, mps, interval};
                    found_out = true;
                }
            }
        }
        offset += dlength;
    }

    dev.info.interface_number = static_cast<uint8_t>(best_iface_number);
    dev.info.interface_class = static_cast<uint8_t>(best_iface_class);
    dev.info.interface_subclass = static_cast<uint8_t>(best_iface_sub);
    dev.info.interface_protocol = static_cast<uint8_t>(best_iface_proto);
    if (found_in) {
        dev.info.ep_in_address = ep_in.address;
        dev.info.ep_in_max_packet = ep_in.max_packet & 0x7FFu;
        dev.info.ep_in_interval = ep_in.interval;
        dev.info.ep_in_dci = static_cast<uint8_t>(endpoint_dci(ep_in.address));
    }
    if (found_out) {
        dev.info.ep_out_address = ep_out.address;
        dev.info.ep_out_max_packet = ep_out.max_packet & 0x7FFu;
        dev.info.ep_out_interval = ep_out.interval;
    }
}

/* GET_DESCRIPTOR 的类型常量（USB 2.0 §9.4）。 */
constexpr uint8_t kDescDevice = 1;
constexpr uint8_t kDescConfiguration = 2;
constexpr uint8_t kDescString = 3;

int read_device_descriptor(unsigned index, uint8_t* out) {
    return control_in(index, 0x80, 6 /* GET_DESCRIPTOR */,
                      static_cast<uint16_t>(kDescDevice << 8), 0, out, 18, 500);
}

int enumeration_cleanup(unsigned index) {
    Device& dev = s_devices[index];
    ring_release(dev.ep0);
    ring_release(dev.ep_in);
    if (dev.dev_ctx.virt != nullptr) {
        (void)mm::dma_free(&dev.dev_ctx);
        dev.dev_ctx = mm::DmaBuffer{};
    }
    dev.used = false;
    dev.ep_in_ready = false;
    dev.int_buffer = nullptr;
    dev.int_handler = nullptr;
    dev.int_pending = false;
    if (dev.info.port < 16) {
        s_port_slot[dev.info.port] = 0;
    }
    dev.info = DeviceInfo{};
    return 0;
}

int disable_slot(unsigned slot) {
    if (slot == 0 || slot > s_max_slots) {
        return -kErrInval;
    }
    const int rc = command_wait(kTrbDisableSlot, 0, slot, 0, 0, nullptr, 200);
    if (s_dcbaa.virt != nullptr) {
        auto* table = reinterpret_cast<uint64_t*>(s_dcbaa.virt);
        table[slot] = 0;
    }
    return rc;
}

/* ---------------- 端口 ---------------- */
int port_reset(unsigned port) {
    uint8_t* pb = port_base(port);
    uint32_t sc = rd32(pb, 0);
    if ((sc & kPortCcs) == 0) {
        return -kErrNoDev;
    }
    /* 清掉上一次留下的 CSC/PRC/PLC。 */
    port_write(pb, sc, kPortCsc | kPortPrc | kPortPlc);

    if ((sc & kPortPed) == 0) {
        sc = rd32(pb, 0);
        port_write(pb, sc & ~0x000F0000u, kPortPr);
        const uint64_t deadline = deadline_ticks(200);
        unsigned spins = 0;
        for (;;) {
            sc = rd32(pb, 0);
            if ((sc & kPortPrc) != 0 || (sc & kPortPed) != 0) {
                break;
            }
            if (deadline != 0 && time::timer_ticks() >= deadline) {
                break;
            }
            if (++spins > 50000000u) {
                break;
            }
            __asm__ volatile("pause");
        }
        /* 写 1 清 PRC。 */
        port_write(pb, sc, kPortCsc | kPortPrc | kPortPlc);
        if ((sc & kPortPed) == 0) {
            return -kErrIo;
        }
    } else {
        /* 已使能：确保链路处于 U0。 */
        const uint32_t pls = (sc >> kPortPlsShift) & kPortPlsMask;
        if (pls != kPlsU0) {
            port_write(pb, sc, kPortPr);
            const uint64_t deadline = deadline_ticks(200);
            unsigned spins = 0;
            for (;;) {
                sc = rd32(pb, 0);
                if ((sc & kPortPrc) != 0) {
                    break;
                }
                if (deadline != 0 && time::timer_ticks() >= deadline) {
                    break;
                }
                if (++spins > 50000000u) {
                    break;
                }
                __asm__ volatile("pause");
            }
            port_write(pb, sc, kPortCsc | kPortPrc | kPortPlc);
        }
    }

    sc = rd32(pb, 0);
    port_write(pb, sc, kPortCsc | kPortPrc | kPortPlc);
    const unsigned psiv = (sc >> kPortPsivShift) & kPortPsivMask;
    /* kSpeed* 常量即 PSIV 编码，直接透传；PSIV=0 表示无法确定速度。 */
    if (psiv == 0) {
        return -kErrIo;
    }
    if (psiv >= kSpeedSuper) {
        return kSpeedSuper;
    }
    return static_cast<int>(psiv);
}

int pick_free_device_index() {
    for (unsigned i = 0; i < kMaxDevices; i++) {
        if (!s_devices[i].used) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

int enumerate_port(unsigned port) {
    const int speed = port_reset(port);
    if (speed < 0) {
        return speed;
    }
    const int index = pick_free_device_index();
    if (index < 0) {
        return -kErrNoMem;
    }
    unsigned slot = 0;
    if (enable_slot(&slot, 500) != 0 || slot == 0) {
        return -kErrIo;
    }

    Device& dev = s_devices[static_cast<unsigned>(index)];
    memset(&dev, 0, sizeof(dev));
    dev.used = true;
    dev.info.used = true;
    dev.info.slot = slot;
    dev.info.port = port;
    dev.info.speed = static_cast<uint8_t>(speed);
    s_port_slot[port] = slot;

    const bool ok = s_dcbaa.virt != nullptr && ring_alloc(dev.ep0);
    if (!ok) {
        (void)disable_slot(slot);
        enumeration_cleanup(static_cast<unsigned>(index));
        return -kErrNoMem;
    }

    /* 设备上下文页：DCBAA[slot] 指向它。 */
    mm::DmaBuffer ctx{};
    if (!mm::dma_alloc(4096, &ctx)) {
        (void)disable_slot(slot);
        enumeration_cleanup(static_cast<unsigned>(index));
        return -kErrNoMem;
    }
    memset(ctx.virt, 0, ctx.size);
    /* 所有权转交 dev.dev_ctx：失败路径统一由 enumeration_cleanup() 释放，
     * 避免这里再 dma_free(&ctx) 造成双重释放。 */
    const uint64_t ctx_phys = ctx.phys;
    dev.dev_ctx = ctx;
    ctx = mm::DmaBuffer{};
    (void)dcbaa_set_slot(slot, ctx_phys);

    unsigned mps = speed == kSpeedSuper ? 512u : (speed == kSpeedHigh ? 64u : 8u);
    if (address_device(static_cast<unsigned>(index), mps, 500) != 0) {
        serial_puts_line("[usb] address device failed");
        (void)disable_slot(slot);
        enumeration_cleanup(static_cast<unsigned>(index));
        return -kErrIo;
    }

    uint8_t desc[18];
    int rc = read_device_descriptor(static_cast<unsigned>(index), desc);
    if (rc < 18) {
        serial_puts_line("[usb] device descriptor failed");
        (void)disable_slot(slot);
        enumeration_cleanup(static_cast<unsigned>(index));
        return -kErrIo;
    }
    dev.info.vendor = static_cast<uint16_t>(desc[8] | (desc[9] << 8));
    dev.info.product = static_cast<uint16_t>(desc[10] | (desc[11] << 8));
    dev.info.release = static_cast<uint16_t>(desc[12] | (desc[13] << 8));
    dev.info.device_class = desc[4];
    dev.info.device_subclass = desc[5];
    dev.info.device_protocol = desc[6];

    const unsigned actual_mps = desc[7];
    if (actual_mps != 0 && actual_mps != mps) {
        mps = actual_mps;
        if (evaluate_ep0(static_cast<unsigned>(index), mps, 500) != 0) {
            serial_puts_line("[usb] evaluate context failed");
        }
    }

    /* 配置描述符：先读 9 字节拿 wTotalLength。 */
    uint8_t head[9];
    rc = control_in(static_cast<unsigned>(index), 0x80, 6,
                    static_cast<uint16_t>(kDescConfiguration << 8), 0, head,
                    sizeof(head), 500);
    if (rc < 9) {
        serial_puts_line("[usb] config header failed");
        (void)disable_slot(slot);
        enumeration_cleanup(static_cast<unsigned>(index));
        return -kErrIo;
    }
    unsigned total = static_cast<unsigned>(head[2] | (head[3] << 8));
    if (total < 9) {
        total = 9;
    }
    if (total > s_ctrl_buf.size) {
        total = static_cast<unsigned>(s_ctrl_buf.size);
    }
    static uint8_t config_copy[512];
    if (total > sizeof(config_copy)) {
        total = sizeof(config_copy);
    }
    rc = control_in(static_cast<unsigned>(index), 0x80, 6,
                    static_cast<uint16_t>(kDescConfiguration << 8), 0,
                    config_copy, total, 500);
    if (rc < 9) {
        serial_puts_line("[usb] config descriptor failed");
        (void)disable_slot(slot);
        enumeration_cleanup(static_cast<unsigned>(index));
        return -kErrIo;
    }
    const unsigned config_value = config_copy[5];
    dev.info.config_value = static_cast<uint8_t>(config_value);

    /* 产品名（iProduct）：失败不影响功能。 */
    const uint8_t i_product = desc[15];
    if (i_product != 0) {
        (void)get_string_descriptor(static_cast<unsigned>(index), i_product,
                                    dev.info.product_name,
                                    sizeof(dev.info.product_name));
    }

    parse_configuration(dev, config_copy, static_cast<unsigned>(rc));

    /* SET_CONFIGURATION。 */
    rc = control_out(static_cast<unsigned>(index), 0x00, 9, config_value, 0,
                     nullptr, 0, 500);
    if (rc < 0) {
        serial_puts_line("[usb] set configuration failed");
        (void)disable_slot(slot);
        enumeration_cleanup(static_cast<unsigned>(index));
        return -kErrIo;
    }

    if (dev.info.ep_in_address != 0) {
        if (!ring_alloc(dev.ep_in)) {
            serial_puts_line("[usb] endpoint ring alloc failed");
        } else if (configure_ep_in(static_cast<unsigned>(index),
                                   dev.info.ep_in_max_packet,
                                   interval_field(dev.info.ep_in_interval,
                                                  dev.info.speed),
                                   500) == 0) {
            dev.ep_in_ready = true;
        } else {
            serial_puts_line("[usb] configure endpoint failed");
        }
    }

    serial_write_str("[usb] device slot=");
    serial_write_dec(slot);
    serial_write_str(" port=");
    serial_write_dec(port);
    serial_write_str(" vid:pid=");
    serial_write_hex(dev.info.vendor);
    serial_write_str(":");
    serial_write_hex(dev.info.product);
    serial_write_str(" iface=");
    serial_write_dec(dev.info.interface_class);
    serial_write_str("/");
    serial_write_dec(dev.info.interface_subclass);
    serial_write_str("/");
    serial_write_dec(dev.info.interface_protocol);
    serial_write_str("\r\n");

    if (dev.info.interface_class == 3 && dev.info.ep_in_address != 0) {
        hid_attach(static_cast<unsigned>(index));
    }
    return 0;
}

/* ---------------- 控制器初始化 ---------------- */
bool controller_reset() {
    /* 等待 CNR 清零。 */
    const uint64_t deadline = deadline_ticks(1000);
    unsigned spins = 0;
    while ((rd32(s_op, kOpUsbsts) & kUsbStsCnt) != 0) {
        if (deadline != 0 && time::timer_ticks() >= deadline) {
            return false;
        }
        if (++spins > 50000000u) {
            return false;
        }
        __asm__ volatile("pause");
    }
    /* 停控制器、清中断、复位。 */
    wr32(s_op, kOpUsbcmd, 0);
    for (unsigned i = 0; i < 2000000u; i++) {
        if ((rd32(s_op, kOpUsbsts) & kUsbStsHch) != 0) {
            break;
        }
        __asm__ volatile("pause");
    }
    wr32(s_op, kOpUsbcmd, kUsbCmdHcrst);
    for (unsigned i = 0; i < 20000000u; i++) {
        const uint32_t cmd = rd32(s_op, kOpUsbcmd);
        const uint32_t sts = rd32(s_op, kOpUsbsts);
        if ((cmd & kUsbCmdHcrst) == 0 && (sts & kUsbStsCnt) == 0) {
            return true;
        }
        __asm__ volatile("pause");
    }
    return false;
}

bool controller_start() {
    /* DCBAA / 命令环 / 事件环 / 中断器。 */
    if (!ring_alloc(s_cmd) || !ring_alloc(s_ev) || !mm::dma_alloc(64, &s_erst) ||
        !mm::dma_alloc(4096, &s_dcbaa) || !mm::dma_alloc(4096, &s_input_ctx) ||
        !mm::dma_alloc(4096, &s_ctrl_buf)) {
        return false;
    }
    memset(s_dcbaa.virt, 0, s_dcbaa.size);
    memset(s_erst.virt, 0, s_erst.size);
    memset(s_ctrl_buf.virt, 0, s_ctrl_buf.size);

    /* Scratchpad（若控制器要求）：DCBAA[0] → 指针数组。 */
    if (s_scratch_count > 0) {
        const unsigned array_bytes = s_scratch_count * 8u;
        if (!mm::dma_alloc(array_bytes < 4096 ? 4096 : array_bytes, &s_scratch)) {
            return false;
        }
        memset(s_scratch.virt, 0, s_scratch.size);
        s_scratch_array_phys = s_scratch.phys;
        auto* pointers = reinterpret_cast<uint64_t*>(s_scratch.virt);
        for (unsigned i = 0; i < s_scratch_count; i++) {
            mm::DmaBuffer page{};
            if (!mm::dma_alloc(4096, &page)) {
                return false;
            }
            pointers[i] = page.phys;
        }
        reinterpret_cast<uint64_t*>(s_dcbaa.virt)[0] = s_scratch_array_phys;
    }

    /* 事件环段表（ERST）：一个段，条目 = 8B 基址 + 4B 段大小（TRB 数）+ 4B 保留。
     * 注意不能往 uint64_t* 的 [1] 写大小——那是第二个条目的基址。 */
    auto* erst = reinterpret_cast<uint64_t*>(s_erst.virt);
    erst[0] = s_ev.phys;
    auto* erst_words = reinterpret_cast<uint32_t*>(s_erst.virt);
    erst_words[2] = s_ev.size & 0xFFFFu;
    erst_words[3] = 0;

    wr32(s_op, kOpConfig, s_max_slots & 0xFFu);
    wr64(s_op, kOpDcbaap, s_dcbaa.phys);
    wr64(s_op, kOpCrcr, s_cmd.phys | 1ull); /* RCS = 1 */
    wr32(ir_base(), kIrErstsz, 1);
    wr64(ir_base(), kIrErstba, s_erst.phys);
    wr64(ir_base(), kIrErdp, s_ev.phys | (1ull << 3));
    wr32(ir_base(), kIrIman, 0); /* 轮询模式：不产生中断 */

    wr32(s_op, kOpUsbcmd, kUsbCmdRs);
    const uint64_t deadline = deadline_ticks(500);
    unsigned spins = 0;
    while ((rd32(s_op, kOpUsbsts) & kUsbStsHch) != 0) {
        if (deadline != 0 && time::timer_ticks() >= deadline) {
            return false;
        }
        if (++spins > 50000000u) {
            return false;
        }
        __asm__ volatile("pause");
    }
    return true;
}

int controller_probe(const arch::PciDeviceInfo& info) {
    /* 找 BAR0（xHCI 规范要求 MMIO 且 64 位基址）。 */
    unsigned bar_index = 0;
    for (unsigned i = 0; i < info.bar_count && i < 6; i++) {
        if (!info.bars[i].is_io && info.bars[i].size >= 0x1000) {
            bar_index = i;
            break;
        }
    }
    const uint64_t bar_phys = info.bars[bar_index].address;
    uint64_t bar_size = info.bars[bar_index].size;
    if (bar_size == 0) {
        bar_size = 0x10000;
    }
    if (bar_phys == 0) {
        serial_puts_line("[usb] missing MMIO BAR");
        return -1;
    }
    const uint64_t virt = arch::mmio_map(bar_phys, bar_size);
    if (virt == 0) {
        serial_puts_line("[usb] mmio_map failed");
        return -1;
    }
    s_cap = reinterpret_cast<uint8_t*>(virt);
    const unsigned caplength = *reinterpret_cast<uint8_t*>(s_cap + kCapCaplength);
    s_op = s_cap + caplength;
    /* DBOFF 的 bit1:0 与 RTSOFF 的 bit4:0 在规范里是保留位（RsvdZ），偏移要先
     * 掩掉再算基址，不能把固件填的保留位当成地址的一部分。 */
    s_db = s_cap + (rd32(s_cap, kCapDboff) & ~0x3u);
    s_run = s_cap + (rd32(s_cap, kCapRtsoff) & ~0x1Fu);

    const uint32_t hcsparams1 = rd32(s_cap, kCapHcsparams1);
    const uint32_t hcsparams2 = rd32(s_cap, kCapHcsparams2);
    const uint32_t hccparams1 = rd32(s_cap, kCapHccparams1);
    s_max_slots = hcsparams1 & 0xFFu;
    s_max_ports = (hcsparams1 >> 24) & 0xFFu;
    s_ppc = (hccparams1 & (1u << 3)) != 0;
    s_scratch_count = ((hcsparams2 >> 27) & 0x1Fu) + (((hcsparams2 >> 21) & 0x1Fu) << 5);

    serial_write_str("[usb] xhci slots=");
    serial_write_dec(s_max_slots);
    serial_write_str(" ports=");
    serial_write_dec(s_max_ports);
    serial_write_str(" scratchpad=");
    serial_write_dec(s_scratch_count);
    serial_write_str("\r\n");

    if (s_max_slots == 0 || s_max_ports == 0) {
        return -1;
    }
    /* QEMU qemu-xhci 的 MaxSlots 正是 64（不是 63），不要拿它当「异常」挡掉。
     * DCBAA 一页 4096B 可放 512 个表项，MaxSlots 上限 255 天然装得下。 */
    if (s_max_ports > 15) {
        /* s_port_pending/s_port_slot 是 16 项定长表（下标 1..15）。 */
        s_max_ports = 15;
    }
    if ((hccparams1 & (1u << 2)) != 0) {
        /* CSZ=1（64 字节上下文）在少数服务器控制器上出现；本驱动只支持 32 字节。 */
        serial_puts_line("[usb] context size 64 unsupported");
        return -1;
    }

    if (!controller_reset()) {
        serial_puts_line("[usb] controller reset failed");
        return -1;
    }
    if (!controller_start()) {
        serial_puts_line("[usb] controller start failed");
        return -1;
    }

    /* 给端口上电（PP 只在 PPC=1 时可写）。 */
    for (unsigned port = 1; port <= s_max_ports; port++) {
        uint8_t* pb = port_base(port);
        uint32_t sc = rd32(pb, 0);
        if (s_ppc) {
            port_write(pb, sc, kPortPp);
        }
        s_port_supported[port] = true;
    }
    /* 上电后给设备一点时间连接（tick 不走时靠自旋）。 */
    for (unsigned wait = 0; wait < 20000000u; wait++) {
        bool any = false;
        for (unsigned port = 1; port <= s_max_ports; port++) {
            if ((rd32(port_base(port), 0) & kPortCcs) != 0) {
                any = true;
                break;
            }
        }
        if (any) {
            break;
        }
        __asm__ volatile("pause");
    }

    s_ready = true;
    if ((rd32(s_op, kOpUsbsts) & kUsbStsHce) != 0) {
        serial_puts_line("[usb] controller error");
        s_ready = false;
        return -1;
    }

    for (unsigned port = 1; port <= s_max_ports; port++) {
        if ((rd32(port_base(port), 0) & kPortCcs) == 0) {
            continue;
        }
        if (enumerate_port(port) != 0) {
            serial_write_str("[usb] port ");
            serial_write_dec(port);
            serial_write_str(" enumerate failed\r\n");
        }
    }
    return 0;
}

bool match(const device::Device& dev) {
    return dev.class_code == 0x0C && dev.subclass == 0x03 && dev.prog_if == 0x30;
}

bool probe(device::Device& dev) {
    const arch::PciAddress addr{dev.bus_number, dev.device_number,
                                dev.function_number};
    (void)arch::pci_enable_device(addr, false, true, true);

    const arch::PciDeviceInfo* info = nullptr;
    const unsigned count = arch::pci_device_info_count();
    for (unsigned i = 0; i < count; i++) {
        const arch::PciDeviceInfo* it = arch::pci_device_info(i);
        if (it != nullptr && it->address.bus == addr.bus &&
            it->address.device == addr.device &&
            it->address.function == addr.function) {
            info = it;
            break;
        }
    }
    if (info == nullptr) {
        serial_puts_line("[usb] pci info missing");
        return false;
    }
    if (controller_probe(*info) != 0) {
        return false;
    }
    return true;
}

void remove(device::Device& dev) {
    (void)dev;
    s_ready = false;
}

const device::Driver kDriver{"usb-xhci", match, probe, remove, nullptr, nullptr,
                             nullptr, nullptr};

/* ---------------- 热插拔 ---------------- */
void handle_port_change(unsigned port) {
    uint8_t* pb = port_base(port);
    uint32_t sc = rd32(pb, 0);
    port_write(pb, sc, kPortCsc | kPortPrc | kPortPlc);
    const bool connected = (sc & kPortCcs) != 0;

    if (connected) {
        if (s_port_slot[port] != 0) {
            return; /* 已枚举过 */
        }
        if (enumerate_port(port) != 0) {
            serial_write_str("[usb] hotplug port ");
            serial_write_dec(port);
            serial_write_str(" enumerate failed\r\n");
        }
        return;
    }

    /* 断开：注销槽与 HID 状态。 */
    unsigned slot = s_port_slot[port];
    if (slot == 0) {
        return;
    }
    for (unsigned i = 0; i < kMaxDevices; i++) {
        if (s_devices[i].used && s_devices[i].info.slot == slot) {
            hid_detach(i);
            (void)disable_slot(slot);
            enumeration_cleanup(i);
            serial_write_str("[usb] device removed slot=");
            serial_write_dec(slot);
            serial_write_str("\r\n");
            break;
        }
    }
    s_port_slot[port] = 0;
}

} // namespace

/* ---------------- 对外接口 ---------------- */
void register_driver() {
    (void)device::driver_register(&kDriver);
}

int init() {
    if (!s_ready) {
        return -1;
    }
    return 0;
}

void poll() {
    if (!s_ready) {
        return;
    }
    /* 任务上下文正在做控制传输（EVIOCSLED → SET_REPORT）：它在自己的等待环里
     * pump_events，这里再 pump 会把它的 Transfer 事件抢走并污染共享的 s_ctrl_*
     * 状态。端口变更事件留在事件环里，下一轮 poll 再取。 */
    if (__atomic_load_n(&s_ctrl_active, __ATOMIC_ACQUIRE) != 0) {
        return;
    }
    pump_events(64);
    for (unsigned port = 1; port <= s_max_ports && port < 16; port++) {
        if (!s_port_pending[port]) {
            continue;
        }
        s_port_pending[port] = false;
        handle_port_change(port);
    }
}

unsigned device_count() {
    unsigned count = 0;
    for (unsigned i = 0; i < kMaxDevices; i++) {
        if (s_devices[i].used) {
            count++;
        }
    }
    return count;
}

const DeviceInfo* device_info(unsigned index) {
    if (index >= kMaxDevices || !s_devices[index].used) {
        return nullptr;
    }
    return &s_devices[index].info;
}

int control_in(unsigned device, uint8_t request_type, uint8_t request,
               uint16_t value, uint16_t index, void* buffer, unsigned length,
               unsigned timeout_ms) {
    return control_transfer(device, true, request_type, request, value, index,
                            nullptr, buffer, length, timeout_ms);
}

int control_out(unsigned device, uint8_t request_type, uint8_t request,
                uint16_t value, uint16_t index, const void* buffer,
                unsigned length, unsigned timeout_ms) {
    return control_transfer(device, false, request_type, request, value, index,
                            buffer, nullptr, length, timeout_ms);
}

int interrupt_in_submit(unsigned device, unsigned char* buffer, unsigned length,
                        InterruptInHandler handler) {
    if (device >= kMaxDevices || !s_devices[device].used) {
        return -kErrNoDev;
    }
    Device& dev = s_devices[device];
    if (!dev.ep_in_ready || dev.ep_in.trb == nullptr) {
        return -kErrNoDev;
    }
    if (dev.int_pending) {
        return -kErrBusy;
    }
    if (length == 0 || length > 1024) {
        return -kErrInval;
    }
    const uint64_t phys = mm::dma_virt_to_phys(buffer);
    if (phys == 0) {
        return -kErrInval;
    }
    unsigned cycle = 0;
    Trb* trb = ring_next(dev.ep_in, &cycle);
    if (trb == nullptr) {
        return -kErrIo;
    }
    trb->dw0 = static_cast<uint32_t>(phys & 0xFFFFFFFFull);
    trb->dw1 = static_cast<uint32_t>(phys >> 32);
    trb->dw2 = length;
    trb->dw3 = (kTrbNormal << kTrbTypeShift) | kTrbFlagIoc | kTrbFlagDirIn |
               (cycle & 1u);
    __sync_synchronize();
    dev.int_buffer = buffer;
    dev.int_length = length;
    dev.int_dci = dev.info.ep_in_dci != 0 ? dev.info.ep_in_dci
                                          : endpoint_dci(dev.info.ep_in_address);
    dev.int_handler = handler;
    dev.int_pending = true;
    wr32(s_db, static_cast<unsigned>(dev.info.slot) * 4u, dev.int_dci);
    return 0;
}

int get_string_descriptor(unsigned device, uint8_t index, char* out,
                          unsigned capacity) {
    if (out == nullptr || capacity < 2) {
        return -kErrInval;
    }
    out[0] = '\0';
    if (index == 0) {
        return 0;
    }
    /* 先取语言 ID（index 0）。 */
    uint8_t lang[8];
    int rc = control_in(device, 0x80, 6, static_cast<uint16_t>(kDescString << 8),
                        0, lang, sizeof(lang), 500);
    uint16_t langid = 0x0409; /* 缺省英文（美国） */
    if (rc >= 4 && lang[0] >= 4) {
        langid = static_cast<uint16_t>(lang[2] | (lang[3] << 8));
    }
    uint8_t buffer[128];
    rc = control_in(device, 0x80, 6,
                    static_cast<uint16_t>((kDescString << 8) | index), langid,
                    buffer, sizeof(buffer), 500);
    if (rc < 2) {
        return -kErrIo;
    }
    unsigned len = buffer[0];
    if (len > static_cast<unsigned>(rc)) {
        len = static_cast<unsigned>(rc);
    }
    unsigned written = 0;
    for (unsigned i = 2; i + 1 < len && written + 1 < capacity; i += 2) {
        const uint16_t ch = static_cast<uint16_t>(buffer[i] | (buffer[i + 1] << 8));
        out[written++] = ch < 0x80 ? static_cast<char>(ch) : '?';
    }
    out[written] = '\0';
    return static_cast<int>(written);
}

#if WENKERNEL_SELFTEST
int selftest() {
    if (!s_ready) {
        return -1;
    }
    if ((rd32(s_op, kOpUsbsts) & kUsbStsHce) != 0) {
        return 0;
    }
    return 1;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::usb

