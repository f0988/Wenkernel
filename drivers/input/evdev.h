/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_INPUT_EVDEV_H
#define WENKERNEL_DRIVERS_INPUT_EVDEV_H

#include <stdint.h>

namespace wenkernel::sched { struct WaitQueue; }

/* M11.7：evdev 输入事件设备（/dev/input/eventN）。
 *
 * M11.8 按 Linux evdev 语义补全：
 *   - 事件按「打开文件描述」分派：每个打开者（token = VFS FileObj 编号）
 *     一条独立环形队列，evdev_emit 向所有客户端广播；fd 关闭由 VFS 回收
 *     （kernel/fs/vfs.cpp 的 fileobj_put → wenkernel_input_file_release）。
 *   - EVIOCGRAB 真独占：抓取期间事件只进抓取者队列，其他客户端 read 阻塞
 *     或 -EAGAIN、poll 恒不就绪；EVIOCREVOKE 之后旧描述符读 -ENODEV。
 *   - EVIOCGLED 真实 LED 位图 + EVIOCSLED 回写（经 led_handler 下发驱动）。
 *   - EVIOCGKEY 真实按键状态、EVIOCGABS 真实 absinfo、EVIOCGREP/SREP、
 *     EVIOCGKEYCODE/EVIOCSKEYCODE（scancode→keycode 覆盖表，PS/2 生效）。
 *
 * 时间戳按 Linux evdev 语义取 CLOCK_REALTIME（RTC boot epoch + uptime）；
 * RTC 不可用时退化为 uptime。能力位（evbit/keybit/relbit/absbit/ledbit）
 * 由驱动在注册后经 evdev_set_bit 声明。
 *
 * 队列满丢最旧事件并累加 dropped（不阻塞驱动/中断上下文）；evdev_emit
 * 保存并恢复 IF，IRQ 与任务上下文皆可调用。
 *
 * uinput（M11.9）由 drivers/input/uinput.cpp 提供，经本设备接口注入事件。 */

namespace wenkernel::input {

constexpr unsigned kMaxEvdevDevices = 8;
constexpr unsigned kEvdevEventSize = 24;
constexpr unsigned kEvdevNameMax = 64;
constexpr unsigned kEvdevPhysMax = 32;

/* M11.8：客户端（打开文件描述）表，每客户端一条独立队列。 */
constexpr unsigned kMaxEvdevClients = 32;
constexpr unsigned kEvdevClientQueueDepth = 64;
/* absinfo 表与 scancode→keycode 覆盖表容量。 */
constexpr unsigned kEvdevAbsMax = 64;
constexpr unsigned kEvdevAbsInfoSize = 24;
constexpr unsigned kEvdevKeycodeMax = 16;

/* Linux input 事件类型（uapi/linux/input-event-codes.h）。 */
constexpr uint16_t kEvSyn = 0x00;
constexpr uint16_t kEvKey = 0x01;
constexpr uint16_t kEvRel = 0x02;
constexpr uint16_t kEvAbs = 0x03;
constexpr uint16_t kEvMsc = 0x04;
constexpr uint16_t kEvLed = 0x11;
constexpr uint16_t kEvRep = 0x14;

constexpr uint16_t kSynReport = 0;
constexpr uint16_t kRelX = 0;
constexpr uint16_t kRelY = 1;

constexpr uint16_t kBtnLeft = 0x110;
constexpr uint16_t kBtnRight = 0x111;
constexpr uint16_t kBtnMiddle = 0x112;

/* LED 码（EV_LED 族）。 */
constexpr uint16_t kLedNumLock = 0x00;
constexpr uint16_t kLedCapsLock = 0x01;
constexpr uint16_t kLedScrollLock = 0x02;

/* Linux evdev 设备号约定：input major 13，eventN minor = 64 + N。 */
constexpr unsigned kInputMajor = 13;
constexpr unsigned kEventMinorBase = 64;

/* Linux struct input_event（x86_64：两个 64 位时间字段 + 4 个 16/32 位字段）。 */
struct InputEvent {
    int64_t tv_sec;
    int64_t tv_usec;
    uint16_t type;
    uint16_t code;
    int32_t value;
};
static_assert(sizeof(InputEvent) == kEvdevEventSize, "input_event must stay 24 bytes");

/* Linux struct input_absinfo（uapi/linux/input.h，6 × s32）。 */
struct AbsInfo {
    int32_t value;
    int32_t minimum;
    int32_t maximum;
    int32_t fuzz;
    int32_t flat;
    int32_t resolution;
};
static_assert(sizeof(AbsInfo) == kEvdevAbsInfoSize, "input_absinfo must stay 24 bytes");

/* M11.8：驱动侧能力回调。无回调时内核只记账（LED/重复率回读仍正确）。 */
typedef void (*EvdevLedHandler)(void* ctx, int index, uint32_t led_mask);
typedef void (*EvdevRepeatHandler)(void* ctx, int index, unsigned delay_ms, unsigned period_ms);
/* scancode→keycode 缺省查表（覆盖表未命中时调用；返回 0 = 命中）。 */
typedef int (*EvdevKeycodeLookup)(void* ctx, int index, uint16_t scancode, uint16_t* keycode);

/* 注册一个输入设备，返回索引（0..kMaxEvdevDevices-1）；满返回 -ENOSPC。
 * 成功后广播 uevent add（subsystem=input，DEVNAME=input/eventN）。 */
int evdev_register(const char* name, const char* phys, uint16_t bustype, uint16_t vendor,
                   uint16_t product, uint16_t version);

/* 注销设备并广播 uevent remove；该设备上的客户端标记 revoked（读 -ENODEV）。 */
void evdev_unregister(int index);

/* 声明能力位（ev_type 取 EV_*，code 为对应族内的键码）。 */
void evdev_set_bit(int index, uint16_t ev_type, uint16_t code);

/* 投递一个事件（调用方负责随后发 SYN_REPORT）。ISR 安全。 */
void evdev_emit(int index, uint16_t type, uint16_t code, int32_t value);

/* LED / 重复率 / 缺省键码表回写接口（驱动注册时挂上）。 */
void evdev_set_led_handler(int index, EvdevLedHandler handler, void* ctx);
void evdev_set_repeat_handler(int index, EvdevRepeatHandler handler, void* ctx);
void evdev_set_keycode_lookup(int index, EvdevKeycodeLookup handler, void* ctx);
/* 声明一个绝对轴的 absinfo（EVIOCGABS 数据源）。 */
void evdev_set_absinfo(int index, uint16_t code, const AbsInfo* info);

/* M11.8 客户端生命周期。token 由 VFS 的 fileobj_token_of() 生成；
 * 内核内部读者用 token 0（每设备一个）。返回 0 成功，-ENOSPC 表满。 */
int evdev_client_attach(int index, unsigned long long token);
void evdev_client_release(unsigned long long token);
/* 读该客户端队列；无事件 -EAGAIN，len 不足一条 -EINVAL，已 revoke -ENODEV。 */
long evdev_client_read(int index, unsigned long long token, void* buf, unsigned len);
/* 1 = 现在可读（或有错误要返回），0 = 需要等待。 */
int evdev_client_ready(int index, unsigned long long token);
unsigned evdev_client_poll(int index, unsigned long long token, unsigned events);
/* 阻塞读用：设备级等待队列（emit 与 revoke 都会唤醒）。 */
wenkernel::sched::WaitQueue* evdev_waiters(int index);

/* EVIOCGRAB/EVIOCREVOKE：抓取返回 0 或 -EBUSY（已被别人抓）/ -ENODEV。 */
unsigned long long evdev_grab_token(int index);
int evdev_grab(int index, unsigned long long token);
int evdev_ungrab(int index, unsigned long long token);
int evdev_revoke(int index, unsigned long long token);

/* 读取排队事件；返回字节数（24 的整数倍），无事件 -EAGAIN。 */
long evdev_read(int index, void* buf, unsigned len);

/* poll 语义：任一客户端队列非空置 POLLIN，可写恒置 POLLOUT。 */
unsigned evdev_poll(int index, unsigned events);

/* 查询设备描述与 id（供 sysfs / EVIOCG* 使用）。返回 0 成功，-ENODEV 无此设备。 */
int evdev_info(int index, char* name, unsigned name_cap, char* phys, unsigned phys_cap,
               uint16_t* bustype, uint16_t* vendor, uint16_t* product, uint16_t* version);

/* 复制某个事件族的能力位图；返回实际字节数（0 = 该族无位图）。 */
int evdev_bits(int index, uint16_t ev_type, uint8_t* out, unsigned cap);

/* EVIOCGKEY（真实按键状态）/ EVIOCGLED（LED 位图）字节流。 */
int evdev_key_state(int index, uint8_t* out, unsigned cap);
int evdev_led_state(int index, uint8_t* out, unsigned cap);
uint32_t evdev_led_mask(int index);
/* EVIOCSLED：设置 LED 位图并下发给驱动。 */
int evdev_set_led(int index, uint32_t led_mask);

/* EVIOCGREP / EVIOCSREP（Linux 缺省 250ms / 33ms）。 */
int evdev_get_repeat(int index, unsigned* delay_ms, unsigned* period_ms);
int evdev_set_repeat(int index, unsigned delay_ms, unsigned period_ms);

/* EVIOCGKEYCODE / EVIOCSKEYCODE（keycode 0 = 删除覆盖项）。 */
int evdev_get_keycode(int index, uint16_t scancode, uint16_t* keycode);
int evdev_set_keycode(int index, uint16_t scancode, uint16_t keycode);
/* 驱动取键码用：覆盖表 → 缺省查表 → 返回 -ENOENT 表示沿用驱动自带表。 */
int evdev_remap_keycode(int index, uint16_t scancode, uint16_t* keycode);

/* EVIOCGABS（code 未声明返回 -ENOENT）。 */
int evdev_get_absinfo(int index, uint16_t code, AbsInfo* out);

unsigned evdev_count();

/* 由 fd 解析 /dev/input/eventN，返回设备索引；非 evdev fd 返回 -1。 */
int evdev_fd_index(long fd);

/* 自测：注册假设备→经 /dev/input/eventN 打开两个描述符→校验每描述符独立
 * 队列、grab 独占、revoke、LED/重复率/键码/absinfo 往返、poll 与按键状态。
 * 须在 devfs 挂载之后调用。返回 1 通过、0 失败。 */
int evdev_selftest();

} // namespace wenkernel::input

#endif /* WENKERNEL_DRIVERS_INPUT_EVDEV_H */


