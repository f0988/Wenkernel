/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/device/device.h"
#include "kernel/device/uevent.h"
#include "arch/x86_64/irq/irq.h"
#include "arch/x86_64/pci/pci.h"
#include "kernel/driver/guardian.h"
#include "kernel/lib/memory.h"
#include "kernel/res/wrc.h"
#include "config/serial.h"

namespace wenkernel::device {

namespace {

Device s_devices[MAX_DEVICES] = {};
unsigned s_device_count = 0;

bool guardian_probe(void* ctx) {
    Device* device = static_cast<Device*>(ctx);
    if (device == nullptr || device->driver == nullptr ||
        device->driver->probe == nullptr) {
        return true;
    }
    /* probe 期间把当前驱动设为 Guardian 上下文：DMA/IRQ/块设备/网络接口
     * 等公共分配 API 会自动登记资源，驱动代码无需逐个 add_resource。 */
    wenkernel::guardian::push_context(device->guardian,
                                  wenkernel::wrc::owner_driver(device->id));
    const bool ok = device->driver->probe(*device);
    wenkernel::guardian::pop_context();
    return ok;
}

bool guardian_start(void* ctx) {
    Device* device = static_cast<Device*>(ctx);
    if (device == nullptr || device->driver == nullptr ||
        device->driver->start == nullptr) {
        return true;
    }
    wenkernel::guardian::push_context(device->guardian,
                                  wenkernel::wrc::owner_driver(device->id));
    const bool ok = device->driver->start(*device);
    wenkernel::guardian::pop_context();
    return ok;
}

void guardian_stop(void* ctx) {
    Device* device = static_cast<Device*>(ctx);
    if (device != nullptr && device->driver != nullptr &&
        device->driver->stop != nullptr) {
        device->driver->stop(*device);
    }
}

bool guardian_reset(void* ctx) {
    Device* device = static_cast<Device*>(ctx);
    if (device == nullptr || device->driver == nullptr ||
        device->driver->reset == nullptr) {
        return false;
    }
    return device->driver->reset(*device);
}

void guardian_unload(void* ctx) {
    Device* device = static_cast<Device*>(ctx);
    if (device == nullptr || device->driver == nullptr) {
        return;
    }
    if (device->driver->unload != nullptr) {
        device->driver->unload(*device);
    } else if (device->driver->remove != nullptr) {
        device->driver->remove(*device);
    }
}

const wenkernel::guardian::Ops kGuardianOps = {
    guardian_probe,
    guardian_start,
    guardian_stop,
    guardian_reset,
    guardian_unload,
};

const Driver* s_drivers[MAX_DRIVERS] = {};
unsigned s_driver_count = 0;

char* append_hex2(char* out, uint8_t value) {
    constexpr char kHex[] = "0123456789abcdef";
    *out++ = kHex[(value >> 4) & 0xF];
    *out++ = kHex[value & 0xF];
    return out;
}

void make_pci_name(char* out, unsigned bus, unsigned device, unsigned function) {
    char* p = out;
    *p++ = 'p';
    *p++ = 'c';
    *p++ = 'i';
    *p++ = '-';
    p = append_hex2(p, static_cast<uint8_t>(bus));
    *p++ = ':';
    p = append_hex2(p, static_cast<uint8_t>(device));
    *p++ = '.';
    *p++ = static_cast<char>('0' + (function & 0xF));
    *p = '\0';
}

} // namespace

bool device_init() {
    s_device_count = 0;

    const unsigned pci_count = arch::pci_device_info_count();
    for (unsigned i = 0; i < pci_count && s_device_count < MAX_DEVICES; i++) {
        const arch::PciDeviceInfo* info = arch::pci_device_info(i);
        if (info == nullptr) {
            continue;
        }

        Device& device = s_devices[s_device_count];
        memset(&device, 0, sizeof(device));
        device.guardian = wenkernel::guardian::kInvalidHandle;

        device.id = s_device_count + 1;
        device.bus = BusType::Pci;
        device.bus_number = info->address.bus;
        device.device_number = info->address.device;
        device.function_number = info->address.function;
        device.vendor_id = info->vendor_id;
        device.device_id = info->device_id;
        device.class_code = info->class_code;
        device.subclass = info->subclass;
        device.prog_if = info->prog_if;
        device.revision = info->revision;
        device.irq_line = info->irq_line;
        device.irq_pin = info->irq_pin;
        device.dma_mask = 0xFFFFFFFFULL;

        if (info->irq_pin != 0 && info->irq_pin != 0xFF &&
            info->irq_line != 0xFF) {
            uint32_t gsi = 0;
            uint16_t flags = 0;
            if (arch::irq_isa_to_gsi(info->irq_line, &gsi, &flags) &&
                gsi != 0 && gsi != 2 && gsi < arch::IRQ_MAX_GSI &&
                (gsi < 16 || arch::irq_using_ioapic())) {
                device.irq_gsi = gsi;
                device.irq_flags = flags;
                device.irq_routed = true;
            }
        }

        device.bar_count = info->bar_count;
        if (device.bar_count > 6) {
            device.bar_count = 6;
        }
        for (unsigned bar = 0; bar < device.bar_count; bar++) {
            device.bars[bar].address = info->bars[bar].address;
            device.bars[bar].size = info->bars[bar].size;
            device.bars[bar].is_io = info->bars[bar].is_io;
            device.bars[bar].is_64bit = info->bars[bar].is_64bit;
        }

        make_pci_name(device.name, device.bus_number, device.device_number,
                      device.function_number);
        s_device_count++;
    }

    serial_write_str("[dev] registered ");
    serial_write_dec(s_device_count);
    serial_write_str(" PCI devices");
    unsigned routed = 0;
    for (unsigned i = 0; i < s_device_count; i++) {
        if (s_devices[i].irq_routed) {
            routed++;
        }
    }
    serial_write_str(", irq-routed=");
    serial_write_dec(routed);
    serial_write_str("\r\n");

    (void)device_bind_all();
    return s_device_count != 0;
}

unsigned device_count() {
    return s_device_count;
}

Device* device_at(unsigned index) {
    return index < s_device_count ? &s_devices[index] : nullptr;
}

Device* device_first_by_class(uint8_t class_code, uint8_t subclass) {
    for (unsigned i = 0; i < s_device_count; i++) {
        if (s_devices[i].class_code == class_code &&
            s_devices[i].subclass == subclass) {
            return &s_devices[i];
        }
    }
    return nullptr;
}

unsigned driver_register(const Driver* driver) {
    if (driver == nullptr || driver->name == nullptr || driver->match == nullptr) {
        return 0;
    }
    if (s_driver_count >= MAX_DRIVERS) {
        return 0;
    }
    for (unsigned i = 0; i < s_driver_count; i++) {
        if (s_drivers[i] == driver) {
            return i + 1;
        }
    }
    s_drivers[s_driver_count++] = driver;
    serial_write_str("[dev] driver registered: ");
    serial_write_str(driver->name);
    serial_write_str("\r\n");
    return s_driver_count;
}

unsigned driver_count() {
    return s_driver_count;
}

bool device_bind(Device& device, const Driver& driver) {
    if (device.driver != nullptr || driver.match == nullptr) {
        return false;
    }
    if (!driver.match(device)) {
        return false;
    }

    device.driver = &driver;

    /* M9.13 模块化：Guardian 实现位于可加载模块；未加载时走无守护的
     * 直接 probe/start 降级路径（行为等同 M9.12 之前），设备功能不受影响，
     * 仅失去资源自动回收/超时隔离保护。 */
    if (!wenkernel::guardian::active()) {
        if (driver.probe != nullptr && !driver.probe(device)) {
            /* 空通道/无介质是正常的"设备不在"，不是故障：
             * 报成 probe failed 会让每次无盘启动都出现假错误行。 */
            if (driver.absent_ok) {
                serial_write_str("[dev] probe: ");
                serial_write_str(driver.name != nullptr ? driver.name : "driver");
                serial_write_str(" -> ");
                serial_write_str(device.name);
                serial_write_str(" no device present (SKIP)\r\n");
            } else {
                serial_write_str("[dev] probe failed (unguarded): ");
                serial_write_str(driver.name != nullptr ? driver.name : "driver");
                serial_write_str(" -> ");
                serial_write_str(device.name);
                serial_write_str("\r\n");
            }
            device.driver = nullptr;
            device.driver_data = nullptr;
            return false;
        }
        if (driver.start != nullptr && !driver.start(device)) {
            serial_write_str("[dev] start failed (unguarded): ");
            serial_write_str(driver.name != nullptr ? driver.name : "driver");
            serial_write_str("\r\n");
            if (driver.unload != nullptr) {
                driver.unload(device);
            } else if (driver.remove != nullptr) {
                driver.remove(device);
            }
            device.driver = nullptr;
            device.driver_data = nullptr;
            return false;
        }
        uevent_emit_device(device, "add");
        return true;
    }

    device.guardian = wenkernel::guardian::register_driver(
        driver.name != nullptr ? driver.name : "driver", kGuardianOps, &device);
    if (device.guardian == wenkernel::guardian::kInvalidHandle) {
        device.driver = nullptr;
        return false;
    }

    /* guardian::init 对应的就是驱动 probe（见 device.h 的 Driver 注释）。
     * absent_ok 驱动走 init_absent_ok：probe 失败按"设备缺席"处理，不记
     * fault（否则空 IDE 通道 / 无 namespace 的 NVMe 每次启动都会留一条
     * `[guardian] ... fault=init`，把真故障淹掉）。start 阶段失败一律算故障。 */
    bool bind_ok = driver.absent_ok
                       ? wenkernel::guardian::init_absent_ok(device.guardian)
                       : wenkernel::guardian::init(device.guardian);
    const bool absent = !bind_ok && driver.absent_ok;
    if (bind_ok) {
        bind_ok = wenkernel::guardian::start(device.guardian);
    }
    if (!bind_ok) {
        if (absent) {
            serial_write_str("[dev] probe: ");
            serial_write_str(driver.name != nullptr ? driver.name : "driver");
            serial_write_str(" -> ");
            serial_write_str(device.name);
            serial_write_str(" no device present (SKIP)\r\n");
        } else {
            serial_write_str("[dev] probe failed: ");
            serial_write_str(driver.name != nullptr ? driver.name : "driver");
            serial_write_str(" -> ");
            serial_write_str(device.name);
            serial_write_str("\r\n");
        }
        (void)wenkernel::guardian::unload(device.guardian);
        device.driver = nullptr;
        device.driver_data = nullptr;
        device.guardian = wenkernel::guardian::kInvalidHandle;
        return false;
    }
    uevent_emit_device(device, "add");
    return true;
}

bool device_unbind(Device& device) {
    if (device.driver == nullptr) {
        return false;
    }
    /* M9.13：Guardian 未加载（无句柄）时直接调驱动回调（无守护降级）。 */
    if (device.guardian == wenkernel::guardian::kInvalidHandle) {
        if (device.driver->stop != nullptr) {
            device.driver->stop(device);
        }
        if (device.driver->unload != nullptr) {
            device.driver->unload(device);
        } else if (device.driver->remove != nullptr) {
            device.driver->remove(device);
        }
    } else {
        (void)wenkernel::guardian::stop(device.guardian);
        (void)wenkernel::guardian::unload(device.guardian);
    }
    device.driver = nullptr;
    device.driver_data = nullptr;
    device.guardian = wenkernel::guardian::kInvalidHandle;
    uevent_emit_device(device, "remove");
    return true;
}

bool device_bind_all() {
    unsigned bound = 0;
    for (unsigned i = 0; i < s_device_count; i++) {
        Device& device = s_devices[i];
        if (device.driver != nullptr) {
            continue;
        }
        for (unsigned d = 0; d < s_driver_count; d++) {
            if (device_bind(device, *s_drivers[d])) {
                bound++;
                break;
            }
        }
    }
    if (bound != 0) {
        serial_write_str("[dev] drivers bound=");
        serial_write_dec(bound);
        serial_write_str("\r\n");
    }
    return true;
}

namespace {

int s_test_probe_count = 0;
int s_test_remove_count = 0;

#if WENKERNEL_SELFTEST
bool test_match(const Device& device) {
    return device.bus == BusType::Virtual && device.vendor_id == 0xFFFF;
}
#endif /* WENKERNEL_SELFTEST */

#if WENKERNEL_SELFTEST
bool test_probe(Device& device) {
    s_test_probe_count++;
    device.driver_data = &s_test_probe_count;
    return true;
}
#endif /* WENKERNEL_SELFTEST */

#if WENKERNEL_SELFTEST
void test_remove(Device& device) {
    s_test_remove_count++;
    device.driver_data = nullptr;
}
#endif /* WENKERNEL_SELFTEST */

const Driver kTestDriver = {
    "selftest",
    test_match,
    test_probe,
    test_remove,
};

} // namespace

#if WENKERNEL_SELFTEST
bool device_selftest() {
    s_test_probe_count = 0;
    s_test_remove_count = 0;

    Device test;
    memset(&test, 0, sizeof(test));
    test.guardian = wenkernel::guardian::kInvalidHandle;
    test.id = 0xFFFF;
    test.bus = BusType::Virtual;
    test.vendor_id = 0xFFFF;
    test.device_id = 0x0001;
    const char* name = "selftest-device";
    for (unsigned i = 0; i < sizeof(test.name) - 1 && name[i] != '\0'; i++) {
        test.name[i] = name[i];
    }

    bool ok = device_bind(test, kTestDriver);
    ok = ok && test.driver == &kTestDriver && s_test_probe_count == 1;
    ok = ok && device_unbind(test);
    ok = ok && test.driver == nullptr && s_test_remove_count == 1;
    ok = ok && !device_unbind(test);

    if (!ok) {
        serial_puts_line("[dev] selftest detail failed");
    }
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::device

/* M11.5：sysfs（rust/wenkernel-sys/src/sysfs.rs）查询 PCI 设备表的 C 桥。
 * 只读快照：不持锁、不复制 BAR，设备表在启动期一次性建好后稳定。 */
extern "C" unsigned wenkernel_device_count(void) {
    return wenkernel::device::device_count();
}

extern "C" int wenkernel_device_info(unsigned index, unsigned* bus_number,
                                 unsigned* device_number, unsigned* function_number,
                                 unsigned short* vendor_id, unsigned short* device_id,
                                 unsigned* class_code) {
    const wenkernel::device::Device* dev = wenkernel::device::device_at(index);
    if (dev == nullptr) {
        return -19; /* ENODEV */
    }
    if (bus_number != nullptr) {
        *bus_number = dev->bus_number;
    }
    if (device_number != nullptr) {
        *device_number = dev->device_number;
    }
    if (function_number != nullptr) {
        *function_number = dev->function_number;
    }
    if (vendor_id != nullptr) {
        *vendor_id = dev->vendor_id;
    }
    if (device_id != nullptr) {
        *device_id = dev->device_id;
    }
    if (class_code != nullptr) {
        /* sysfs 的 class 属性是 24 位 class/subclass/prog_if（如 0x010802）。 */
        *class_code = (static_cast<unsigned>(dev->class_code) << 16) |
                      (static_cast<unsigned>(dev->subclass) << 8) |
                      static_cast<unsigned>(dev->prog_if);
    }
    return 0;
}


