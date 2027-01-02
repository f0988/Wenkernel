/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/fw_cfg/fw_cfg.h"

#include "config/serial.h"
#include "kernel/lib/io.h"

namespace wenkernel::fwcfg {

namespace {

/* QEMU fw_cfg 传统端口接口（依据公开固件接口文档）：
 * 0x510 = 16 位选择子写入端口；0x511 = 数据寄存器，按读宽度返回大端字节流。 */
constexpr unsigned short kPortSelector = 0x510;
constexpr unsigned short kPortData = 0x511;

constexpr unsigned kSelSignature = 0x00;
constexpr unsigned kSelMaxEntries = 0x18;
constexpr unsigned kSelFileDir = 0x19; /* FW_CFG_FILE_DIR */

constexpr unsigned kMaxFiles = 64;
constexpr unsigned kNameMax = 56; /* 文件名固定 56 字节字段 */
constexpr unsigned kReadMaxBytes = 65536;

struct Entry {
    unsigned selector;
    unsigned size;
    char name[kNameMax];
};

Entry g_files[kMaxFiles];
unsigned g_file_count = 0;
unsigned short g_max_entries = 0;
bool g_present = false;
bool g_inited = false;

unsigned char read_byte() {
    return io_inb(kPortData);
}

void select(unsigned selector) {
    io_outw(kPortSelector, static_cast<unsigned short>(selector & 0xFFFFu));
}

/* 大端流式读一个未压缩 u32（字节数固定 4）。 */
unsigned read_u32() {
    unsigned value = 0;
    for (unsigned i = 0; i < 4; i++) {
        value = (value << 8) | read_byte();
    }
    return value;
}

/* 大端流式读一个未压缩 u16（字节数固定 2）。 */
unsigned read_u16() {
    unsigned value = 0;
    for (unsigned i = 0; i < 2; i++) {
        value = (value << 8) | read_byte();
    }
    return value;
}

void enumerate_files() {
    /* 目录条目上限：防极端固件的错误 count，一次 boot 内自恢复。 */
    const unsigned raw_count = read_u32() & 0x7FFFFFFFu;
    const unsigned count = raw_count < kMaxFiles ? raw_count : kMaxFiles;
    for (unsigned i = 0; i < count; i++) {
        const unsigned size = read_u32();
        const unsigned selector = read_u16() & 0xFFFFu;
        (void)read_u16(); /* 该字段保留 */
        char name[kNameMax];
        unsigned name_len = 0;
        for (unsigned j = 0; j < kNameMax; j++) {
            const unsigned char b = read_byte();
            name[j] = 0;
            if (b != 0 && name_len < kNameMax - 1) {
                name[name_len++] = static_cast<char>(b);
            }
        }
        if (g_file_count == kMaxFiles) {
            continue; /* 名称已读完，跳到下一条目 */
        }
        Entry& slot = g_files[g_file_count];
        slot.selector = selector;
        slot.size = size;
        for (unsigned j = 0; j < kNameMax; j++) {
            slot.name[j] = name[j];
        }
        g_file_count++;
    }
}

bool sig_matches() {
    select(kSelSignature);
    char sig[4];
    for (unsigned i = 0; i < 4; i++) {
        sig[i] = static_cast<char>(read_byte());
    }
    const bool ok = sig[0] == 'Q' && sig[1] == 'U' && sig[2] == 'E' && sig[3] == 'M';
    if (!ok) {
        return false;
    }
    /* 二次读取一致防随机外设踩在同一地址；不一致按 absent 处理。 */
    select(kSelSignature);
    char again[4];
    for (unsigned i = 0; i < 4; i++) {
        again[i] = static_cast<char>(read_byte());
    }
    for (unsigned i = 0; i < 4; i++) {
        if (again[i] != sig[i]) {
            return false;
        }
    }
    return true;
}

} // namespace

bool init() {
    if (g_inited) {
        return g_present;
    }
    g_inited = true;

    if (!sig_matches()) {
        return false; /* 非 QEMU 环境：端口常回 0xFF，静默按 absent。 */
    }

    /* FW_CFG_ENTRY_MAX 提供可寻址选择子上限；QEMU 返回非零。 */
    select(kSelMaxEntries);
    g_max_entries = static_cast<unsigned short>(read_u16());
    if (g_max_entries == 0) {
        serial_puts_line("[fwcfg] FW_CFG_ENTRY_MAX reads 0; ignoring");
        return false;
    }

    select(kSelFileDir);
    enumerate_files();

    g_present = true;
    serial_write_str("[fwcfg] present: sig=QEMU sel_max=");
    serial_write_dec(g_max_entries);
    serial_write_str(" files=");
    serial_write_dec(g_file_count);
    serial_write_str("\r\n");
    return true;
}

bool present() {
    return g_present;
}

unsigned file_count() {
    return g_file_count;
}

bool find_file(const char* name, unsigned* selector, unsigned* size) {
    if (!g_present || name == nullptr) {
        return false;
    }
    for (unsigned i = 0; i < g_file_count; i++) {
        unsigned j = 0;
        while (j < kNameMax && g_files[i].name[j] != 0 && name[j] != 0 &&
               g_files[i].name[j] == name[j]) {
            j++;
        }
        /* j 可能停在 kNameMax：此时 name[j] 已越过 char[56] 的末尾，
         * 必须先确认 j 仍在数组内，再比较两个 NUL。 */
        if (j < kNameMax && g_files[i].name[j] == 0 && name[j] == 0) {
            if (selector != nullptr) {
                *selector = g_files[i].selector;
            }
            if (size != nullptr) {
                *size = g_files[i].size;
            }
            return true;
        }
    }
    return false;
}

unsigned read_bytes(unsigned selector, void* buffer, unsigned length) {
    if (!g_present || buffer == nullptr || length == 0 || length > kReadMaxBytes) {
        return 0;
    }
    /* 选择子约束：0..0x19 为标准条目，>=0x8000 为目录枚举出的文件条目。
     * 其余区间未定义，防止读入未映射数据。 */
    if (selector > kSelFileDir && selector < 0x8000u) {
        return 0;
    }
    if (selector >= 0x8000u) {
        bool known = false;
        for (unsigned i = 0; i < g_file_count; i++) {
            if (g_files[i].selector == selector) {
                known = true;
                break;
            }
        }
        if (!known) {
            return 0;
        }
    }
    select(selector);
    unsigned char* out = static_cast<unsigned char*>(buffer);
    for (unsigned i = 0; i < length; i++) {
        out[i] = read_byte();
    }
    return length;
}

#if WENKERNEL_SELFTEST
int selftest() {
    if (!g_present) {
        return -1;
    }
    /* 双独立佐证：签名 + ENTRY_MAX；目录枚举已在 init 中完成并计数。 */
    const bool sig_ok = sig_matches();
    return sig_ok ? 1 : 0;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::fwcfg

