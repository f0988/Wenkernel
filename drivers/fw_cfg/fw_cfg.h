/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_FW_CFG_FW_CFG_H
#define WENKERNEL_DRIVERS_FW_CFG_FW_CFG_H

#include <stdint.h>

/* M9.8：QEMU fw_cfg 驱动入口（C++ 侧）。
 * 传统 ISA 端口访问：0x510 写选择子、0x511 流式读数据。
 * 负责签名识别与文件目录枚举；供启动信息（如固件可移植性数据）后续使用。
 * 非 QEMU 环境（或端口只回 0xFF）保持 absent，所有入口安全返回。 */

namespace wenkernel::fwcfg {

bool init();

/* 签名判定为 QEMU fw_cfg。 */
bool present();

/* FW_CFG_FILE_DIR 枚举出的文件条数（非 QEMU 或无条目时为 0）。 */
unsigned file_count();

/* 按名称查找文件条目；命中返回 true 并回填 select/size。 */
bool find_file(const char* name, unsigned* selector, unsigned* size);

/* 流式读取一个 fw_cfg 选择子的内容；最多 len 字节，返回实际读取字节数。
 * len 上限 64 KiB。absent 或越界返回 0。 */
unsigned read_bytes(unsigned selector, void* buffer, unsigned length);

/* 自测：-1 = absent；1 = 签名识别成功；0 = 签名/读取异常。 */
int selftest();

} // namespace wenkernel::fwcfg

#endif /* WENKERNEL_DRIVERS_FW_CFG_FW_CFG_H */

