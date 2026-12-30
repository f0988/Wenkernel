/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_PCI_PCI_MSI_H
#define WENKERNEL_ARCH_X86_64_PCI_PCI_MSI_H

#include <stdint.h>

#include "arch/x86_64/irq/irq.h"
#include "arch/x86_64/irq/msi.h"
#include "arch/x86_64/pci/pci.h"

/* M9.14：PCI 中断能力编程（MSI-X → MSI → INTx 降级）。
 *
 * 消息地址固定 0xFEE0_0000 | (目标 LAPIC << 12)，数据 = 分配的
 * MSI 向量（固定投递、边沿、物理目标）——xAPIC 模式下 MSI 与
 * IOAPIC 重定向项的消息格式一致，LAPIC 直接按向量投递。
 * 启用 MSI/MSI-X 后同时置 Command bit10（Interrupt Disable），
 * 避免设备继续拉 INTx 造成 GSI 线上的伪中断。 */

namespace wenkernel::arch {

constexpr unsigned kPciMsixMaxVectors = 8;

enum class PciIrqMode : uint8_t {
    None = 0,
    Intx,
    Msi,
    MsiX,
};

struct PciMsiState {
    PciIrqMode mode;
    int vector;                         /* MSI 的单向量 / MSI-X 的 vectors[0] */
    unsigned count;                     /* MSI-X 已启用的表项数 */
    int vectors[kPciMsixMaxVectors];    /* MSI-X 每项一个向量，-1 = 未分配 */
    uint8_t cap_off;                    /* 能力结构在配置空间的偏移 */
    uint8_t msix_bir;
    uint32_t msix_table_off;
    uint64_t table_virt;                /* MSI-X 表映射后的虚拟基址，0 = 未映射 */
    unsigned gsi;                       /* INTx 降级时使用的 GSI，0 = 未使用 */
};

/* 遍历 PCI 能力链表，返回 cap_id 的偏移或 -1。 */
int pci_find_cap(PciAddress address, uint8_t cap_id);

/* 当前 LAPIC 的 MSI 消息地址（0xFEE0_0000 | lapic_id << 12）。 */
uint32_t pci_msi_message_address();

/* 启用 MSI（单向量）。成功返回向量号并填 out，失败返回 -1。 */
int pci_msi_enable(PciAddress address, MsiHandler handler, void* ctx,
                   const char* name, PciMsiState* out);

/* 启用 MSI-X：分配 min(wanted, 表大小, kPciMsixMaxVectors) 个向量并
 * 逐项编程。成功返回启用的表项数（>0），失败返回 -1。
 * info 用于取表所在 BAR 的物理地址（可为 nullptr，此时从配置空间读 BAR）。 */
int pci_msix_enable(PciAddress address, const PciDeviceInfo* info,
                    unsigned wanted, MsiHandler handler, void* ctx,
                    const char* name, PciMsiState* out);

/* INTx 降级：按配置空间 irq_line 注册 GSI（电平、低有效）。
 * 成功返回 GSI 并填 out->mode = Intx，失败返回 -1。 */
int pci_intx_enable(PciAddress address, const PciDeviceInfo* info,
                    IrqHandler handler, void* ctx, const char* name,
                    PciMsiState* out);

/* 释放/屏蔽：MSI-X 逐项 mask + 清 Enable，MSI 清 Enable，INTx 释放 GSI，
 * 并清 Command bit10。向量归还 msi 池。 */
void pci_irq_disable(PciAddress address, PciMsiState* state);

/* 观测：枚举到的设备里具备 MSI-X / MSI 能力的数量（启动日志用）。 */
unsigned pci_msi_capable_count();
unsigned pci_msix_capable_count();

} /* namespace wenkernel::arch */

#endif /* WENKERNEL_ARCH_X86_64_PCI_PCI_MSI_H */

