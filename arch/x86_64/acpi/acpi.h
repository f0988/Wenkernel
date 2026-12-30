/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_ACPI_ACPI_H
#define WENKERNEL_ARCH_X86_64_ACPI_ACPI_H

#include <stdint.h>

namespace wenkernel::arch {

constexpr unsigned ACPI_MAX_IOAPICS = 4;
constexpr unsigned ACPI_MAX_CPUS = 8;
constexpr unsigned ACPI_MAX_IRQ_OVERRIDES = 16;

/* MADT type 1：I/O APIC。 */
struct AcpiIoApic {
    uint8_t  id;
    uint64_t address;
    uint32_t gsi_base;
};

/* MADT type 2：ISA IRQ 到 GSI 的覆盖（Interrupt Source Override）。
 * flags 沿用 ACPI 定义：bit0=1 低电平有效，bit1=1 电平触发。 */
struct AcpiIrqOverride {
    uint8_t  bus;
    uint8_t  source;
    uint32_t gsi;
    uint16_t flags;
};

/* M9.1：ACPI 表发现结果。表内容只在初始化阶段使用并复制关键字段，
 * 不保留指向 MMIO 临时映射的裸指针。 */
struct AcpiInfo {
    bool     present;
    uint8_t  rsdp_revision;
    uint64_t rsdp_phys;      /* BIOS 路径的物理地址；EFI 路径为 0 */
    uint64_t rsdt_phys;
    uint64_t xsdt_phys;
    uint32_t table_count;

    bool     has_fadt;
    bool     has_madt;
    bool     has_mcfg;
    uint8_t  fadt_revision;

    uint32_t cpu_count;      /* MADT type 0 + type 9 */
    uint32_t x2apic_count;   /* MADT type 9 */
    uint32_t ioapic_count;   /* MADT type 1 */

    /* M11.1：MADT type 0/9 的 CPU 明细（最多 ACPI_MAX_CPUS 项，
     * 供 SMP 启动遍历；超出上限的只计入 cpu_count。 */
    uint32_t cpu_apic_ids[ACPI_MAX_CPUS];
    bool     cpu_enabled[ACPI_MAX_CPUS];
    uint32_t cpu_detail_count;

    /* M9.2：MADT type 1/2 的详细记录（最多 ACPI_MAX_* 项）。 */
    AcpiIoApic      ioapics[ACPI_MAX_IOAPICS];
    uint32_t        ioapic_detail_count;
    AcpiIrqOverride irq_overrides[ACPI_MAX_IRQ_OVERRIDES];
    uint32_t        irq_override_count;

    uint64_t ecam_base;      /* MCFG 第一段 ECAM 物理基址 */
    uint8_t  ecam_start_bus;
    uint8_t  ecam_end_bus;

    /* M9.8：HPET 表关键字段（供 HPET 驱动使用；base 为 0 表示无 HPET）。 */
    bool     has_hpet;
    uint64_t hpet_base_address;
    uint16_t hpet_min_tick;

    /* M9.9：FACP/DSDT 的 OEM 标识（SDT 头 36 字节内固定位置，NUL 收尾
     * 复制）；UEFI-only 平台无 legacy SMBIOS 锚时作为平台识别的退化
     * 依据。 */
    char     fadt_oem_id[7];
    char     fadt_oem_table_id[9];
    char     dsdt_oem_id[7];
    char     dsdt_oem_table_id[9];
};

/* 从 UEFI 配置表或 BIOS 低内存发现 RSDP，解析 XSDT/RSDT 与
 * FADT/MADT/MCFG。返回 FADT 与 MADT 是否均找到；失败不 panic。 */
bool acpi_init(void* efi_systab);

const AcpiInfo& acpi_info(void);

} // namespace wenkernel::arch

#endif /* WENKERNEL_ARCH_X86_64_ACPI_ACPI_H */

