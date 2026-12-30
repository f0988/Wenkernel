/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_MM_EFI_H
#define WENKERNEL_KERNEL_MM_EFI_H

/* UEFI 最小子集：仅用于从 EFI handover 路径获取内存映射。
 * 基于 UEFI Specification 2.x 的数据结构与调用约定；x86_64 上 EFI 调用使用 Microsoft x64 ABI。 */

#include <stdint.h>

namespace wenkernel::mm::efi {

struct TableHeader {
    uint64_t signature;
    uint32_t revision;
    uint32_t header_size;
    uint32_t crc32;
    uint32_t reserved;
} __attribute__((packed));

using EfiStatus = unsigned long long;

struct MemoryDescriptor {
    uint32_t type;
    uint32_t _pad;
    uint64_t physical_start;
    uint64_t virtual_start;
    uint64_t number_of_pages;
    uint64_t attribute;
} __attribute__((packed));

using GetMemoryMapFn = EfiStatus (__attribute__((ms_abi)) *)(
    unsigned long long* memory_map_size,
    MemoryDescriptor* memory_map,
    unsigned long long* map_key,
    unsigned long long* descriptor_size,
    uint32_t* descriptor_version);

/* EFI_BOOT_SERVICES：仅声明到 GetMemoryMap（偏移 0x38）。 */
struct BootServices {
    TableHeader hdr;                    /* 0x00 */
    void* raise_tpl;                    /* 0x18 */
    void* restore_tpl;                  /* 0x20 */
    void* allocate_pages;               /* 0x28 */
    void* free_pages;                   /* 0x30 */
    GetMemoryMapFn get_memory_map;      /* 0x38 */
} __attribute__((packed));

struct Guid {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t  data4[8];
} __attribute__((packed));

struct ConfigurationTable {
    Guid  vendor_guid;
    void* vendor_table;
} __attribute__((packed));

/* EFI_SYSTEM_TABLE：声明到 configuration_table（偏移 0x70）。 */
struct SystemTable {
    TableHeader hdr;                    /* 0x00 */
    void* firmware_vendor;              /* 0x18 */
    uint32_t firmware_revision;         /* 0x20 */
    uint32_t _pad0;                     /* 0x24 */
    void* console_in_handle;            /* 0x28 */
    void* console_in;                   /* 0x30 */
    void* console_out_handle;           /* 0x38 */
    void* console_out;                  /* 0x40 */
    void* std_err_handle;               /* 0x48 */
    void* std_err;                      /* 0x50 */
    void* runtime_services;             /* 0x58 */
    BootServices* boot_services;        /* 0x60 */
    uint64_t number_of_table_entries;   /* 0x68 */
    ConfigurationTable* configuration_table; /* 0x70 */
} __attribute__((packed));

#define EFI_SYSTEM_TABLE_SIGNATURE 0x5453595320494249ULL /* "IBI SYST" */

enum MemoryType : uint32_t {
    ReservedMemoryType        = 0,
    LoaderCode                = 1,
    LoaderData                = 2,
    BootServicesCode          = 3,
    BootServicesData          = 4,
    RuntimeServicesCode       = 5,
    RuntimeServicesData       = 6,
    ConventionalMemory        = 7,
    UnusableMemory            = 8,
    AcpiReclaimMemory         = 9,
    AcpiMemoryNvs             = 10,
    MemoryMappedIO            = 11,
    MemoryMappedIOPortSpace   = 12,
    PalCode                   = 13,
    PersistentMemory          = 14,
};

} // namespace wenkernel::mm::efi

#endif /* WENKERNEL_KERNEL_MM_EFI_H */

