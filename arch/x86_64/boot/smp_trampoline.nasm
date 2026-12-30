; SPDX-License-Identifier: GPL-3.0-or-later
; WenKernel M11.1 SMP trampoline.
;
; Built as nasm -f bin flat binary, embedded via objcopy
; (_binary_smp_trampoline_bin_{start,end}), smp_init copies it to
; physical 0x8000 before SIPI (PMM never allocates <1 MiB, no conflict),
; then writes boot params to 0x8300 param block, then sends INIT-SIPI to target AP.
;
; Extension .nasm: WBuild object target only recognizes .asm/.s/.c/.cpp,
; elf64 object goes into wenkernel_boot, flat binary must use separate build.
;
; 参数块布局（C 侧 smp.cpp 写入，代码/数据必须保持在 0x300 以下）：
;   0x8300  u16 gdt_limit     per-CPU 内核 GDT limit
;   0x8302  u32 gdt_base      per-CPU 内核 GDT 线性地址
;   0x8310  u64 cr3           内核根页表（低 1 GiB 恒等映射，含本页）
;   0x8318  u64 stack         AP 内核栈顶
;   0x8320  u64 entry         ap_entry64 线性地址
;   0x8328  u64 percpu        &g_cpus[idx]（装进 IA32_GS_BASE）
;   0x8330  u32 index         逻辑 CPU 号（备用）

BITS 16
org 0x8000
; nasm >= 2.16：地址常量默认不再是 ABS，显式声明避免
; -w+implicit-abs-deprecated 与跨段比较报错。
default abs

start16:
    cli
    cld
    xor ax, ax
    mov ds, ax
    mov es, ax

    ; 本地 GDT：null / 32 位代码 / 数据（0x08 / 0x10）
    lgdt [gdt32_ptr]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    jmp 0x08:start32

align 8
gdt32:
    dq 0
    dq 0x00CF9A000000FFFF
    dq 0x00CF92000000FFFF
gdt32_ptr:
    dw 23
    dd gdt32

BITS 32
start32:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax

    ; 换装 per-CPU 内核 GDT（0x08 = 64 位代码）
    lgdt [0x8300]

    ; 内核根页表：低 1 GiB 恒等映射，本页继续有效
    mov eax, [0x8310]
    mov cr3, eax

    ; 开 PAE + LME，最后开分页 → 兼容模式
    mov eax, cr4
    or eax, 0x20
    mov cr4, eax
    mov ecx, 0xC0000080
    rdmsr
    or eax, 0x100
    wrmsr
    mov eax, cr0
    or eax, 0x80000000
    mov cr0, eax
    jmp 0x08:start64

BITS 64
start64:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax

    mov rsp, [0x8318]

    ; IA32_GS_BASE = &g_cpus[idx]
    mov ecx, 0xC0000101
    mov eax, [0x8328]
    mov edx, [0x832C]
    wrmsr

    ; TSS 选择子与 BSP 相同（每 CPU GDT 第 5 项）
    mov ax, 0x28
    ltr ax

    mov rdi, [0x8320]
    jmp rdi

; $ 是位置相关操作数，不能直接与 0x8300 标量比较（nasm 2.16+
; 报 operands differ by a non-scalar）；改用相对 org 的偏移判断：
; 代码/数据必须留在 0x8000+0x300 以下，0x8300 起是参数块。
%if ($ - $$) > 0x300
%error "smp trampoline exceeds 0x300 bytes"
%endif
