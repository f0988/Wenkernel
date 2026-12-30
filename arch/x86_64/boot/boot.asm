; SPDX-License-Identifier: GPL-3.0-or-later
; WenKernel 2.0 - x86_64 Linux bzImage 引导入口 (M1)
;
; 布局（相对内核镜像起始，装载于物理 0x100000）：
;   0x000  startup_32          Linux 32 位引导协议入口（%esi = boot_params）
;   0x200  startup_64          Linux 64 位引导协议入口（%rsi = boot_params）
;   0x400  efi_handover_entry  EFI handover 入口（%rdi=handle,%rsi=systab,%rdx=boot_params）
;   ...    公共 64 位尾部：装载 GDT、切数据段、清 .bss、建栈、调用 kmain
; 由 tools/mkbzimage.c 加上 setup 头封装成 bzImage。
;
; 依据：Documentation/x86/boot.rst。本文件不依赖 multiboot。

BITS 32

global startup_32
global startup_64
global efi_handover_entry
extern kmain
extern __bss_start
extern __bss_end

section .head progbits alloc exec nowrite align=16

; ------------------------------------------------------------------
; 0x000: 32 位引导协议入口
; ------------------------------------------------------------------
startup_32:
    cli
    mov [saved_bp32], esi          ; 保存 boot_params 指针
    mov eax, pml4
    mov cr3, eax
    mov eax, cr4
    or  eax, 1 << 5                ; CR4.PAE
    mov cr4, eax
    mov ecx, 0xC0000080
    rdmsr
    or  eax, 1 << 8                ; EFER.LME
    wrmsr
    mov eax, cr0
    or  eax, (1 << 31) | (1 << 0)  ; CR0.PG | CR0.PE
    mov cr0, eax
    lgdt [gdt32_ptr]
    jmp 0x08:entry_64_from32

    times 0x200 - ($ - $$) db 0x90

; ------------------------------------------------------------------
; 0x200: 64 位引导协议入口
; ------------------------------------------------------------------
BITS 64
startup_64:
    cli
    mov r15, rsi                   ; %rsi = boot_params
    xor r14, r14                   ; 无 EFI 系统表
    jmp entry_64_tail

    times 0x400 - ($ - $$) db 0x90

; ------------------------------------------------------------------
; 0x400: EFI handover 入口 (SysV: rdi=handle, rsi=systab, rdx=boot_params)
; ------------------------------------------------------------------
efi_handover_entry:
    cli
    mov r15, rdx                   ; %rdx = boot_params
    mov r14, rsi                   ; %rsi = EFI 系统表
    jmp entry_64_tail

; 32 位路径：从 saved_bp32 取回 boot_params 指针
entry_64_from32:
    mov r15d, [rel saved_bp32]
    xor r14, r14                   ; 无 EFI 系统表

; 公共 64 位尾部
entry_64_tail:
    cld
    ; 启用 SSE：CR4.OSFXSR|CR4.OSXMMEXCPT，清 CR0.EM、置 CR0.MP，初始化 x87。
    ; 否则用户态任何 SSE 指令都会触发 #UD。
    mov rax, cr4
    or  rax, (1 << 9) | (1 << 10)  ; CR4.OSFXSR | CR4.OSXMMEXCPT
    mov cr4, rax
    mov rax, cr0
    and rax, ~(1 << 2)             ; 清 CR0.EM
    or  rax, (1 << 1)              ; 置 CR0.MP
    mov cr0, rax
    fninit
    lea rsp, [rel stack_top]       ; 先切到内核栈（此时仍用加载器页表）
    mov rax, pml4                  ; 统一切换到内核静态页表（恒等映射低 1 GiB）
    mov cr3, rax
    lea rax, [rel gdt64_ptr]
    lgdt [rax]
    push 0x08
    lea rax, [rel .reloaded]
    push rax
    retfq
.reloaded:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax

    ; 清零 .bss（引导程序不会替内核清零）
    lea rdi, [rel __bss_start]
    lea rcx, [rel __bss_end]
    sub rcx, rdi
    xor eax, eax
    rep stosb

    lea rsp, [rel stack_top]
    xor rbp, rbp
    mov rdi, r15                   ; 参数 1: boot_params
    mov rsi, r14                   ; 参数 2: EFI 系统表（可为 0）
    call kmain

.hang:
    cli
    hlt
    jmp .hang

; ------------------------------------------------------------------
; GDT
; ------------------------------------------------------------------
section .rodata progbits alloc noexec nowrite align=16
align 8
gdt:
    dq 0x0000000000000000      ; 0x00 null
    dq 0x00AF9A000000FFFF      ; 0x08 64 位代码 (ring0)
    dq 0x00CF92000000FFFF      ; 0x10 数据
gdt_end:
gdt32_ptr:                     ; 32 位模式下 lgdt 用 6 字节指针
    dw gdt_end - gdt - 1
    dd gdt
gdt64_ptr:                     ; 64 位模式下 lgdt 用 10 字节指针
    dw gdt_end - gdt - 1
    dq gdt

; ------------------------------------------------------------------
; 数据：保存的 boot_params、静态页表（恒等映射低 1 GiB）
; ------------------------------------------------------------------
section .data progbits alloc noexec write align=4096
saved_bp32:
    dd 0

align 4096
pml4:
    dq pdpt + 0x003
    times 511 dq 0
align 4096
pdpt:
    dq pd + 0x003
    times 511 dq 0
align 4096
pd:
%assign i 0
%rep 512
    dq (i * 0x200000) | 0x083   ; present | rw | huge(2 MiB)
%assign i i + 1
%endrep

; ------------------------------------------------------------------
section .bss nobits alloc noexec write align=4096
align 16
stack_bottom:
    ; 64 KiB：kmain 的 VFS/ext2 克隆调用链深（clone_dir 递归 + 块缓冲 +
    ; 驱动停等路径），16 KiB 时曾写穿栈底，栈帧数据覆盖 .bss 静态变量
    ; （ROOT_SB）导致 devfs 挂载 panic。
    resb 65536
stack_top:
