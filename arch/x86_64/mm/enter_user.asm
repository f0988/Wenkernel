; SPDX-License-Identifier: GPL-3.0-or-later
; WenKernel - 进入用户态（M7）
; void uspace_enter_asm(uint64_t entry /*rdi*/, uint64_t stack /*rsi*/, uint64_t fs_base /*rdx*/)
; 设置 IA32_FS_BASE 后构造 ring0->ring3 的 iretq 帧并切换。
BITS 64

section .text

global uspace_enter_asm
uspace_enter_asm:
    ; IA32_FS_BASE (0xC0000100) = rdx
    mov     r9, rdx
    mov     ecx, 0xC0000100
    mov     eax, r9d
    shr     r9, 32
    mov     edx, r9d
    wrmsr

    ; iretq 帧：SS / RSP / RFLAGS / CS / RIP
    push    qword 0x1B          ; SS  = 用户数据 (RPL3)
    push    rsi                 ; RSP = 用户栈顶
    push    qword 0x202         ; RFLAGS (IF=1)
    push    qword 0x23          ; CS  = 用户代码 (RPL3)
    push    rdi                 ; RIP = 用户入口

    ; 清理通用寄存器，避免泄漏内核地址
    xor     eax, eax
    xor     ebx, ebx
    xor     ecx, ecx
    xor     edx, edx
    xor     esi, esi
    xor     edi, edi
    xor     ebp, ebp
    xor     r8d, r8d
    xor     r9d, r9d
    xor     r10d, r10d
    xor     r11d, r11d
    xor     r12d, r12d
    xor     r13d, r13d
    xor     r14d, r14d
    xor     r15d, r15d

    iretq
