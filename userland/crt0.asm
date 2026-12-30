; SPDX-License-Identifier: GPL-3.0-or-later
; WenKernel user program entry (M7)
; Kernel iretq enters with: rsp -> [argc][argv0][argv1]...[NULL][envp...][auxv...]
; This stub extracts argc/argv and calls C's user_main(argc, argv), return value = exit code.
BITS 64

section .text.start
global _start
extern user_main

_start:
    xor     ebp, ebp            ; 终止栈回溯链
    mov     rdi, [rsp]          ; argc
    lea     rsi, [rsp + 8]      ; argv
    and     rsp, -16            ; 16 字节对齐（调用约定）
    call    user_main
    mov     edi, eax            ; 退出码
    mov     eax, 60             ; SYS_exit
    syscall
    hlt

; Mark the object as not requiring an executable stack (ELF).
section .note.GNU-stack noalloc noexec nowrite progbits
