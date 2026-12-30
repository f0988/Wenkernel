; SPDX-License-Identifier: GPL-3.0-or-later
; WenKernel M9.3：x87/SSE 状态原语（FXSAVE64/FXRSTOR64）
; 约定：所有缓冲区必须 16 字节对齐；这些函数不检查 CPUID。
; C++ 侧（arch/x86_64/fpu/fpu.cpp）负责可用性判断与错误计数。
BITS 64

section .text

; void fpu_save_area(void* area)
global fpu_save_area
fpu_save_area:
    fxsave64 [rdi]
    ret

; void fpu_restore_area(const void* area)
global fpu_restore_area
fpu_restore_area:
    fxrstor64 [rdi]
    ret

; void fpu_init_area(void* area)：生成 fninit + 默认 MXCSR 的映像。
; 会改变当前 CPU 的 live 状态，调用者必须先备份。
global fpu_init_area
fpu_init_area:
    fninit
    ldmxcsr [rel mxcsr_default]
    fxsave64 [rdi]
    ret

; void fpu_reset_live(void)：把当前 x87/MXCSR 置默认，不清 XMM/YMM。
global fpu_reset_live
fpu_reset_live:
    fninit
    ldmxcsr [rel mxcsr_default]
    ret

; void fpu_set_test(unsigned long long tag)
; 用 tag 设置 xmm0/xmm1 与 x87 ST0，作为上下文切换的可观测标记。
global fpu_set_test
fpu_set_test:
    fninit
    movq xmm0, rdi
    mov rax, rdi
    not rax
    movq xmm1, rax
    sub rsp, 16
    mov [rsp], rdi
    fild qword [rsp]
    add rsp, 16
    ret

; unsigned long long fpu_check_test(unsigned long long tag)
; 返回 1 表示 xmm0/xmm1/ST0 都与 tag 匹配，否则 0。
global fpu_check_test
fpu_check_test:
    movq rax, xmm0
    cmp rax, rdi
    jne .fail
    mov rax, rdi
    not rax
    movq rdx, xmm1
    cmp rdx, rax
    jne .fail
    sub rsp, 16
    fistp qword [rsp]       ; FIST 无 64 位不弹出形式：先按整数弹出……
    fild qword [rsp]        ; ……再原样压回，栈深与值不变，可反复检查
    mov rax, [rsp]
    add rsp, 16
    cmp rax, rdi
    jne .fail
    mov eax, 1
    ret
.fail:
    xor eax, eax
    ret

section .data
align 4
mxcsr_default:
    dd 0x1F80
