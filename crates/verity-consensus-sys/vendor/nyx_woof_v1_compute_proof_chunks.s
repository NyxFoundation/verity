.text
.globl nyx_woof_v1_compute_proof_chunks
.type nyx_woof_v1_compute_proof_chunks, @function
nyx_woof_v1_compute_proof_chunks:
movq (%rdi), %rsi
xorq $1, %rsi
orq 8(%rdi), %rsi
orq 16(%rdi), %rsi
orq 24(%rdi), %rsi
orq 32(%rdi), %rsi
orq 40(%rdi), %rsi
orq 48(%rdi), %rsi
orq 56(%rdi), %rsi
orq 64(%rdi), %rsi
orq 72(%rdi), %rsi
orq 112(%rdi), %rsi
orq 120(%rdi), %rsi
orq 128(%rdi), %rsi
orq 136(%rdi), %rsi
orq 144(%rdi), %rsi
orq 152(%rdi), %rsi
orq 160(%rdi), %rsi
orq 168(%rdi), %rsi
orq 176(%rdi), %rsi
orq 184(%rdi), %rsi
orq 192(%rdi), %rsi
orq 200(%rdi), %rsi
orq 208(%rdi), %rsi
orq 216(%rdi), %rsi
orq 224(%rdi), %rsi
orq 232(%rdi), %rsi
orq 240(%rdi), %rsi
orq 248(%rdi), %rsi
testq %rsi, %rsi
jne .Lwoof_value
movq 88(%rdi), %rsi
cmpq $1048577, %rsi
jae .Lwoof_length
movq 104(%rdi), %rcx
cmpq $1024, %rcx
jb .Lwoof_capacity
movq 80(%rdi), %r8
movq %r8, %r9
addq %rsi, %r9
jb .Lwoof_geometry
movq 96(%rdi), %rdx
testq $7, %rdx
jne .Lwoof_geometry
movq %rdx, %r10
addq $1024, %r10
jb .Lwoof_geometry
testq %rsi, %rsi
je .Lwoof_start
cmpq %r9, %rdx
jae .Lwoof_start
cmpq %r10, %r8
jb .Lwoof_geometry
.Lwoof_start:
lea 63(%rsi), %r8
shrq $6, %r8
movq $64, %rcx
movq $0, %r9
.Lwoof_loop:
movq %rsi, %rax
subq %r9, %rax
cmpq %r8, %rax
jb .Lwoof_write
movq %r8, %rax
.Lwoof_write:
movq %r9, (%rdx)
movq %rax, 8(%rdx)
addq %rax, %r9
addq $16, %rdx
decq %rcx
jne .Lwoof_loop
movq $0, %rax
movq $64, %rcx
jmp .Lwoof_return
.Lwoof_length:
movq $1, %rax
jmp .Lwoof_reject
.Lwoof_value:
movq $2, %rax
jmp .Lwoof_reject
.Lwoof_geometry:
movq $4, %rax
jmp .Lwoof_reject
.Lwoof_capacity:
movq $5, %rax
.Lwoof_reject:
movq $0, %rcx
movq $0, %r8
.Lwoof_return:
movq %rax, 80(%rdi)
movq %rcx, 88(%rdi)
movq %r8, 96(%rdi)
ret
.size nyx_woof_v1_compute_proof_chunks, .-nyx_woof_v1_compute_proof_chunks
.section .note.GNU-stack,"",@progbits
