.text
.globl nyx_snappy_v1_decompress_block
.type nyx_snappy_v1_decompress_block, @function
.p2align 6
nyx_snappy_v1_decompress_block:
movq 80(%rdi), %rsi
movq 88(%rdi), %rdx
movq %rsi, %r8
addq %rsi, %rdx
.Lsnappy_length_varint:
movq $0, %rax
movq $0, %rcx
.Lsnappy_length_loop:
cmpq %rdx, %rsi
je .Lsnappy_length_malformed
movzbq (%rsi), %r11
incq %rsi
cmpq $28, %rcx
jne .Lsnappy_length_byte
cmpq $15, %r11
ja .Lsnappy_length_malformed
.Lsnappy_length_byte:
cmpq $128, %r11
jb .Lsnappy_length_last
subq $128, %r11
shlq %cl, %r11
orq %r11, %rax
addq $7, %rcx
jmp .Lsnappy_length_loop
.Lsnappy_length_last:
shlq %cl, %r11
orq %r11, %rax
.Lsnappy_length_success:
movq %rax, %r10
movq %rsi, %r11
subq %r8, %r11
movq $0, %rax
jmp .Lsnappy_block_body
.Lsnappy_length_malformed:
movq $1, %rax
movq $0, %r10
movq $0, %r11
.Lsnappy_length_return:
movq %rax, 80(%rdi)
movq %r10, 88(%rdi)
movq %r11, 96(%rdi)
ret
.Lsnappy_block_body:
movq 104(%rdi), %rax
cmpq %r10, %rax
jb .Lsnappy_block_capacity
movq 96(%rdi), %r8
movq %r8, %r9
.Lsnappy_block_loop:
cmpq %rdx, %rsi
je .Lsnappy_block_end
movzbq (%rsi), %rax
incq %rsi
movq %rax, %r11
shrq $2, %r11
andq $3, %rax
cmpq $0, %rax
je .Lsnappy_block_literal
cmpq $1, %rax
je .Lsnappy_block_copy1
cmpq $2, %rax
je .Lsnappy_block_copy2
jmp .Lsnappy_block_copy4
.Lsnappy_block_literal:
cmpq $60, %r11
jb .Lsnappy_block_literal_ready
subq $59, %r11
movq %rdx, %rax
subq %rsi, %rax
cmpq %r11, %rax
jb .Lsnappy_block_malformed
cmpq $1, %r11
je .Lsnappy_block_literal1
cmpq $2, %r11
je .Lsnappy_block_literal2
cmpq $3, %r11
je .Lsnappy_block_literal3
movl (%rsi), %r11d
addq $4, %rsi
jmp .Lsnappy_block_literal_ready
.Lsnappy_block_literal1:
movzbq (%rsi), %r11
incq %rsi
jmp .Lsnappy_block_literal_ready
.Lsnappy_block_literal2:
movzwq (%rsi), %r11
addq $2, %rsi
jmp .Lsnappy_block_literal_ready
.Lsnappy_block_literal3:
movzwq (%rsi), %r11
movzbq 2(%rsi), %rax
shlq $16, %rax
orq %rax, %r11
addq $3, %rsi
.Lsnappy_block_literal_ready:
incq %r11
cmpq %r11, %r10
jb .Lsnappy_block_malformed
movq %rdx, %rax
subq %rsi, %rax
cmpq %r11, %rax
jb .Lsnappy_block_malformed
subq %r11, %r10
.Lsnappy_block_literal128:
cmpq $128, %r11
jb .Lsnappy_block_literal8
movdqu (%rsi), %xmm0
movdqu %xmm0, (%r8)
movdqu 16(%rsi), %xmm0
movdqu %xmm0, 16(%r8)
movdqu 32(%rsi), %xmm0
movdqu %xmm0, 32(%r8)
movdqu 48(%rsi), %xmm0
movdqu %xmm0, 48(%r8)
movdqu 64(%rsi), %xmm0
movdqu %xmm0, 64(%r8)
movdqu 80(%rsi), %xmm0
movdqu %xmm0, 80(%r8)
movdqu 96(%rsi), %xmm0
movdqu %xmm0, 96(%r8)
movdqu 112(%rsi), %xmm0
movdqu %xmm0, 112(%r8)
addq $128, %rsi
addq $128, %r8
subq $128, %r11
jmp .Lsnappy_block_literal128
.Lsnappy_block_literal8:
cmpq $16, %r11
jb .Lsnappy_block_literal_finish
movq (%rsi), %rax
movq %rax, (%r8)
addq $8, %rsi
addq $8, %r8
subq $8, %r11
jmp .Lsnappy_block_literal8
.Lsnappy_block_literal_tail:
cmpq $0, %r11
je .Lsnappy_block_loop
movzbq (%rsi), %rax
movb %al, (%r8)
incq %rsi
incq %r8
decq %r11
jmp .Lsnappy_block_literal_tail
.Lsnappy_block_copy1:
cmpq %rdx, %rsi
je .Lsnappy_block_malformed
movq %r11, %rcx
shrq $3, %rcx
shlq $8, %rcx
andq $7, %r11
addq $4, %r11
movzbq (%rsi), %rax
orq %rax, %rcx
incq %rsi
jmp .Lsnappy_block_copy_ready
.Lsnappy_block_copy2:
movq %rdx, %rax
subq %rsi, %rax
cmpq $2, %rax
jb .Lsnappy_block_malformed
movzwq (%rsi), %rcx
addq $2, %rsi
incq %r11
jmp .Lsnappy_block_copy_ready
.Lsnappy_block_copy4:
movq %rdx, %rax
subq %rsi, %rax
cmpq $4, %rax
jb .Lsnappy_block_malformed
movl (%rsi), %ecx
addq $4, %rsi
incq %r11
.Lsnappy_block_copy_ready:
cmpq $0, %rcx
je .Lsnappy_block_malformed
movq %r8, %rax
subq %r9, %rax
cmpq %rcx, %rax
jb .Lsnappy_block_malformed
cmpq %r11, %r10
jb .Lsnappy_block_malformed
subq %r11, %r10
cmpq $1, %rcx
je .Lsnappy_block_repeat
cmpq $8, %rcx
jb .Lsnappy_block_copy_small
jmp .Lsnappy_block_copy8
.Lsnappy_block_copy_small:
cmpq $8, %r11
jb .Lsnappy_block_copy_tail
movq %r8, %rax
subq %rcx, %rax
movzbq (%rax), %rax
movb %al, (%r8)
incq %r8
movq %r8, %rax
subq %rcx, %rax
movzbq (%rax), %rax
movb %al, (%r8)
incq %r8
movq %r8, %rax
subq %rcx, %rax
movzbq (%rax), %rax
movb %al, (%r8)
incq %r8
movq %r8, %rax
subq %rcx, %rax
movzbq (%rax), %rax
movb %al, (%r8)
incq %r8
movq %r8, %rax
subq %rcx, %rax
movzbq (%rax), %rax
movb %al, (%r8)
incq %r8
movq %r8, %rax
subq %rcx, %rax
movzbq (%rax), %rax
movb %al, (%r8)
incq %r8
movq %r8, %rax
subq %rcx, %rax
movzbq (%rax), %rax
movb %al, (%r8)
incq %r8
movq %r8, %rax
subq %rcx, %rax
movzbq (%rax), %rax
movb %al, (%r8)
incq %r8
subq $8, %r11
movq %rcx, %rax
.Lsnappy_block_copy_period:
addq %rax, %rcx
cmpq $8, %rcx
jb .Lsnappy_block_copy_period
.Lsnappy_block_copy8:
cmpq $16, %r11
jb .Lsnappy_block_copy_finish
movq %r8, %rax
subq %rcx, %rax
movq (%rax), %rax
movq %rax, (%r8)
addq $8, %r8
subq $8, %r11
jmp .Lsnappy_block_copy8
.Lsnappy_block_copy_tail:
cmpq $0, %r11
je .Lsnappy_block_loop
movq %r8, %rax
subq %rcx, %rax
movzbq (%rax), %rax
movb %al, (%r8)
incq %r8
decq %r11
jmp .Lsnappy_block_copy_tail
.Lsnappy_block_repeat:
movzbq -1(%r8), %rax
movq %rax, %rcx
shlq $8, %rcx
orq %rcx, %rax
movq %rax, %rcx
shlq $16, %rcx
orq %rcx, %rax
movq %rax, %rcx
shlq $32, %rcx
orq %rcx, %rax
.Lsnappy_block_repeat8:
cmpq $8, %r11
jb .Lsnappy_block_repeat_tail
movq %rax, (%r8)
addq $8, %r8
subq $8, %r11
jmp .Lsnappy_block_repeat8
.Lsnappy_block_repeat_tail:
cmpq $0, %r11
je .Lsnappy_block_loop
movb %al, (%r8)
incq %r8
decq %r11
jmp .Lsnappy_block_repeat_tail
.Lsnappy_block_end:
cmpq $0, %r10
jne .Lsnappy_block_malformed
movq %r8, %r10
subq %r9, %r10
movq 88(%rdi), %r11
movq $0, %rax
jmp .Lsnappy_length_return
.Lsnappy_block_malformed:
movq %r8, %r10
subq %r9, %r10
movq $0, %r11
movq $1, %rax
jmp .Lsnappy_length_return
.Lsnappy_block_capacity:
movq $0, %r10
movq $0, %r11
movq $2, %rax
jmp .Lsnappy_length_return
.Lsnappy_block_literal_finish:
cmpq $8, %r11
jb .Lsnappy_block_literal_finish4
movq (%rsi), %rax
movq %rax, (%r8)
addq %r11, %rsi
addq %r11, %r8
movq -8(%rsi), %rax
movq %rax, -8(%r8)
movq $0, %r11
jmp .Lsnappy_block_loop
.Lsnappy_block_literal_finish4:
cmpq $4, %r11
jb .Lsnappy_block_literal_finish2
movl (%rsi), %eax
movl %eax, (%r8)
addq %r11, %rsi
addq %r11, %r8
movl -4(%rsi), %eax
movl %eax, -4(%r8)
movq $0, %r11
jmp .Lsnappy_block_loop
.Lsnappy_block_copy_finish:
cmpq $8, %r11
jb .Lsnappy_block_copy_finish4
movq %r8, %rax
subq %rcx, %rax
movq (%rax), %rax
movq %rax, (%r8)
addq %r11, %r8
movq %r8, %rax
subq %rcx, %rax
movq -8(%rax), %rax
movq %rax, -8(%r8)
movq $0, %r11
jmp .Lsnappy_block_loop
.Lsnappy_block_copy_finish4:
cmpq $4, %r11
jb .Lsnappy_block_copy_finish2
movq %r8, %rax
subq %rcx, %rax
movl (%rax), %eax
movl %eax, (%r8)
addq %r11, %r8
movq %r8, %rax
subq %rcx, %rax
movl -4(%rax), %eax
movl %eax, -4(%r8)
movq $0, %r11
jmp .Lsnappy_block_loop
.Lsnappy_block_literal_finish2:
cmpq $2, %r11
jb .Lsnappy_block_literal_one
movzwq (%rsi), %rax
movw %ax, (%r8)
addq %r11, %rsi
addq %r11, %r8
movzwq -2(%rsi), %rax
movw %ax, -2(%r8)
movq $0, %r11
jmp .Lsnappy_block_loop
.Lsnappy_block_copy_finish2:
cmpq $2, %r11
jb .Lsnappy_block_copy_one
movq %r8, %rax
subq %rcx, %rax
movzwq (%rax), %rax
movw %ax, (%r8)
addq %r11, %r8
movq %r8, %rax
subq %rcx, %rax
movzwq -2(%rax), %rax
movw %ax, -2(%r8)
movq $0, %r11
jmp .Lsnappy_block_loop
.Lsnappy_block_literal_one:
cmpq $0, %r11
je .Lsnappy_block_loop
movzbq (%rsi), %rax
movb %al, (%r8)
incq %rsi
incq %r8
movq $0, %r11
jmp .Lsnappy_block_loop
.Lsnappy_block_copy_one:
cmpq $0, %r11
je .Lsnappy_block_loop
movq %r8, %rax
subq %rcx, %rax
movzbq (%rax), %rax
movb %al, (%r8)
incq %r8
movq $0, %r11
jmp .Lsnappy_block_loop
.size nyx_snappy_v1_decompress_block, .-nyx_snappy_v1_decompress_block
.section .note.GNU-stack,"",@progbits
