.text
.globl nyx_snappy_v1_block_length
.type nyx_snappy_v1_block_length, @function
.p2align 6
nyx_snappy_v1_block_length:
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
jmp .Lsnappy_length_return
.Lsnappy_length_malformed:
movq $1, %rax
movq $0, %r10
movq $0, %r11
.Lsnappy_length_return:
movq %rax, 80(%rdi)
movq %r10, 88(%rdi)
movq %r11, 96(%rdi)
ret
.size nyx_snappy_v1_block_length, .-nyx_snappy_v1_block_length
.section .note.GNU-stack,"",@progbits
