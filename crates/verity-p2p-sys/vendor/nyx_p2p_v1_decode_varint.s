.text
.globl nyx_p2p_v1_decode_varint
.type nyx_p2p_v1_decode_varint, @function
nyx_p2p_v1_decode_varint:
movq 80(%rdi), %rsi
movq 88(%rdi), %rdx
movq %rsi, %r8
addq %rsi, %rdx
.Lp2p_varint_varint:
movq $0, %rax
movq $0, %rcx
.Lp2p_varint_loop:
cmpq %rdx, %rsi
je .Lp2p_varint_malformed
movzbq (%rsi), %r11
incq %rsi
cmpq $63, %rcx
jne .Lp2p_varint_byte
cmpq $1, %r11
ja .Lp2p_varint_malformed
.Lp2p_varint_byte:
cmpq $128, %r11
jb .Lp2p_varint_last
subq $128, %r11
shlq %cl, %r11
orq %r11, %rax
addq $7, %rcx
jmp .Lp2p_varint_loop
.Lp2p_varint_last:
shlq %cl, %r11
orq %r11, %rax
.Lp2p_varint_success:
movq %rax, %r10
movq %rsi, %r11
subq %r8, %r11
movq $0, %rax
jmp .Lp2p_varint_return
.Lp2p_varint_malformed:
movq $1, %rax
movq $0, %r10
movq $0, %r11
.Lp2p_varint_return:
movq %rax, 80(%rdi)
movq %r10, 88(%rdi)
movq %r11, 96(%rdi)
ret
.size nyx_p2p_v1_decode_varint, .-nyx_p2p_v1_decode_varint
.section .note.GNU-stack,"",@progbits
