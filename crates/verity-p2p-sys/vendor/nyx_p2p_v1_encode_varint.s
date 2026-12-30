.text
.globl nyx_p2p_v1_encode_varint
.type nyx_p2p_v1_encode_varint, @function
nyx_p2p_v1_encode_varint:
movq 80(%rdi), %rsi
movq 88(%rdi), %rdx
movq $0, %r10
.Lp2p_varint_encode_loop:
movq %rsi, %rax
andq $127, %rax
cmpq $128, %rsi
jb .Lp2p_varint_encode_last
orq $128, %rax
movb %al, (%rdx)
incq %rdx
incq %r10
shrq $7, %rsi
jmp .Lp2p_varint_encode_loop
.Lp2p_varint_encode_last:
movb %al, (%rdx)
incq %r10
movq $0, %rax
movq $0, %r11
.Lp2p_varint_encode_return:
movq %rax, 80(%rdi)
movq %r10, 88(%rdi)
movq %r11, 96(%rdi)
ret
.size nyx_p2p_v1_encode_varint, .-nyx_p2p_v1_encode_varint
.section .note.GNU-stack,"",@progbits
