.text
.globl nyx_snappy_v1_write_u24_le
.type nyx_snappy_v1_write_u24_le, @function
.p2align 6
nyx_snappy_v1_write_u24_le:
movq 80(%rdi), %rax
movq 88(%rdi), %rdx
movq $0, %r10
movq $0, %r11
cmpq $16777216, %rax
jae .Lsnappy_u24_overflow
movb %al, (%rdx)
shrq $8, %rax
movb %al, 1(%rdx)
shrq $8, %rax
movb %al, 2(%rdx)
movq $3, %r10
movq $0, %rax
jmp .Lsnappy_u24_return
.Lsnappy_u24_overflow:
movq $1, %rax
.Lsnappy_u24_return:
movq %rax, 80(%rdi)
movq %r10, 88(%rdi)
movq %r11, 96(%rdi)
ret
.size nyx_snappy_v1_write_u24_le, .-nyx_snappy_v1_write_u24_le
.section .note.GNU-stack,"",@progbits
