.text
.globl nyx_snappy_v1_read_u24_le
.type nyx_snappy_v1_read_u24_le, @function
.p2align 6
nyx_snappy_v1_read_u24_le:
movq 80(%rdi), %rsi
movzbq (%rsi), %r10
movzbq 1(%rsi), %rax
shlq $8, %rax
orq %rax, %r10
movzbq 2(%rsi), %rax
shlq $16, %rax
orq %rax, %r10
movq $0, %rax
movq $3, %r11
movq %rax, 80(%rdi)
movq %r10, 88(%rdi)
movq %r11, 96(%rdi)
ret
.size nyx_snappy_v1_read_u24_le, .-nyx_snappy_v1_read_u24_le
.section .note.GNU-stack,"",@progbits
