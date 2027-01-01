.text
.globl nyx_woof_v1_encode_topic_subscription
.type nyx_woof_v1_encode_topic_subscription, @function
nyx_woof_v1_encode_topic_subscription:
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
jne .Lwoof_topic_encode_value
movq 88(%rdi), %rsi
cmpq $2147483641, %rsi
ja .Lwoof_topic_encode_length
lea 2(%rsi), %r8
movq %rsi, %r9
.Lwoof_topic_encode_count:
cmpq $128, %r9
jb .Lwoof_topic_encode_capacity_check
shrq $7, %r9
incq %r8
jmp .Lwoof_topic_encode_count
.Lwoof_topic_encode_capacity_check:
movq 104(%rdi), %rcx
cmpq %r8, %rcx
jb .Lwoof_topic_encode_capacity
movq 80(%rdi), %r9
movq %r9, %r10
addq %rsi, %r10
jb .Lwoof_topic_encode_geometry
movq 96(%rdi), %rdx
movq %rdx, %r11
addq %r8, %r11
jb .Lwoof_topic_encode_geometry
testq %rsi, %rsi
je .Lwoof_topic_encode_write
cmpq %r10, %rdx
jae .Lwoof_topic_encode_write
cmpq %r11, %r9
jb .Lwoof_topic_encode_geometry
.Lwoof_topic_encode_write:
movb $10, (%rdx)
incq %rdx
movq %rsi, %rax
.Lwoof_topic_encode_varint:
movq %rax, %r10
andq $127, %r10
shrq $7, %rax
testq %rax, %rax
je .Lwoof_topic_encode_last
orq $128, %r10
movb %r10b, (%rdx)
incq %rdx
jmp .Lwoof_topic_encode_varint
.Lwoof_topic_encode_last:
movb %r10b, (%rdx)
incq %rdx
.Lwoof_topic_encode_copy:
jmp .Lwoof_topic_encode_bulk
.Lwoof_topic_encode_byte:
movzbq (%r9), %r10
movb %r10b, (%rdx)
incq %r9
incq %rdx
decq %rsi
jmp .Lwoof_topic_encode_copy
.Lwoof_topic_encode_success:
movq $0, %rax
movq %r8, %rcx
movq 88(%rdi), %r8
jmp .Lwoof_topic_encode_return
.Lwoof_topic_encode_value:
movq $2, %rax
jmp .Lwoof_topic_encode_reject
.Lwoof_topic_encode_length:
movq $1, %rax
jmp .Lwoof_topic_encode_reject
.Lwoof_topic_encode_capacity:
movq $5, %rax
jmp .Lwoof_topic_encode_reject
.Lwoof_topic_encode_geometry:
movq $4, %rax
jmp .Lwoof_topic_encode_reject
.Lwoof_topic_encode_reject:
movq $0, %rcx
movq $0, %r8
.Lwoof_topic_encode_return:
movq %rax, 80(%rdi)
movq %rcx, 88(%rdi)
movq %r8, 96(%rdi)
ret
.Lwoof_topic_encode_bulk:
cmpq $128, %rsi
jb .Lwoof_topic_encode_short
movdqu (%r9), %xmm0
movdqu %xmm0, (%rdx)
movdqu 16(%r9), %xmm0
movdqu %xmm0, 16(%rdx)
movdqu 32(%r9), %xmm0
movdqu %xmm0, 32(%rdx)
movdqu 48(%r9), %xmm0
movdqu %xmm0, 48(%rdx)
movdqu 64(%r9), %xmm0
movdqu %xmm0, 64(%rdx)
movdqu 80(%r9), %xmm0
movdqu %xmm0, 80(%rdx)
movdqu 96(%r9), %xmm0
movdqu %xmm0, 96(%rdx)
movdqu 112(%r9), %xmm0
movdqu %xmm0, 112(%rdx)
addq $128, %r9
addq $128, %rdx
subq $128, %rsi
jmp .Lwoof_topic_encode_copy
.Lwoof_topic_encode_short:
cmpq $16, %rsi
jb .Lwoof_topic_encode_tail
movdqu (%r9), %xmm0
movdqu %xmm0, (%rdx)
addq $16, %r9
addq $16, %rdx
subq $16, %rsi
jmp .Lwoof_topic_encode_copy
.Lwoof_topic_encode_tail:
testq %rsi, %rsi
je .Lwoof_topic_encode_success
jmp .Lwoof_topic_encode_byte
.size nyx_woof_v1_encode_topic_subscription, .-nyx_woof_v1_encode_topic_subscription
.section .note.GNU-stack,"",@progbits
