.text
.globl nyx_woof_v1_decode_topic_subscription
.type nyx_woof_v1_decode_topic_subscription, @function
nyx_woof_v1_decode_topic_subscription:
movq (%rdi), %r11
xorq $1, %r11
orq 8(%rdi), %r11
orq 32(%rdi), %r11
orq 40(%rdi), %r11
orq 48(%rdi), %r11
orq 56(%rdi), %r11
orq 64(%rdi), %r11
orq 72(%rdi), %r11
orq 112(%rdi), %r11
orq 120(%rdi), %r11
orq 128(%rdi), %r11
orq 136(%rdi), %r11
orq 144(%rdi), %r11
orq 152(%rdi), %r11
orq 160(%rdi), %r11
orq 168(%rdi), %r11
orq 176(%rdi), %r11
orq 184(%rdi), %r11
orq 192(%rdi), %r11
orq 200(%rdi), %r11
orq 208(%rdi), %r11
orq 216(%rdi), %r11
orq 224(%rdi), %r11
orq 232(%rdi), %r11
orq 240(%rdi), %r11
orq 248(%rdi), %r11
testq %r11, %r11
jne .Lwoof_topic_value
movq 88(%rdi), %rax
cmpq $2147483647, %rax
ja .Lwoof_topic_length
movq 104(%rdi), %rcx
cmpq $16, %rcx
jb .Lwoof_topic_capacity
movq 24(%rdi), %rcx
cmpq $816, %rcx
jb .Lwoof_topic_capacity
movq 80(%rdi), %rsi
movq %rsi, %rdx
addq %rax, %rdx
jb .Lwoof_topic_geometry
movq 96(%rdi), %r10
testq $7, %r10
jne .Lwoof_topic_geometry
movq %r10, %r11
addq $16, %r11
jb .Lwoof_topic_geometry
movq 16(%rdi), %r8
testq $7, %r8
jne .Lwoof_topic_geometry
movq %r8, %r9
addq $816, %r9
jb .Lwoof_topic_geometry
cmpq %rdx, %rsi
je .Lwoof_topic_buffers
cmpq %rdx, %r10
jae .Lwoof_topic_input_scratch
cmpq %r11, %rsi
jb .Lwoof_topic_geometry
.Lwoof_topic_input_scratch:
cmpq %rdx, %r8
jae .Lwoof_topic_buffers
cmpq %r9, %rsi
jb .Lwoof_topic_geometry
.Lwoof_topic_buffers:
cmpq %r9, %r10
jae .Lwoof_topic_initialize
cmpq %r11, %r8
jb .Lwoof_topic_geometry
.Lwoof_topic_initialize:
movq $0, %r9
movq $-1, 800(%r8)
movq $0, 808(%r8)
.Lwoof_topic_main:
cmpq %rdx, %rsi
je .Lwoof_topic_finish
movq $0, %r10
jmp .Lwoof_topic_varint
.Lwoof_topic_varint:
movq $0, %rax
movq $0, %rcx
.Lwoof_topic_varint_loop:
cmpq %rdx, %rsi
je .Lwoof_topic_malformed
movzbq (%rsi), %r11
incq %rsi
cmpq $63, %rcx
jne .Lwoof_topic_varint_byte
cmpq $1, %r11
ja .Lwoof_topic_malformed
.Lwoof_topic_varint_byte:
cmpq $128, %r11
jb .Lwoof_topic_varint_last
subq $128, %r11
shlq %cl, %r11
orq %r11, %rax
addq $7, %rcx
jmp .Lwoof_topic_varint_loop
.Lwoof_topic_varint_last:
shlq %cl, %r11
orq %r11, %rax
testq %r10, %r10
je .Lwoof_topic_tag
cmpq $1, %r10
je .Lwoof_topic_main
jmp .Lwoof_topic_len
.Lwoof_topic_tag:
movq $4294967296, %r11
cmpq %r11, %rax
jae .Lwoof_topic_malformed
cmpq $8, %rax
jb .Lwoof_topic_malformed
movq %rax, %r10
andq $7, %rax
cmpq $0, %rax
je .Lwoof_topic_payload
cmpq $1, %rax
je .Lwoof_topic_fixed64
cmpq $2, %rax
je .Lwoof_topic_varint
cmpq $3, %rax
je .Lwoof_topic_group_start
cmpq $4, %rax
je .Lwoof_topic_group_end
cmpq $5, %rax
jne .Lwoof_topic_malformed
movq $4, %rax
jmp .Lwoof_topic_skip
.Lwoof_topic_fixed64:
movq $8, %rax
jmp .Lwoof_topic_skip
.Lwoof_topic_payload:
movq $1, %r10
jmp .Lwoof_topic_varint
.Lwoof_topic_group_start:
cmpq $100, %r9
jae .Lwoof_topic_resource
shrq $3, %r10
movq %r10, (%r8,%r9,8)
incq %r9
jmp .Lwoof_topic_main
.Lwoof_topic_group_end:
testq %r9, %r9
je .Lwoof_topic_malformed
decq %r9
shrq $3, %r10
movq (%r8,%r9,8), %r11
cmpq %r11, %r10
jne .Lwoof_topic_malformed
jmp .Lwoof_topic_main
.Lwoof_topic_len:
cmpq $2147483647, %rax
ja .Lwoof_topic_malformed
movq %rdx, %r11
subq %rsi, %r11
cmpq %rax, %r11
jb .Lwoof_topic_malformed
cmpq $10, %r10
jne .Lwoof_topic_advance
testq %r9, %r9
jne .Lwoof_topic_advance
movq 80(%rdi), %r10
movq %rsi, %r11
subq %r10, %r11
movq %r11, 800(%r8)
movq %rax, 808(%r8)
.Lwoof_topic_advance:
addq %rax, %rsi
jmp .Lwoof_topic_main
.Lwoof_topic_skip:
movq %rdx, %r11
subq %rsi, %r11
cmpq %rax, %r11
jb .Lwoof_topic_malformed
jmp .Lwoof_topic_advance
.Lwoof_topic_finish:
testq %r9, %r9
jne .Lwoof_topic_malformed
movq 800(%r8), %r10
cmpq $-1, %r10
je .Lwoof_topic_missing
movq 808(%r8), %r11
movq 96(%rdi), %rax
movq %r10, (%rax)
movq %r11, 8(%rax)
movq $0, %rax
jmp .Lwoof_topic_return
.Lwoof_topic_value:
movq $2, %rax
jmp .Lwoof_topic_reject
.Lwoof_topic_length:
movq $1, %rax
jmp .Lwoof_topic_reject
.Lwoof_topic_capacity:
movq $5, %rax
jmp .Lwoof_topic_reject
.Lwoof_topic_geometry:
movq $4, %rax
jmp .Lwoof_topic_reject
.Lwoof_topic_malformed:
movq $6, %rax
jmp .Lwoof_topic_reject
.Lwoof_topic_missing:
movq $7, %rax
jmp .Lwoof_topic_reject
.Lwoof_topic_resource:
movq $8, %rax
jmp .Lwoof_topic_reject
.Lwoof_topic_reject:
movq $0, %r10
movq $0, %r11
.Lwoof_topic_return:
movq %rax, 80(%rdi)
movq %r10, 88(%rdi)
movq %r11, 96(%rdi)
ret
.size nyx_woof_v1_decode_topic_subscription, .-nyx_woof_v1_decode_topic_subscription
.section .note.GNU-stack,"",@progbits
