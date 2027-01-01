.text
.globl nyx_woof_v1_decode_object_pieces
.type nyx_woof_v1_decode_object_pieces, @function
nyx_woof_v1_decode_object_pieces:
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
jne .Lwoof_objects_decode_value
movq 88(%rdi), %rax
cmpq $2147483647, %rax
ja .Lwoof_objects_decode_length
movq 104(%rdi), %rcx
cmpq $48, %rcx
jb .Lwoof_objects_decode_capacity
movq 24(%rdi), %rcx
cmpq $848, %rcx
jb .Lwoof_objects_decode_capacity
movq 80(%rdi), %rsi
movq %rsi, %rdx
addq %rax, %rdx
jb .Lwoof_objects_decode_geometry
movq 96(%rdi), %r10
testq $7, %r10
jne .Lwoof_objects_decode_geometry
movq %r10, %r11
addq $48, %r11
jb .Lwoof_objects_decode_geometry
movq 16(%rdi), %r8
testq $7, %r8
jne .Lwoof_objects_decode_geometry
movq %r8, %r9
addq $848, %r9
jb .Lwoof_objects_decode_geometry
cmpq %rdx, %rsi
je .Lwoof_objects_decode_buffers
cmpq %rdx, %r10
jae .Lwoof_objects_decode_input_scratch
cmpq %r11, %rsi
jb .Lwoof_objects_decode_geometry
.Lwoof_objects_decode_input_scratch:
cmpq %rdx, %r8
jae .Lwoof_objects_decode_buffers
cmpq %r9, %rsi
jb .Lwoof_objects_decode_geometry
.Lwoof_objects_decode_buffers:
cmpq %r9, %r10
jae .Lwoof_objects_decode_initialize
cmpq %r11, %r8
jb .Lwoof_objects_decode_geometry
.Lwoof_objects_decode_initialize:
movq $0, %r9
movq $-1, 800(%r8)
movq $0, 808(%r8)
movq $-1, 816(%r8)
movq $0, 824(%r8)
movq $-1, 832(%r8)
movq $0, 840(%r8)
.Lwoof_objects_decode_main:
cmpq %rdx, %rsi
je .Lwoof_objects_decode_finish
movq $0, %r10
jmp .Lwoof_objects_decode_varint
.Lwoof_objects_decode_varint:
movq $0, %rax
movq $0, %rcx
.Lwoof_objects_decode_varint_loop:
cmpq %rdx, %rsi
je .Lwoof_objects_decode_malformed
movzbq (%rsi), %r11
incq %rsi
cmpq $63, %rcx
jne .Lwoof_objects_decode_varint_byte
cmpq $1, %r11
ja .Lwoof_objects_decode_malformed
.Lwoof_objects_decode_varint_byte:
cmpq $128, %r11
jb .Lwoof_objects_decode_varint_last
subq $128, %r11
shlq %cl, %r11
orq %r11, %rax
addq $7, %rcx
jmp .Lwoof_objects_decode_varint_loop
.Lwoof_objects_decode_varint_last:
shlq %cl, %r11
orq %r11, %rax
testq %r10, %r10
je .Lwoof_objects_decode_tag
cmpq $1, %r10
je .Lwoof_objects_decode_main
jmp .Lwoof_objects_decode_len
.Lwoof_objects_decode_tag:
movq $4294967296, %r11
cmpq %r11, %rax
jae .Lwoof_objects_decode_malformed
cmpq $8, %rax
jb .Lwoof_objects_decode_malformed
movq %rax, %r10
andq $7, %rax
cmpq $0, %rax
je .Lwoof_objects_decode_payload
cmpq $1, %rax
je .Lwoof_objects_decode_fixed64
cmpq $2, %rax
je .Lwoof_objects_decode_varint
cmpq $3, %rax
je .Lwoof_objects_decode_group_start
cmpq $4, %rax
je .Lwoof_objects_decode_group_end
cmpq $5, %rax
jne .Lwoof_objects_decode_malformed
movq $4, %rax
jmp .Lwoof_objects_decode_skip
.Lwoof_objects_decode_fixed64:
movq $8, %rax
jmp .Lwoof_objects_decode_skip
.Lwoof_objects_decode_payload:
movq $1, %r10
jmp .Lwoof_objects_decode_varint
.Lwoof_objects_decode_group_start:
cmpq $100, %r9
jae .Lwoof_objects_decode_resource
shrq $3, %r10
movq %r10, (%r8,%r9,8)
incq %r9
jmp .Lwoof_objects_decode_main
.Lwoof_objects_decode_group_end:
testq %r9, %r9
je .Lwoof_objects_decode_malformed
decq %r9
shrq $3, %r10
movq (%r8,%r9,8), %r11
cmpq %r11, %r10
jne .Lwoof_objects_decode_malformed
jmp .Lwoof_objects_decode_main
.Lwoof_objects_decode_len:
cmpq $2147483647, %rax
ja .Lwoof_objects_decode_malformed
movq %rdx, %r11
subq %rsi, %r11
cmpq %rax, %r11
jb .Lwoof_objects_decode_malformed
cmpq $18, %r10
jb .Lwoof_objects_decode_advance
cmpq $34, %r10
ja .Lwoof_objects_decode_advance
testq %r9, %r9
jne .Lwoof_objects_decode_advance
subq $18, %r10
shrq $3, %r10
addq %r10, %r10
movq 80(%rdi), %rcx
movq %rsi, %r11
subq %rcx, %r11
movq %r11, 800(%r8,%r10,8)
movq %rax, 808(%r8,%r10,8)
.Lwoof_objects_decode_advance:
addq %rax, %rsi
jmp .Lwoof_objects_decode_main
.Lwoof_objects_decode_skip:
movq %rdx, %r11
subq %rsi, %r11
cmpq %rax, %r11
jb .Lwoof_objects_decode_malformed
jmp .Lwoof_objects_decode_advance
.Lwoof_objects_decode_finish:
testq %r9, %r9
jne .Lwoof_objects_decode_malformed
movq 800(%r8), %r10
cmpq $-1, %r10
je .Lwoof_objects_decode_missing
movq 96(%rdi), %rax
movq 800(%r8), %r11
movq %r11, (%rax)
movq 808(%r8), %r11
movq %r11, 8(%rax)
movq 816(%r8), %r11
movq %r11, 16(%rax)
movq 824(%r8), %r11
movq %r11, 24(%rax)
movq 832(%r8), %r11
movq %r11, 32(%rax)
movq 840(%r8), %r11
movq %r11, 40(%rax)
movq $0, %r10
movq 816(%r8), %r11
cmpq $-1, %r11
je .Lwoof_objects_decode_pieces_presence
orq $1, %r10
.Lwoof_objects_decode_pieces_presence:
movq 832(%r8), %r11
cmpq $-1, %r11
je .Lwoof_objects_decode_success
orq $2, %r10
.Lwoof_objects_decode_success:
movq 88(%rdi), %r11
movq $0, %rax
jmp .Lwoof_objects_decode_return
.Lwoof_objects_decode_value:
movq $2, %rax
jmp .Lwoof_objects_decode_reject
.Lwoof_objects_decode_length:
movq $1, %rax
jmp .Lwoof_objects_decode_reject
.Lwoof_objects_decode_capacity:
movq $5, %rax
jmp .Lwoof_objects_decode_reject
.Lwoof_objects_decode_geometry:
movq $4, %rax
jmp .Lwoof_objects_decode_reject
.Lwoof_objects_decode_malformed:
movq $6, %rax
jmp .Lwoof_objects_decode_reject
.Lwoof_objects_decode_missing:
movq $7, %rax
jmp .Lwoof_objects_decode_reject
.Lwoof_objects_decode_resource:
movq $8, %rax
jmp .Lwoof_objects_decode_reject
.Lwoof_objects_decode_reject:
movq $0, %r10
movq $0, %r11
.Lwoof_objects_decode_return:
movq %rax, 80(%rdi)
movq %r10, 88(%rdi)
movq %r11, 96(%rdi)
ret
.size nyx_woof_v1_decode_object_pieces, .-nyx_woof_v1_decode_object_pieces
.section .note.GNU-stack,"",@progbits
