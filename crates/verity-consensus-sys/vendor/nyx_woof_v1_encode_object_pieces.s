.text
.globl nyx_woof_v1_encode_object_pieces
.type nyx_woof_v1_encode_object_pieces, @function
nyx_woof_v1_encode_object_pieces:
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
jne .Lwoof_objects_encode_value
movq 128(%rdi), %rax
cmpq $3, %rax
ja .Lwoof_objects_encode_value
movq $0, %r8
.Lwoof_objects_encode_size_object:
movq 88(%rdi), %rsi
movq $0, %r10
jmp .Lwoof_objects_encode_count_start
.Lwoof_objects_encode_size_metadata:
movq 128(%rdi), %r11
testq $1, %r11
je .Lwoof_objects_encode_size_pieces
movq 104(%rdi), %rsi
movq $1, %r10
jmp .Lwoof_objects_encode_count_start
.Lwoof_objects_encode_size_pieces:
movq 128(%rdi), %r11
testq $2, %r11
je .Lwoof_objects_encode_capacity_check
movq 120(%rdi), %rsi
movq $2, %r10
jmp .Lwoof_objects_encode_count_start
.Lwoof_objects_encode_count_start:
cmpq $2147483641, %rsi
ja .Lwoof_objects_encode_length
addq %rsi, %r8
addq $2, %r8
movq %rsi, %r9
.Lwoof_objects_encode_count:
cmpq $128, %r9
jb .Lwoof_objects_encode_count_done
shrq $7, %r9
incq %r8
jmp .Lwoof_objects_encode_count
.Lwoof_objects_encode_count_done:
testq %r10, %r10
je .Lwoof_objects_encode_size_metadata
cmpq $1, %r10
je .Lwoof_objects_encode_size_pieces
jmp .Lwoof_objects_encode_capacity_check
.Lwoof_objects_encode_capacity_check:
cmpq $2147483647, %r8
ja .Lwoof_objects_encode_length
movq 144(%rdi), %rcx
cmpq %r8, %rcx
jb .Lwoof_objects_encode_capacity
movq 136(%rdi), %rdx
movq %rdx, %r11
addq %r8, %r11
jb .Lwoof_objects_encode_geometry
.Lwoof_objects_encode_geometry_object:
movq 80(%rdi), %r9
movq 88(%rdi), %rsi
movq $0, %r8
jmp .Lwoof_objects_encode_geometry_input
.Lwoof_objects_encode_geometry_metadata:
movq 128(%rdi), %rax
testq $1, %rax
je .Lwoof_objects_encode_geometry_pieces
movq 96(%rdi), %r9
movq 104(%rdi), %rsi
movq $1, %r8
jmp .Lwoof_objects_encode_geometry_input
.Lwoof_objects_encode_geometry_pieces:
movq 128(%rdi), %rax
testq $2, %rax
je .Lwoof_objects_encode_write_object
movq 112(%rdi), %r9
movq 120(%rdi), %rsi
movq $2, %r8
jmp .Lwoof_objects_encode_geometry_input
.Lwoof_objects_encode_geometry_input:
movq %r9, %r10
addq %rsi, %r10
jb .Lwoof_objects_encode_geometry
testq %rsi, %rsi
je .Lwoof_objects_encode_geometry_next
cmpq %r10, %rdx
jae .Lwoof_objects_encode_geometry_next
cmpq %r11, %r9
jb .Lwoof_objects_encode_geometry
.Lwoof_objects_encode_geometry_next:
testq %r8, %r8
je .Lwoof_objects_encode_geometry_metadata
cmpq $1, %r8
je .Lwoof_objects_encode_geometry_pieces
jmp .Lwoof_objects_encode_write_object
.Lwoof_objects_encode_write_object:
movq 80(%rdi), %r9
movq 88(%rdi), %rsi
movq $0, %r8
movq $18, %r10
jmp .Lwoof_objects_encode_write
.Lwoof_objects_encode_write_metadata:
movq 128(%rdi), %rax
testq $1, %rax
je .Lwoof_objects_encode_write_pieces
movq 96(%rdi), %r9
movq 104(%rdi), %rsi
movq $1, %r8
movq $26, %r10
jmp .Lwoof_objects_encode_write
.Lwoof_objects_encode_write_pieces:
movq 128(%rdi), %rax
testq $2, %rax
je .Lwoof_objects_encode_success
movq 112(%rdi), %r9
movq 120(%rdi), %rsi
movq $2, %r8
movq $34, %r10
jmp .Lwoof_objects_encode_write
.Lwoof_objects_encode_write:
movb %r10b, (%rdx)
incq %rdx
movq %rsi, %rax
.Lwoof_objects_encode_varint:
movq %rax, %r10
andq $127, %r10
shrq $7, %rax
testq %rax, %rax
je .Lwoof_objects_encode_last
orq $128, %r10
movb %r10b, (%rdx)
incq %rdx
jmp .Lwoof_objects_encode_varint
.Lwoof_objects_encode_last:
movb %r10b, (%rdx)
incq %rdx
.Lwoof_objects_encode_copy:
jmp .Lwoof_objects_encode_bulk
.Lwoof_objects_encode_byte:
movzbq (%r9), %r10
movb %r10b, (%rdx)
incq %r9
incq %rdx
decq %rsi
jmp .Lwoof_objects_encode_copy
.Lwoof_objects_encode_field_done:
testq %r8, %r8
je .Lwoof_objects_encode_write_metadata
cmpq $1, %r8
je .Lwoof_objects_encode_write_pieces
jmp .Lwoof_objects_encode_success
.Lwoof_objects_encode_success:
movq $0, %rax
movq %rdx, %rcx
movq 136(%rdi), %r11
subq %r11, %rcx
movq 128(%rdi), %r8
jmp .Lwoof_objects_encode_return
.Lwoof_objects_encode_value:
movq $2, %rax
jmp .Lwoof_objects_encode_reject
.Lwoof_objects_encode_length:
movq $1, %rax
jmp .Lwoof_objects_encode_reject
.Lwoof_objects_encode_capacity:
movq $5, %rax
jmp .Lwoof_objects_encode_reject
.Lwoof_objects_encode_geometry:
movq $4, %rax
jmp .Lwoof_objects_encode_reject
.Lwoof_objects_encode_reject:
movq $0, %rcx
movq $0, %r8
.Lwoof_objects_encode_return:
movq %rax, 80(%rdi)
movq %rcx, 88(%rdi)
movq %r8, 96(%rdi)
ret
.Lwoof_objects_encode_bulk:
cmpq $128, %rsi
jb .Lwoof_objects_encode_short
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
jmp .Lwoof_objects_encode_copy
.Lwoof_objects_encode_short:
cmpq $16, %rsi
jb .Lwoof_objects_encode_tail
movdqu (%r9), %xmm0
movdqu %xmm0, (%rdx)
addq $16, %r9
addq $16, %rdx
subq $16, %rsi
jmp .Lwoof_objects_encode_copy
.Lwoof_objects_encode_tail:
testq %rsi, %rsi
je .Lwoof_objects_encode_field_done
jmp .Lwoof_objects_encode_byte
.size nyx_woof_v1_encode_object_pieces, .-nyx_woof_v1_encode_object_pieces
.section .note.GNU-stack,"",@progbits
