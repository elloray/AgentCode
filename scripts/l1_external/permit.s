.text
.p2align 2
.globl _l1_permit
_l1_permit:
mov x6, #7
eor x8, x1, x0
eor x9, x3, x2
orr x8, x9, x8
eor x9, x5, x4
eor x10, x7, x6
orr x9, x9, x10
orr x0, x8, x9
cmp x0, #0
csel x0, x4, xzr, eq
ret
