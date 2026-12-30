# SPDX-License-Identifier: Apache-2.0
.text
_start:
    addi x14, x0, -2048
    cincoffset c11, c11, x14
    beq x5, x7, _start
    cjal c1, done
    .align 4
done:
    ret
.data
    .asciz "CheriAsm"
