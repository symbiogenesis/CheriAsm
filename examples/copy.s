# SPDX-License-Identifier: Apache-2.0
.text
_start:
    la ct0, message
    lbu a0, 0(ct0)
    ret
.data
message:
    .asciz "CheriAsm"
