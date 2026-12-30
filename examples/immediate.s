# SPDX-License-Identifier: Apache-2.0
.text
_start:
    li x7, 0
    li x7, 0x7fffffff
    li x7, -0x80000000
    li x7, 0x8000000000000000
    li x7, 0x8000000000000800
    li x7, 0x76543210800ff800
    li x7, -0x123456789abcd
    li x7, 0x10000000000000001
    la c8, _start
    la c9, . + 2048
    ret
