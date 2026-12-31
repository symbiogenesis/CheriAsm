/* SPDX-License-Identifier: Apache-2.0 */
/* The compiler includes HoldFast's generated C before these exports. */
#include <limits.h>

_Static_assert(CHAR_BIT == 8 && sizeof(unsigned long) == 8 && sizeof(int) == 4,
               "expected 64-bit unsigned long and 32-bit int");

unsigned long encode_slot(unsigned char *fields, unsigned long length, unsigned long word,
                          unsigned long span, unsigned long alignment, int is_signed,
                          int negative, unsigned long magnitude)
{
    if (!fields) {
        return ULONG_MAX;
    }
    struct holdfast_span_byte geometry = {0UL, 0UL, length, 1, 1, 0};
    return Pack(fields, &geometry, word, span, alignment, is_signed, negative, magnitude);
}

unsigned long scan_group(unsigned char *bytes, unsigned long length,
                         unsigned long start, int comments)
{
    if (!bytes || start > length || length > 0x7FFFFFFFFFFFFFFFUL) {
        return ULONG_MAX;
    }
    struct holdfast_span_byte data = {0UL, 0UL, length - start, 1, 1, 0};
    return start + Scan(bytes + start, &data, comments);
}

unsigned long decode_literal(unsigned char *bytes, unsigned long length)
{
    if (!bytes) {
        return ULONG_MAX;
    }
    struct holdfast_span_byte data = {0UL, 0UL, length, 1, 1, 1};
    return DecodeLiteral(bytes, &data);
}
