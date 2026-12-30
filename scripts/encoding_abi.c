/* SPDX-License-Identifier: Apache-2.0 */
/* The compiler includes HoldFast's generated C before these exports. */
#include <limits.h>

_Static_assert(CHAR_BIT == 8 && sizeof(unsigned long) == 8 && sizeof(int) == 4,
               "expected 64-bit unsigned long and 32-bit int");

unsigned long encode_fit(unsigned long span, unsigned long alignment,
                         int is_signed, int negative, unsigned long magnitude)
{
    return Fit(span, alignment, is_signed, negative, magnitude);
}

unsigned long encode_insert(unsigned long word, unsigned long value, unsigned long source,
                            unsigned long radix, unsigned long destination)
{
    return Insert(word, value, source, radix, destination);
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
