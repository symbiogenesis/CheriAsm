/* SPDX-License-Identifier: Apache-2.0 */

extern unsigned long read_branch(unsigned long word);

/* Supply caller-owned storage to the lowered functions, as the LP64
   adapter does. Independently link the reader to check the result. */
static int branch_round_trip(void)
{
    unsigned char triples[] = {31, 12, 1, 25, 5, 6, 8, 1, 4, 7, 11, 1};
    struct holdfast_span_byte fields = {0, 0, sizeof triples, 1, 1, 0};
    const unsigned long base = 0x00208063ul; /* beq x1, x2, . */
    for (int delta = -4096; delta <= 4094; delta += 2) {
        unsigned long word = Pack(triples, &fields, base, 8192, 2, 1,
                                  delta < 0, delta < 0 ? -delta : delta);
        if (word > 0xfffffffful || (word & 0x01fff07ful) != base ||
            read_branch(word) != ((unsigned long)delta & 8191ul))
            return 0;
    }
    return 1;
}

int main(void)
{
    holdfast_expect("branch-round-trip", branch_round_trip());
    unsigned char triple[] = {25, 5, 6};
    struct holdfast_span_byte fields = {0, 0, sizeof triple, 1, 1, 0};
    holdfast_expect("unaligned", Pack(triple, &fields, 0, 8192, 2, 1, 0, 1) == 4294967296ul);
    fields.length = 2;
    holdfast_expect("short-vector", Pack(triple, &fields, 0, 8192, 2, 1, 0, 2) == 4294967297ul);

    unsigned char line[] = "\"a,#\\n\",b//comment";
    struct holdfast_span_byte text = {0, 0, sizeof line - 1, 1, 1, 1};
    holdfast_expect("comment", Scan(line, &text, 0, 1) == 9);
    holdfast_expect("comma", Scan(line, &text, 0, 0) == 7);
    text.length = 7;
    holdfast_expect("decoded", DecodeLiteral(line, &text) == 4 && line[0] == 'a' &&
        line[1] == ',' && line[2] == '#' && line[3] == '\n' && line[7] == ',');

    unsigned char scratch[4];
    struct holdfast_span_byte literal = {0, 0, sizeof scratch, 1, 1, 1};
    int ok = 1;
    for (unsigned int code = 0; code <= 255; ++code)
        ok &= CheckEscapedByte(scratch, &literal, code);
    holdfast_expect("escaped-bytes", ok);

    /* Two states accept runs of 'a' and the standalone '+'. */
    enum { row = 132, size = 17 * row };
    unsigned char storage[size + 3] = {
        [1 + 'a'] = 1, [row] = 1, [row + 1 + 'a'] = 1,
        [1 + '+'] = 2, [2 * row] = 2,
        [size] = 'a', [size + 1] = 'a', [size + 2] = '+',
    };
    struct holdfast_span_byte table = {0, 0, size, 1, 1, 0};
    struct holdfast_span_byte input = {size, size, 3, 1, 1, 1};
    holdfast_expect("tokenized", Tokenize(storage, &table, &input) == 3 &&
        storage[size] == 1 && storage[size + 1] == 0 && storage[size + 2] == 2);

    /* Enter row 16 at a quote. All legal codes complete a character. */
    storage[1 + 39] = 16;
    for (int i = 1; i < row; ++i)
        storage[16 * row + i] = 4;
    storage[4 * row] = 4;
    input.length = 2;
    ok = 1;
    for (unsigned int code = 0; code <= 255; ++code)
        ok &= CheckTokenByte(storage, &table, &input, code);
    holdfast_expect("token-classes", ok);
    storage[size] = 39;
    storage[size + 1] = 130;
    storage[4 * row] = 8;
    holdfast_expect("bad-tag", Tokenize(storage, &table, &input) == ~0ul);
    storage[4 * row] = 4;
    storage[size - 1] = 17;
    holdfast_expect("bad-state", Tokenize(storage, &table, &input) == ~0ul);
    return 0;
}
