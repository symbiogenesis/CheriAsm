# SPDX-License-Identifier: Apache-2.0
"""Bounded qualification for the three CheriAsm packing paths."""

import hashlib
import json
import platform
import struct
import sys
from collections.abc import Callable, Iterator
from dataclasses import replace
from functools import cache
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
from types import ModuleType
from unittest.mock import patch

from cheriasm import _encoding, asm, dialect, image
from scripts import check_holdfast as hf
from scripts import generate_holdfast as generate

# Updating a table requires reviewing its changed rows and guard conventions.
TABLES = {
    "FreeHold": "1ee4e6d6bd072110987cfb65ad5f39b5a619a1f0c7866cf2aa84f54375387c04",
    "HoldFast": "21f4193822901bfa90a6e95e0946e7326ca107ed910dbdf2a811b77ed3824570",
}
PC = 0x8000_18E0

# Frozen before migration with CheriAsm a7f56bf21582e847b714aa0778b107a7f7bd40a9.
PLAN_DIGEST = "a359b551b00987bb8a6fde12ab302995e909710fc8a27997ad2e8eadbe316c8e"
ELF_DIGESTS = {
    "copy.s": "79a0d055b62e27aafe1835423be452c2ec968eafafa7cec57ba3b083c995fc59",
    "packing.s": "fdb53c35a10d85d23aaa847d44de8de618c916bd1873bcb70d630207938bf6c5",
    "immediate.s": "ce969d1911039214a61f5e878f9b63e20a7219580bd160c4cc81fa86e4f330d8",
}


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# Frozen before the ELF migration with CheriAsm 35fc5ab5a83227835b190a42025d93deef872ec7.
READER_DIGEST = "2e162cd51042051960540467990364474ea71f7dc182ac9b93deb54ec386243c"


# Frozen on CheriAsm 53686483c3a77c04cb54fd34e4c65c72003443d1.
LAYOUT_DIGEST = "d9fc82876fd4b4409b95c39956dc0f09301f08b94f1aad149cca3e7d9c59d47d"
SCANNER_DIGEST = "9d87336a047981c9b2436dc338045e756d4e208edbe1e833de063010cd52f5da"


# Frozen before migrating registers and operands at 5427338b131c40f69b217bd289992c40daf3404b.
REGISTER_DIGEST = "e90888b17ddf80c38cbb473ed60d467b0a24aed03d881db1b4448e8846b917a5"
OPERAND_DIGEST = "f4728f09ae411284e7a75c8548e9afc2a0734df3a03cb770739ff5e033a9a4e0"


def _check_registers(call: Callable[..., int] | None = None) -> dict[str, int | str]:
    banks = {
        "IntegerRegister": dialect.REGISTERS,
        "VectorRegister": dialect.VREGISTERS,
        "ControlRegister": dialect.CSRS,
        "SpecialRegister": dialect.SCRS,
    }
    names = [dialect.ABI_NAMES, *(list(bank.items()) for bank in banks.values())]
    if _digest(json.dumps(names).encode()) != REGISTER_DIGEST:
        raise ValueError("register tables changed")
    if call is not None:
        for symbol, bank in banks.items():
            for index, (key, value) in enumerate(bank.items()):
                spelling, number = divmod(call(symbol, index), 4096)
                if spelling != int.from_bytes(key.encode("ascii"), "big") or number != value:
                    raise ValueError(f"register evaluator mismatch for {key}")
            if call(symbol, len(bank)) or call(symbol, 1 << 128):
                raise ValueError(f"missing end marker for {symbol}")
    return {"names": sum(map(len, banks.values())), "sha256": REGISTER_DIGEST}


def _operand_cases() -> Iterator[tuple[tuple[str, ...], list[str]]]:
    """Include all named registers, case folding, masks, offsets, and error precedence."""
    common = ["", ".", "0", "123", "bad", " x20 ", "V0", "V0.T", "MSTATUS", "foo(unknown)"]
    for kind, names in (
        ("reg", dialect.REGISTERS),
        ("vreg", dialect.VREGISTERS),
        ("csr", dialect.CSRS),
        ("scr", dialect.SCRS),
    ):
        for name in names:
            yield (kind,), [name]
            yield (kind,), [name.upper()]
    for kind in dialect.KINDS:
        for text in common:
            yield (kind,), [text]
    for args in (list[str](), ["x5"], ["x5", ""], ["x5", "v0.t"], ["x5", "v0.t", "v0"]):
        for kinds in ((), ("reg",), ("reg", "vm"), ("vm", "reg"), ("reg", "v0")):
            yield kinds, args
    for kind, base, offset in product(
        ("mem", "mem0", "index"), ("cfp", "unknown"), ("", "0", "-7", "4 + .", "unknown")
    ):
        yield (kind,), [f"{offset} ({base})"]
        yield (kind,), [f"{base}[cx31{(' << ' + offset) if offset else ''}]"]
        yield (kind,), [f"{base}[unknown << {offset}]"]


def _check_operands() -> dict[str, int | str]:
    digest = hashlib.sha256()
    accepted = refused = 0
    unit = asm.Assembler("", "operand.s", isa=dialect.Dialect({}))
    unit.strict = True
    for kinds, args in _operand_cases():
        unit.isa.table["test"] = dialect.Row("T", "test", 0, 0, "", kinds, (), ())
        item = asm.AssemblyItem("insn", 9, ".text", text="test", args=args)
        try:
            result = str(unit._operands("test", item, PC))
            accepted += 1
        except dialect.AsmError as error:
            result = str(error)
            refused += 1
        digest.update(json.dumps((kinds, args, result)).encode() + b"\n")
    if digest.hexdigest() != OPERAND_DIGEST:
        raise ValueError(f"operand result changed: {digest.hexdigest()}")
    return {"accepted": accepted, "refused": refused, "sha256": digest.hexdigest()}


# Frozen on CheriAsm f84660a1bfaff7b4c289959ff39c5eac8afe8159.
DIRECTIVE_DIGEST = "9313d9b50581af606fc64a4a8078120e8e35798ee94ea1be391d26f1c3239c21"


def _check_directives() -> dict[str, int | str]:
    """Freeze section switches, symbol effects, item payloads and first diagnostics."""
    names = (*asm._DIRECTIVES, ".other")
    fields = ("", ".data", ".text, flags", ".unknown", "x", "x, y", "x, 1", "x, .")
    fields += ("1", ".", "1, 2, 3", '"π"', '"x", "y"', '"x", 1', "x, y, z", "x, 1, z")
    digest = hashlib.sha256()
    accepted = refused = 0
    for name, args in product(names, fields):
        try:
            unit = asm.Assembler(f"{name} {args}", isa=dialect.Dialect({}))
            result = repr(
                (unit.section, sorted(unit.global_symbols), unit.constant_lines, unit.items)
            )
            accepted += 1
        except dialect.AsmError as exc:
            result = str(exc)
            refused += 1
        digest.update(result.encode() + b"\n")
    if digest.hexdigest() != DIRECTIVE_DIGEST:
        raise ValueError(f"directive result changed: {digest.hexdigest()}")
    return {"accepted": accepted, "refused": refused, "sha256": digest.hexdigest()}


def _check_layout() -> dict[str, int | str]:
    """Compare complete placements and diagnostics without allocating any section bytes."""
    digest = hashlib.sha256()
    accepted = refused = 0
    isa = dialect.Dialect({})
    bound = 1 << 64
    values = [
        -5,
        -1,
        0,
        1,
        2,
        3,
        4,
        5,
        6,
        16,
        31,
        32,
        62,
        63,
        64,
        65,
        sys.maxsize - 1,
        sys.maxsize,
        sys.maxsize + 1,
        bound - 1,
        bound,
        1 << 128,
    ]
    for base, limit, directive, value in product(
        (0, 3, 32, bound - 3, bound - 1),
        (None, 1, 31, 32, bound, 1 << 100),
        (".space", ".zero", ".align", ".p2align", ".balign"),
        values,
    ):
        source = f".data\n.byte 0\n.text\n{directive} {value}\nend:\n.data\n.balign 3"
        unit = asm.Assembler(source, isa=isa, text_base=base, data_base=0, section_limit=limit)
        try:
            ends = unit._layout()
            result = (ends, unit.symbols, [(item.address, item.size) for item in unit.items])
            accepted += 1
        except dialect.AsmError as exc:
            result = str(exc)
            refused += 1
        digest.update(json.dumps(result, separators=(",", ":")).encode() + b"\n")
    if digest.hexdigest() != LAYOUT_DIGEST:
        raise ValueError(f"layout result changed: {digest.hexdigest()}")
    return {"accepted": accepted, "refused": refused, "sha256": digest.hexdigest()}


def _scan_inputs() -> Iterator[str]:
    for length in range(5):
        yield from map("".join, product("x,#/()'\"\\ ", repeat=length))
    yield from (
        "a, (b,(c,d)), e, f",
        "λ, '雪', \"π#//\", x // '",
        "'\\'', \"\\\\\", # '",
        "x \x00 // '",
        "(((a, b), (c, d)))",
        "(" * 256 + "'//', y" + ")" * 256 + ", x",
        '"x\\' + "λ" * 1024 + '", a',
        "a, b, 'x\\",
    )


# Frozen from the quoted-string decoder at 0737610bd6263d295eadbb7c746c013e5c64ef2e.
LITERAL_DIGEST = "857425996b34139e34a732caeb2d7678dc5376a9fb718892c81156c3e3f67b65"


def _literals() -> Iterator[str]:
    """Mix escapes with delimiters, UTF-8, NUL and malformed closing quotes."""
    for n in range(5):
        for codes in product(("a", "\\", '"', "\n", "\0", "\u96ea", "n", "0"), repeat=n):
            yield '"' + "".join(codes) + '"'
    for code in (*range(128), 0xFF, 0x3B1, 0x1F331, 0x10FFFF, 0xD800, 0xDFFF):
        yield '"\\' + chr(code) + '"'
    yield from ("", '"', "a", '"foo', 'foo"', '"a" "b"', '"\\n' + "\\" * 4096 + '"')


def _check_literals(isa: dialect.Dialect | None = None) -> dict[str, int | str]:
    digest = hashlib.sha256()
    accepted = refused = 0
    unit = asm.Assembler("", isa=isa or dialect.Dialect({}))
    for text in _literals():
        try:
            result = ("ok", asm._string(text, 7, unit).hex())
            accepted += 1
        except (dialect.AsmError, UnicodeEncodeError) as error:
            result = ("error", str(error))
            refused += 1
        digest.update(json.dumps(result, separators=(",", ":")).encode() + b"\n")
    if digest.hexdigest() != LITERAL_DIGEST:
        raise ValueError(f"quoted string result changed: {digest.hexdigest()}")
    return {"accepted": accepted, "refused": refused, "sha256": digest.hexdigest()}


def _check_scanner(scan: dialect.Scanner | None = None) -> dict[str, int | str]:
    """Record split fields, comment-free prefixes and errors including diagnostic priority."""
    digest = hashlib.sha256()
    accepted = refused = 0
    for text in _scan_inputs():
        for parse in (asm.without_comment, asm.split_operands):
            try:
                record = ("ok", parse(text, scan=scan))
                accepted += 1
            except ValueError as exc:
                record = ("error", str(exc))
                refused += 1
            digest.update(json.dumps(record, separators=(",", ":")).encode() + b"\n")
    if digest.hexdigest() != SCANNER_DIGEST:
        raise ValueError(f"scanner result changed: {digest.hexdigest()}")
    return {"accepted": accepted, "refused": refused, "sha256": digest.hexdigest()}


# Frozen on CheriAsm 8755a07a444cf47ff80516cb4fa3cf097083acf9.
EXPRESSION_DIGEST = "428b46f0bb1edf667c69a1d5485b840ac40cc805dd0575ed860795431456cde3"


def _expressions() -> Iterator[str]:
    """Exercise every operator pair, all signed quadrants and first-error order."""
    operators = ("|", "^", "&", "<<", ">>", "+", "-", "*", "/", "%")
    for first, second in product(operators, repeat=2):
        yield f"13 {first} 3 {second} 2"
        yield f"(13 {first} 3) {second} 2"
        yield f"13 {first} (3 {second} 2)"
    for left, op, right in product(range(-8, 9), operators, range(-5, 6)):
        yield f"{left} {op} {right}"
    for length in range(4):
        for tokens in product(("1", "+", "-", "~", "/", "(", ")", "unknown"), repeat=length):
            yield " ".join(tokens)
    for count in (0, 1, 63, 64, 127, 128, 129, 255):
        for op in ("<<", ">>"):
            yield f"-1 {op} {count}"
            yield f"0 {op} {count}"
        for offset in (-1, 0, 1):
            value = (1 << count) + offset
            yield str(value)
            yield f"~{value}"
            yield f"~~{value}"
            yield f"~({value})"
            yield f"-{value} * -{value}"
            yield f"-{value} / 7"
            yield f"{value} % -7"
    yield from (
        ".",
        "known",
        "known + . * 2",
        "1 / unknown + 3",
        "1 % 0 - 4",
        "'雪' + '\\n' + ٠٢",
        "0b1_1 + 0x_ff + 004",
        "0x_",
        "1__2",
        "2 >> -1",
        "1 / 0 2",
        "1 / 0 ?",
        "1 << 129 + 1",
        "1 << 128 - 1",
        "1 << 127 << 1 >> 1",
        "1 << 127 * 2",
        "0 << -129",
        "-1 >> (1 << 100)",
        "1" + " + 2" * 512,
        "3 * (" * 120 + "4" + ")" * 120,
        "-" * 2000 + "1",
        "(" * 1100 + "1" + ")" * 1100,
    )


# Frozen before replacing the expression regex at 2996a86ee3d07fa1f472005aa9a9b279db58392e.
LEXER_DIGEST = "24dd86ff25afb2f264f8ec1dd58aa63e51d0c3d20fbe3f31085d94fbd7e43cc4"


def _lexer_inputs() -> Iterator[str]:
    for length in range(4):
        yield from map("".join, product("0x1bA_.$+'\\\n<>? \u0660\u3000", repeat=length))
    for code in (*range(128), 0xA0, 0xB2, 0x3BB, 0x660, 0x2028, 0xD800, 0x1F331):
        for pattern in ("{}", "0x{}", "0b{}", "A{}", "2{}", "'{}'", "'\\{}'"):
            yield pattern.format(chr(code))
    yield from _expressions()
    yield from ("0x" + "F" * 16384, "X" * 4096 + " + 1", "1" * 256, "0xF" * 1024)


def _check_lexer(lex: dialect.Lexer = asm._lex) -> dict[str, int | str]:
    """Check token tags, exact spellings and the suffix named by every refusal."""
    digest = hashlib.sha256()
    accepted = refused = 0
    for text in _lexer_inputs():
        try:
            record = ("ok", lex(text))
            accepted += 1
        except ValueError as exc:
            record = ("error", str(exc))
            refused += 1
        digest.update(json.dumps(record, separators=(",", ":")).encode() + b"\n")
    if digest.hexdigest() != LEXER_DIGEST:
        raise ValueError(f"lexer result changed: {digest.hexdigest()}")
    return {"accepted": accepted, "refused": refused, "sha256": digest.hexdigest()}


def _check_expressions(isa: dialect.Dialect | None = None) -> dict[str, int | str]:
    digest = hashlib.sha256()
    accepted = refused = 0
    item = asm.AssemblyItem("data", 7, ".data")
    for strict, limit in product((False, True), (None, 16)):
        unit = asm.Assembler(
            "", isa=isa or dialect.Dialect({}), externals={"known": -23}, section_limit=limit
        )
        unit.strict = strict
        for text in _expressions():
            try:
                result = ("ok", unit._eval(text, item, 37))
                accepted += 1
            except dialect.AsmError as exc:
                result = ("error", str(exc))
                refused += 1
            digest.update(json.dumps(result, separators=(",", ":")).encode() + b"\n")
    if digest.hexdigest() != EXPRESSION_DIGEST:
        raise ValueError(f"expression result changed: {digest.hexdigest()}")
    return {"accepted": accepted, "refused": refused, "sha256": digest.hexdigest()}


# Captured with the bit-mask validator in 0f7d61b92bc315ad27abfb22edad18fac5e30b38.
FIELD_DIGEST = "e63a5f56343e1d237efd6214cf0da374d6aa1ab8e5ab3817cfb3bfb06712f32e"


def _fields() -> Iterator[tuple[int, int, int, tuple[dialect._Piece, ...]]]:
    """Vary every field width and alignment, both overlap axes and index limits."""
    full = (1 << 32) - 1
    for width in range(1, 33):
        for low in range(width):
            bits = width - low
            for start in sorted({0, 32 - bits}):
                mask = full ^ (((1 << bits) - 1) << start)
                run = (start + bits - 1, start, width - 1, low)
                one = (start, start, low, low)
                yield width, 1 << low, mask, (run,)
                yield width, 1 << low, mask | (1 << start), (run,)
                yield width, 1 << low, mask, (run, one)
                if bits > 1:
                    rest = (start + bits - 1, start + 1, width - 1, low + 1)
                    yield width, 1 << low, mask, (rest, one)
                    yield width, 1 << low, mask, (rest,)
                    yield width, 1 << low, mask, (rest, (start, start, low + 1, low + 1))
                    yield width, 1 << low, mask, (rest, (start + 1, start + 1, low, low))
    for width, align in product(
        (-1, 0, 1, 3, 31, 32, 33, 64), (-1, 0, 1, 2, 3, 4, 6, 1 << 31, 1 << 32)
    ):
        yield width, align, full, ()
    for hi, lo, top, bottom in product((-1, 0, 1, 2, 31, 32), repeat=4):
        yield 3, 2, full - 3, ((hi, lo, top, bottom),)
    yield 1, 1, 0, ((0, 0, 0, 0),)


def _check_fields() -> dict[str, int | str]:
    digest = hashlib.sha256()
    accepted = refused = 0
    for width, align, mask, pieces in _fields():
        slot = dialect.Slot("imm", "x", width, False, align, pieces)
        row = dialect.Row("X", "test", 0, mask, "", ("imm",), (slot,), ())
        try:
            dialect._validate(row)
            result = "accepted"
            accepted += 1
        except ValueError as exc:
            result = str(exc)
            refused += 1
        digest.update(result.encode() + b"\n")
    if digest.hexdigest() != FIELD_DIGEST:
        raise ValueError(f"field validation changed: {digest.hexdigest()}")
    return {"accepted": accepted, "refused": refused, "sha256": digest.hexdigest()}


# Frozen on 4e35d6a7654195c275b2127ba7c211089feb74e3 before moving
# PC-relative operands and signed guard matching into HoldFast.
GUARD_DIGEST = "e5de57ddafa3d209abb18ec621b1e49237e297bda1583ff957328c32795d0516"


def _check_guards() -> dict[str, int | str]:
    """Compare guard ordering, encoded values, and reverse matching at every 4-bit word."""
    digest = hashlib.sha256()
    accepted = refused = matched = 0
    choices = (
        (-2,),
        (0,),
        (12, 24),
        (0, -2, 2),
        (-8, 4, 2, -2, -8, 14),
        (1 << 80, -1 << 80, 0),
        (-16, 16, 32),
    )
    for signed, align, kind, values in product((False, True), (1, 2, 4), ("in", "ne"), choices):
        bottom = align.bit_length() - 1
        slot = dialect.Slot("sym", "target", 4, signed, align, ((3 - bottom, 0, 3, bottom),))
        rule = dialect.Require(kind, "target", values, "test")
        row = dialect.Row("B", "test", 0, (1 << 32) - (16 // align), "", ("sym",), (slot,), (rule,))
        dialect._validate(row)
        isa = dialect.Dialect({"b": row})
        for word in range(16):
            allowed = dialect.matches_encoding(row, word)
            matched += allowed
            digest.update(bytes([allowed]))
        for pc, delta in product(
            (-1 << 100, -5, 0, 3, 1 << 100), (*range(-17, 18), 1 << 80, -1 << 80)
        ):
            try:
                word = isa.encode("b", [pc + delta], pc)
                if not dialect.matches_encoding(row, word):
                    raise ValueError("encoded word violates its guard")
                result = str(word)
                accepted += 1
            except dialect.AsmError as exc:
                result = exc.detail
                refused += 1
            digest.update(result.encode() + b"\n")
    if digest.hexdigest() != GUARD_DIGEST:
        raise ValueError(f"guard validation changed: {digest.hexdigest()}")
    return {
        "accepted": accepted,
        "refused": refused,
        "matched": matched,
        "sha256": digest.hexdigest(),
    }


EXPRESSION_THEOREMS = (
    "precedence_spec",
    "decode_spec",
    "signed_spec",
    "sum_spec",
    "prefix_spec",
    "division_spec",
    "displacement_spec",
    "read_spec",
    "permit_spec",
)
OPERAND_THEOREMS = (
    "arity_spec",
    "shape_spec",
    "composite_spec",
    "mask_spec",
    "register_spec",
    "address_spec",
)
DIRECTIVE_THEOREMS = ("section_spec", "symbol_spec", "data_spec", "placement_spec", "spelling_spec")
LAYOUT_THEOREMS = ("advance_spec", "padding_spec", "padding_minimal")


def _compare_assembly(
    call: Callable[..., int],
    run: Callable[[], dict[str, int | str]],
    expected: set[str],
    target: ModuleType = asm,
) -> dict[str, int | str]:
    """Compare each distinct assembly transition with its HoldFast evaluation."""
    seen: set[str] = set()

    @cache
    def check(name: str, *args: int) -> int:
        generated = getattr(_encoding, name)(*args)
        evaluated = call(name, *args)
        if type(generated) is not int or type(evaluated) is not int or generated != evaluated:
            raise RuntimeError(f"assembly evaluator mismatch for {name}{args}")
        seen.add(name)
        return generated

    class Compared:
        def __getattr__(self, name: str) -> Callable[..., int]:
            return lambda *args: check(name, *args)

    with patch.object(target, "_encoding", Compared()):
        results = run()
    if seen != expected:
        raise ValueError(f"incomplete assembly coverage: {sorted(seen)}")
    results["distinct_calls"] = check.cache_info().currsize
    return results


# Frozen from the struct-based writer at 0737610bd6263d295eadbb7c746c013e5c64ef2e.
WRITER_DIGEST = "da0c7ffa32adb0441e10360ed130e2eb966c8b06540e4369eac75fbf52253962"


def _check_writer() -> dict[str, int | str]:
    """Exercise every alignment and permission pair, empty sections and both symbol groups."""
    digest = hashlib.sha256()
    count = 0
    last = (1 << 64) - 1
    for low, writable, executable, exports in product(
        range(16),
        (False, True),
        (False, True),
        (None, set(), {"\u03b1"}, {"\u03b1", "end", "begin"}),
    ):
        sections = [
            image.FixedSection(".tail", last, b"!", executable=True),
            image.FixedSection(".empty", 0, b""),
            image.FixedSection(".bytes", 0x1000 + low, bytes(range(low + 1)), writable, executable),
            image.FixedSection(".unused", 1, b""),
        ]
        symbols = {
            "end": (".tail", last),
            "\u03b1": (".bytes", 0x1000 + low),
            "begin": (".empty", 0),
        }
        for group in (sections, list(reversed(sections))):
            raw = image.elf_bytes(group, symbols, last - low, global_symbols=exports)
            digest.update(hashlib.sha256(raw).digest())
            count += 1
    digest.update(hashlib.sha256(image.elf_bytes([], {}, 0)).digest())
    if digest.hexdigest() != WRITER_DIGEST:
        raise ValueError(f"ELF writer result changed: {digest.hexdigest()}")
    return {"images": count + 1, "sha256": digest.hexdigest()}


def _reader_inputs() -> Iterator[bytes]:
    """Exercise an unaligned load, a last-byte load and all truncated prefixes."""
    sections = [
        image.FixedSection(".text", 0x1000, b"code", executable=True),
        image.FixedSection(".ro", 0x1103, b"abcd"),
        image.FixedSection(".data", 2**64 - 1, b"x", writable=True),
    ]
    raw = image.elf_bytes(sections, {}, 0x1000)
    yield raw
    for length in range(len(raw)):
        yield raw[:length]
    for index in range(len(raw)):
        for mask in (1, 128, 255):
            yield raw[:index] + bytes([raw[index] ^ mask]) + raw[index + 1 :]
    # Independently vary the read-only load around the named section. Include
    # empty and zero-fill extents, extra flag bits, and a displaced file origin.
    program = struct.Struct("<IIQQQQQQ")
    at = 64 + program.size
    offset = program.unpack_from(raw, at)[2]
    for start in range(0x10FF, 0x1108):
        for stored in (0, 1, 3, 4, 5, 8):
            for memory in (0, 3, 4, 8):
                for flags in (0, 4, 5, 6, 12):
                    changed = bytearray(raw)
                    origin = offset + start - 0x1103
                    program.pack_into(
                        changed, at, 1, flags, origin, start, start, stored, memory, 1
                    )
                    yield bytes(changed)


def _check_readers() -> dict[str, int | str]:
    """Compare complete read results and the first diagnostic from each reader."""
    digest = hashlib.sha256()
    accepted = refused = 0
    for raw in _reader_inputs():
        for mode in range(3):
            try:
                if mode == 2:
                    section = image.read_only_section(raw, ".ro")
                    result = (section.name, section.addr, section.data.hex())
                else:
                    loads = image.read_fixed_loads(raw, allow_empty_loads=bool(mode))
                    result = (
                        loads.entry,
                        [(seg.address, seg.flags, seg.data.hex()) for seg in loads.segments],
                    )
                accepted += 1
            except ValueError as exc:
                result = str(exc)
                refused += 1
            digest.update(json.dumps(result, separators=(",", ":")).encode() + b"\n")
    if digest.hexdigest() != READER_DIGEST:
        raise ValueError(f"ELF reader result changed: {digest.hexdigest()}")
    return {"accepted": accepted, "refused": refused, "sha256": digest.hexdigest()}


ELF_THEOREMS = ("load_extent", "carrier_spec", "carrier_bounds", "word_fields", "program_fields")


def _compare_elf(call: Callable[..., int], *, writer: bool) -> dict[str, int | str]:
    """Compare every distinct decision made by the host with the pure evaluator."""
    seen: set[str] = set()

    @cache
    def check(name: str, *args: int) -> int:
        generated = getattr(_encoding, name)(*args)
        evaluated = call(name, *args)
        if (
            not isinstance(generated, int)
            or type(generated) is not type(evaluated)
            or generated != evaluated
        ):
            raise RuntimeError(f"ELF evaluator mismatch for {name}{args}")
        seen.add(name)
        return generated

    class Compared:
        def __getattr__(self, name: str) -> Callable[..., int]:
            return lambda *args: check(name, *args)

    # Only the isolated qualification process installs the observer.
    with patch.object(image, "_encoding", Compared()):
        results = _check_writer() if writer else _check_readers()
    expected = {
        "FileRecord",
        "ProgramRecord",
        "PayloadRecord",
        "SymbolsRecord",
        "StringsRecord",
        "Permissions",
        "ContainsExtent",
        "SectionAlignment",
        "AlignFile",
    }
    if writer:
        expected.add("SymbolRecord")
    else:
        expected.update(
            {
                "ExecutableHeader",
                "ProgramTable",
                "SectionTable",
                "LoadExtent",
                "FixedLoad",
                "DisjointAfter",
                "ReadOnly",
                "Carrier",
            }
        )
    if seen != expected:
        raise ValueError(f"incomplete ELF policy coverage: {sorted(seen)}")
    results["distinct_calls"] = check.cache_info().currsize
    return results


# Capture output operands and the first diagnostic, including reversed branches.
PSEUDO_DIGEST = "a4b0c5f0d684868be6aed326b7dcd085c1b8c1b6491d7299c9cfa35802d794a4"


def _check_pseudos(call: Callable[..., int] | None = None) -> dict[str, int | str]:
    plans = []
    refused = 0
    unit = asm.Assembler("", isa=dialect.Dialect({}))
    unit.strict = True
    for name, expand in sorted(asm.PSEUDO_INSTRUCTIONS.items()):
        if name in {"li", "la", "fence"}:
            continue
        if call is not None and call(f"Expand{name.capitalize()}") != asm._TEMPLATES[name]:
            raise ValueError(f"pseudoinstruction evaluator mismatch for {name}")
        for args in (
            [],
            ["cra"],
            [". + 18"],
            ["t1", "x13"],
            ["x9", "mstatus"],
            ["0x340", "ca2"],
            ["x31", ". - 4"],
            ["x7", "c17", ". + 12"],
            ["missing", "unknown", ". - 24"],
            ["x0", "x0", "x0", "x0"],
        ):
            item = asm.AssemblyItem("insn", 7, ".text", text=name, args=args, address=PC)
            try:
                result = expand(unit, item, PC)
            except dialect.AsmError as error:
                result = str(error)
                refused += 1
            plans.append((name, args, result))
    digest = _digest(json.dumps(plans, separators=(",", ":")).encode())
    if digest != PSEUDO_DIGEST:
        raise ValueError(f"pseudoinstruction expansion changed: {digest}")
    for mask in range(16):
        bits = tuple(bool(mask & (1 << i)) for i in range(3, -1, -1))
        order = "".join(c for c, bit in zip("iorw", bits, strict=True) if bit)
        args = [order.upper() * 2, order] if order else []
        item = asm.AssemblyItem("insn", 7, ".text", text="fence", args=args, address=PC)
        expected = mask or 15
        if unit._expand(item, PC) != [("fence", [expected, expected])]:
            raise ValueError(f"fence expansion changed for {mask}")
        if call is not None and call("Ordering", *bits) != expected:
            raise ValueError(f"fence evaluator mismatch for {mask}")
    return {"accepted": len(plans) - refused, "refused": refused, "sha256": digest, "fences": 16}


def _immediates() -> list[int]:
    # Each carry transition, the longest runs of zeroes and dense nonzero chunks.
    values = {
        (sign * (1 << bit)) + delta
        for bit in range(65)
        for sign in (-1, 1)
        for delta in (-2049, -2048, -1, 0, 1, 2047, 2048)
    }
    values.update((1 << 256, -(1 << 201) + 2048))
    values.update(int.from_bytes(hashlib.sha256(str(i).encode()).digest()[:8]) for i in range(512))
    return sorted(values)


def _replay(steps: list[asm.Instr]) -> int:
    """Interpret just the register arithmetic emitted by li, independently of splitting."""
    reg: int | None = None
    for opcode, operands in steps:
        match opcode, operands:
            case "lui", [7, high] if -(1 << 19) <= high < 1 << 19:
                reg = high * 4096
            case "addiw", [7, src, low] if src in (0, 7) and -2048 <= low < 2048:
                base = 0 if not src else reg
                if base is None:
                    raise ValueError("uninitialized addiw source")
                reg = (base + low + 2**31) % 2**32 - 2**31
            case "slli", [7, 7, shift] if reg is not None and 12 <= shift < 64:
                reg <<= shift
            case "addi", [7, 7, low] if reg is not None and -2048 <= low < 2048:
                reg += low
            case _:
                raise ValueError(f"invalid instruction in li plan: {opcode} {operands}")
    if reg is None:
        raise ValueError("empty li plan")
    return reg % 2**64


def _check_immediates(call: Callable[..., int] | None = None) -> dict[str, int | str]:
    plans = []
    for value in _immediates():
        steps: list[asm.Instr] = []
        asm.materialize_immediate(7, value, steps)
        if _replay(steps) != value % 2**64:
            raise ValueError(f"li does not materialize {value}")
        if call is not None and steps != list(asm._instructions(7, call("Load", value % 2**64))):
            raise ValueError(f"li evaluator mismatch for {value}")
        plans.append(steps)
    digest = _digest(json.dumps(plans, separators=(",", ":")).encode())
    if digest != PLAN_DIGEST:
        raise ValueError("li instruction sequences changed")

    lower, stop = -(1 << 31) - 2048, (1 << 31) - 2048
    deltas = (lower - 1, lower, -2049, -2048, -1, 0, 2047, 2048, stop - 1, stop)
    for delta in deltas:
        args = delta < 0, abs(delta)
        plan = _encoding.Address(*args)
        if call is not None and plan != call("Address", *args):
            raise ValueError(f"la evaluator mismatch for {delta}")
        if bool(plan) != (lower <= delta < stop):
            raise ValueError(f"unexpected la decision for {delta}")
        if plan:
            match list(asm._instructions(7, plan)):
                case [("auipcc", [7, high]), ("cincoffsetimm", [7, 7, low])] if (
                    -2048 <= low < 2048 and high * 4096 + low == delta
                ):
                    continue
                case _:
                    raise ValueError(f"invalid la plan for {delta}")
    return {"li": len(plans), "la": len(deltas), "li_sha256": digest}


def _load(name: str, data: bytes) -> dialect.Dialect:
    if _digest(data) != TABLES[name]:
        raise ValueError(f"{name} dialect differs from the reviewed table")
    with TemporaryDirectory(prefix="cheriasm-table-") as directory:
        path = Path(directory) / "dialect-table.json"
        path.write_bytes(data)
        return dialect.load(path)


def _boundaries(slot: dialect.Slot) -> dict[int, bool]:
    """For one slot, isolate each encoded source bit and straddle both bounds."""
    sign = 1 << (slot.width - 1)
    low, stop = (-sign, sign) if slot.signed else (0, 2 * sign)
    values = {0, low, stop - slot.align, low - slot.align, stop}
    if slot.align > 1:
        values.update((-1, 1))
    for bit in range(slot.align.bit_length() - 1, slot.width):
        mask = 1 << bit
        values.add(-mask if slot.signed and mask == sign else mask)
    return {n: low <= n < stop and n % slot.align == 0 for n in sorted(values)}


def _read_back(row: dialect.Row, word: int, operands: list[int]) -> None:
    """Recover every resolved bit independently of the encoder's packing loop."""
    if not dialect.matches_encoding(row, word):
        raise ValueError("word violates the row mask or guard")
    for slot, given in zip(row.slots, operands, strict=True):
        actual = 0
        for high, low, _, bottom in slot.pieces:
            for offset in range(high - low + 1):
                actual |= ((word >> (low + offset)) & 1) << (bottom + offset)
        if slot.signed and actual >= 1 << (slot.width - 1):
            actual -= 1 << slot.width
        expected = given - PC if slot.kind == "sym" else given
        if actual != expected:
            raise ValueError(f"{slot.name} read back as {actual}, expected {expected}")


def _sweep(
    reference: dialect.Dialect, pure: dialect.Dialect, native: dialect.Dialect
) -> dict[str, int]:
    accepted = refused = 0
    for name, row in reference.table.items():
        # The reviewed guards permit 1 except for the enumerated round count.
        baseline = []
        for slot in row.slots:
            value = slot.align
            for rule in row.requires:
                if rule.operand == slot.name and rule.kind == "in":
                    value = rule.values[0]
            baseline.append(value + PC if slot.kind == "sym" else value)
        for index, slot in enumerate(row.slots):
            cases = _boundaries(slot)
            for rule in row.requires:
                if rule.operand == slot.name:
                    cases.update(dict.fromkeys(rule.values, True))
            for value, fits in cases.items():
                permitted = fits and all(
                    (value in rule.values) == (rule.kind == "in")
                    for rule in row.requires
                    if rule.operand == slot.name
                )
                operands = baseline.copy()
                operands[index] = value + PC if slot.kind == "sym" else value
                words: list[int | str] = []
                for isa in (reference, pure, native):
                    try:
                        words.append(isa.encode(name, operands, PC))
                    except dialect.AsmError as error:
                        words.append(error.detail)
                word = words[0]
                if len(set(words)) != 1 or isinstance(word, int) != permitted:
                    raise ValueError(f"{name} {operands}: permitted={permitted}, got {words}")
                if isinstance(word, str):
                    refused += 1
                else:
                    _read_back(row, word, operands)
                    accepted += 1
    if not accepted or not refused:
        raise ValueError("empty acceptance or refusal coverage")
    return {"accepted": accepted, "refused": refused}


class ELFMismatch(ValueError):
    """The selected encoders produced distinct complete images."""


def _check_elf(
    reference: dialect.Dialect, pure: dialect.Dialect, native: dialect.Dialect, text: str
) -> str:
    elf = hf.assemble(reference, text)
    for other in (pure, native):
        if hf.assemble(other, text) != elf:
            raise ELFMismatch("encoder produced a different ELF")
    loads = image.read_fixed_loads(elf)
    if loads.executable_image().word(loads.entry) is None:
        raise ValueError("expected an executable entry")
    return _digest(elf)


def _change(source: bytes, old: bytes, new: bytes) -> bytes:
    if source.count(old) != 1 or old == new:
        raise ValueError(f"control no longer identifies one expression: {old!r}")
    return source.replace(old, new)


def _check_native_vector(native: hf._NativeDialect) -> int:
    """Exercise the largest field vector and malformed shape refusals at the native boundary."""
    full = bytes((0, 0, 32))
    reversed_bits = bytes(value for i in range(32) for value in (31 - i, i, 1))
    invalid = (1 << 32) + 1
    cases = [
        (full, 0, 0xFFFFFFFF, 0xFFFFFFFF),
        (reversed_bits, 0, 0x80000003, 0xC0000001),
        (full, 0, 0x100000000, 1 << 32),
        (full, 1, 1, invalid),
        (b"", 0, 0, invalid),
        (full[:2], 0, 0, invalid),
        (full + reversed_bits, 0, 0, invalid),
        (bytes((0, 0, 0)), 0, 0, invalid),
        (bytes((32, 0, 1)), 0, 0, invalid),
        (bytes((0, 32, 1)), 0, 0, invalid),
        (bytes((0, 0, 33)), 0, 0, invalid),
        (bytes((31, 0, 2)), 0, 0, invalid),
        (bytes((0, 31, 2)), 0, 0, invalid),
    ]
    for fields, word, magnitude, expected in cases:
        actual = native.pack(fields, word, 1 << 32, 1, False, False, magnitude)
        if actual != expected:
            raise ValueError(
                f"native field vector {fields!r} returned {actual}, expected {expected}"
            )
    return len(cases)


def _controls(
    root: Path, reference: dialect.Dialect, pure: dialect.Dialect, inputs: dict[str, bytes]
) -> None:
    # Establish that the changed source elaborates and actually rejects the legal lower bound.
    changed = _change(inputs["encoding.hf"], b"magnitude <= span / 2", b"magnitude < span / 2")
    candidate, gallina = hf._prepare_pure(reference, root, changed)
    if candidate.call("Fit", 4096, 1, True, True, 2048) != 4096:
        raise ValueError("changed signed bound was not exercised")
    try:
        hf._prove(gallina, changed, inputs["proofs/encoding.hf"], theorems=("fit_spec",))
    except RuntimeError as error:
        message = str(error)
        if (
            "compilation of EncodingProofs.v failed" not in message
            or "No applicable tactic" not in message
        ):
            raise
    else:
        raise ValueError("proof accepted the changed signed bound")

    # Compilation errors do not count. Observe the changed native result before comparison.
    bounded = _change(
        inputs["bounded.hf"], b"field.SaturatingMul(wordUnit)", b"field.SaturatingMul(1u64)"
    )
    native, _ = hf._compile_native(reference, root, bounded)
    probe = "addi x14, x0, 8"
    if native.encode("addi", [14, 0, 8], PC) != 19 + 14 + 8:
        raise ValueError("changed native field placement was not exercised")
    try:
        _check_elf(reference, pure, native, probe)
    except ELFMismatch:
        return
    raise ValueError("ELF comparison missed the changed native placement")


def qualify(root: Path, freehold: Path) -> dict[str, object]:
    """Return a report only after every mandatory path, control and consistency check."""
    table_path = Path("tools/generated/dialect-table.json")
    paths = {
        "FreeHold": freehold / table_path,
        "HoldFast": root / table_path,
        **{name: hf.EXAMPLES / name for name in ELF_DIGESTS},
        "_encoding.py": Path(_encoding.__file__),
        "asm.py": Path(asm.__file__),
        "dialect.py": Path(dialect.__file__),
        "image.py": Path(image.__file__),
        **{
            f"toolchain/{name}": root / "tools/toolchain" / name
            for name in (
                "__init__.py",
                "pure_host.py",
                "sync_lowering.py",
                "hosted.py",
                "runtime_primitives.py",
                "rocq_cache.py",
                "solver_ledger.py",
            )
        },
        **{name: hf.HOLDFAST / name for name in (*generate.SOURCES, "bounded.hf")},
        **{
            f"proofs/{name}": hf.PROOFS / name
            for name in (
                "encoding.hf",
                "elf.hf",
                "layout.hf",
                "expression.hf",
                "directives.hf",
                "operands.hf",
            )
        },
        **{
            name: hf.SCRIPTS / name
            for name in (
                "holdfast-revision",
                "generate_holdfast.py",
                "check_holdfast.py",
                "qualify_holdfast.py",
            )
        },
    }
    data = {name: path.read_bytes() for name, path in paths.items()}
    revision = hf._checked_revision(root, data["holdfast-revision"])
    tables = {name: _load(name, data[name]) for name in ("FreeHold", "HoldFast")}
    generate.check(root, data, data["_encoding.py"])
    first = tables["FreeHold"]
    pure, gallina = hf._prepare_pure(
        first, root, data["encoding.hf"], immediate=data["immediate.hf"]
    )
    plans = _check_immediates(pure.plan)
    templates, _ = hf._evaluator(root, data["pseudo.hf"])
    pseudos = _check_pseudos(templates)
    policy, elf_translation = hf._evaluator(root, data["elf.hf"])
    writers = _compare_elf(policy, writer=True)
    readers = _compare_elf(policy, writer=False)

    def replay(module: str, translation: str, theorems: tuple[str, ...]) -> None:
        name = f"{module.lower()}.hf"
        proof_digests.update(
            hf._prove(
                translation, data[name], data[f"proofs/{name}"], module=module, theorems=theorems
            )
        )

    proof_digests: dict[str, str] = {}
    replay("Elf", elf_translation, ELF_THEOREMS)
    replay("Encoding", gallina, hf.THEOREMS)
    native, artifacts = hf._compile_native(first, root, data["bounded.hf"])
    vectors = _check_native_vector(native)
    layout, placement_translation = hf._evaluator(root, data["layout.hf"])
    dialect._field_span.cache_clear()
    dialect._reserve.cache_clear()
    fields = _compare_assembly(layout, _check_fields, {"FieldSpan", "ReserveSlice"}, dialect)
    expression, expr_translation = hf._evaluator(root, data["expression.hf"])

    def guarded(name: str, *args: int) -> int:
        if name in {"Fit", "Insert"}:
            return pure.call(name, *args)
        if name in {"FieldSpan", "ReserveSlice"}:
            return layout(name, *args)
        return expression(name, *args)

    dialect._field_span.cache_clear()
    dialect._reserve.cache_clear()
    guards = _compare_assembly(
        guarded,
        _check_guards,
        {
            "Fit",
            "Insert",
            "FieldSpan",
            "ReserveSlice",
            "ReadOperand",
            "SignedValue",
            "Permit",
            "OperandLimits",
            "Displacement",
        },
        dialect,
    )
    scanner, scan_translation = hf._evaluator(root, data["scanner.hf"])

    def operations(name: str, *args: int) -> int:
        return (scanner if name == "Unescape" else expression)(name, *args)

    expressions = _compare_assembly(
        operations, _check_expressions, {"ExprStep", "ExprUnary", "ExprBinary", "Unescape"}
    )
    replay("Expression", expr_translation, EXPRESSION_THEOREMS)

    registers, register_translation = hf._evaluator(root, data["registers.hf"])
    aliases = _check_registers(registers)
    operands, operand_translation = hf._evaluator(root, data["operands.hf"])
    for name, tag in dialect._TAGS.items():
        if operands("SlotKinds", tag) != _encoding.SlotKinds(tag):
            raise ValueError(f"slot kind evaluator mismatch for {name}")

    def parse(name: str, *args: int) -> int:
        return (expression if name.startswith("Expr") else operands)(name, *args)

    parsed = _compare_assembly(
        parse,
        _check_operands,
        {"OperandArity", "ScalarOperand", "MemoryOperand", "ExprStep", "ExprUnary", "ExprBinary"},
    )
    replay("Operands", operand_translation, OPERAND_THEOREMS)

    directive, directive_translation = hf._evaluator(root, data["directives.hf"])

    def placement(name: str, *args: int) -> int:
        if name == "Directive":
            return directive(name, *args)
        if name in {"ScanStep", "ScanEnd"}:
            return scanner(name, *args)
        return (expression if name in {"ExprStep", "ExprUnary"} else layout)(name, *args)

    directives = _compare_assembly(
        placement, _check_directives, {"Directive", "ScanStep", "ScanEnd"}
    )
    positions = _compare_assembly(
        placement, _check_layout, {"Place", "PlaceAligned", "ExprStep", "ExprUnary", "Directive"}
    )
    replay("Layout", placement_translation, LAYOUT_THEOREMS)
    replay("Directives", directive_translation, DIRECTIVE_THEOREMS)
    scanning = _compare_assembly(scanner, _check_scanner, {"ScanStep", "ScanEnd"})
    literals = _compare_assembly(scanner, _check_literals, {"Unescape"})
    if native._scanner is None or native._literal is None:
        raise ValueError("native scanner or string decoder unavailable")
    native_literals = _check_literals(native)
    native_scanning = _check_scanner(native._scanner)
    if native._lexer is None:
        raise ValueError("native expression lexer unavailable")
    lexer, lexer_translation = hf._evaluator(root, data["lexer.hf"])
    for state, row in enumerate(asm._LEX_ROWS):
        if lexer("LexAccept", state) != row[0] or any(
            lexer("LexStep", state, c) != step for c, step in enumerate(row[1:])
        ):
            raise ValueError(f"lexer transition mismatch for state {state}")
    lexing = _check_lexer()
    native_lexing = _check_lexer(native._lexer)
    native_expressions = _check_expressions(native)
    results = {}
    for name, table in tables.items():
        evaluated = replace(pure, table=table.table)
        compiled = replace(native, table=table.table)
        count = hf.check(table, evaluated, data["copy.s"].decode(), native=compiled)
        sweep = _sweep(table, evaluated, compiled)
        images = {}
        for program, expected in ELF_DIGESTS.items():
            images[program] = _check_elf(table, evaluated, compiled, data[program].decode())
            if images[program] != expected:
                raise ValueError(f"{name} {program} changed from the reviewed ELF")
        results[name] = {
            "rows": len(table.table),
            "comparison_cases": count,
            "slot_cases": sweep,
            "elf_sha256": images,
        }
    _controls(root, first, pure, data)
    hf._checked_revision(root, data["holdfast-revision"])
    for name, path in paths.items():
        if path.read_bytes() != data[name]:
            raise ValueError(f"{name} changed during qualification")
    return {
        "schema": "cheriasm-packing/10",
        "holdfast_revision": revision,
        "fields": fields,
        "guards": guards,
        "expressions": expressions,
        "expression_theorems": EXPRESSION_THEOREMS,
        "layout": positions,
        "registers": aliases,
        "operands": parsed,
        "operand_theorems": OPERAND_THEOREMS,
        "directives": directives,
        "directive_theorems": DIRECTIVE_THEOREMS,
        "layout_theorems": LAYOUT_THEOREMS,
        "scanner": scanning,
        "native_scanner": native_scanning,
        "lexer": lexing,
        "native_lexer": native_lexing,
        "native_expressions": native_expressions,
        "literals": literals,
        "native_literals": native_literals,
        "native_vectors": vectors,
        "elf_readers": readers,
        "elf_writer": writers,
        "immediate_plans": plans,
        "fixed_pseudoinstructions": pseudos,
        "accepted": True,
        "python": platform.python_version(),
        "machine": platform.machine(),
        "inputs_sha256": {name: _digest(content) for name, content in data.items()},
        "artifacts_sha256": {
            "pure_gallina": _digest(gallina.encode()),
            "elf_gallina": _digest(elf_translation.encode()),
            "layout_gallina": _digest(placement_translation.encode()),
            "registers_gallina": _digest(register_translation.encode()),
            "operands_gallina": _digest(operand_translation.encode()),
            "directives_gallina": _digest(directive_translation.encode()),
            "expression_gallina": _digest(expr_translation.encode()),
            "scanner_gallina": _digest(scan_translation.encode()),
            "lexer_gallina": _digest(lexer_translation.encode()),
            **proof_digests,
            **artifacts,
        },
        "pure_theorems": hf.THEOREMS,
        "elf_theorems": ELF_THEOREMS,
        "native_evidence": "differential",
        "tables": results,
        "controls": [
            "changed_lower_bound_rejected_by_proof",
            "changed_native_field_detected_in_elf",
        ],
    }
