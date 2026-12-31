# SPDX-License-Identifier: Apache-2.0
"""Exercise the assembly API against the example dialect."""

import struct
import sys
import tempfile
from pathlib import Path

from cheriasm import asm, dialect, image
from tests.test_support import ExampleDialectTestCase


class AssemblyTests(ExampleDialectTestCase):
    def test_forward_dependencies_and_repeated_uses_are_iterative(self) -> None:
        depth = sys.getrecursionlimit() + 1
        chain = [f".equ n{i}, n{i + 1} + 1" for i in range(depth)]
        source = "\n".join([*chain, f".equ n{depth}, 7", ".set n0, n0 + n0", ".word n0"])
        unit = asm.Assembler(source, isa=self.isa)
        self.assertEqual(unit.assemble()[0][0].data, struct.pack("<I", 2 * (depth + 7)))

    def test_cycle_diagnostic_discards_the_acyclic_prefix(self) -> None:
        source = ".equ base, 2\n.equ left, right + base\n.equ mid, left\n.equ right, mid"
        with self.assertRaises(dialect.AsmError) as failed:
            asm.Assembler(source, "cycle.s", isa=self.isa).assemble()
        self.assertEqual(
            str(failed.exception),
            "cycle.s:2: cyclic constant definition: left -> mid -> right -> left",
        )

    def test_fence_letters_and_expression_fallback(self) -> None:
        for text, operands in (
            ("fence", [15, 15]),
            ("fence iiirw, WoOo", [11, 5]),
            ("fence IOFlag, w + 1", [6, 9]),
        ):
            with self.subTest(text=text):
                unit = asm.Assembler(text, isa=self.isa, externals={"IOFlag": 6, "w": 8})
                word = self.isa.encode("fence", operands, asm.TEXT_BASE)
                self.assertEqual(unit.assemble()[0][0].data, struct.pack("<I", word))
        with self.assertRaisesRegex(dialect.AsmError, "two ordering sets"):
            asm.Assembler("fence iorw", isa=self.isa).assemble()

    def test_instruction_words(self) -> None:
        for source, word in (
            ("addi\tt0, t1, -1", 0xFFF30293),
            ("lc ct2, 16(cs1)", 0x0104A38F),
            ("cld cra, csp[x3 << 2]", 0x0431308B),
            ("cspecialrw cx1, mtcc, cx2", 0x03C100DB),
            ("csrr t0, mstatus", 0x300022F3),
            ("fence iorw, rw", 0x0F30000F),
            (".equ RSET, 3\nfence IORW, RSET", 0x0F30000F),
            ("vadd.vv v1, v2, v3", 0x022180D7),
            ("vadd.vv v1, v2, v3, v0.t", 0x002180D7),
            ("vadc.vvm v1, v2, v3, v0", 0x402180D7),
            ("beq ra, sp, . + 128", 0x08208063),
            ("bltu ra, sp, . - 64", 0xFC20E0E3),
        ):
            with self.subTest(source=source):
                sections, _, _ = asm.Assembler(source, isa=self.isa, text_base=0x80).assemble()
                self.assertEqual(sections[0].data, struct.pack("<I", word))

    def test_operand_guards_apply_in_both_directions(self) -> None:
        for name, good, bad, word, forbidden in (
            ("lc", [1, 0, 2], [0, 0, 2], 0x0001208F, 0x0001200F),
            ("vkeccak.vi", [1, 2, 12], [1, 2, 13], 0x00C1208B, 0x00D1208B),
        ):
            with self.subTest(name=name):
                row = self.isa.table[name]
                self.assertEqual(self.isa.encode(name, good, 0), word)
                self.assertTrue(dialect.matches_encoding(row, word))
                self.assertEqual(forbidden & row.mask, row.word)
                self.assertFalse(dialect.matches_encoding(row, forbidden))
                with self.assertRaisesRegex(dialect.AsmError, "when"):
                    self.isa.encode(name, bad, 0)

    def test_purecap_relocation_and_return(self) -> None:
        unit = asm.Assembler(
            "la ct0, payload\nret\n.data\npayload: .byte 7",
            isa=self.isa,
            text_base=0x1000,
            data_base=0x1800,
        )
        sections, symbols, entry = unit.assemble()
        self.assertEqual(entry, 0x1000)
        self.assertEqual(symbols, {"payload": (".data", 0x1800)})
        # The signed low 12 bits require rounding the upper immediate up.
        self.assertEqual(sections[0].data, struct.pack("<III", 0x00001297, 0x800292DB, 0x00008067))
        self.assertEqual([s.opcode for s in unit.sites], ["auipcc", "cincoffsetimm", "cjalr"])
        self.assertEqual([s.source for s in unit.sites], [1, 1, 2])

    def test_layout_relaxation(self) -> None:
        source = "li t0, target\ntarget: _start: ecall"
        sections, symbols, entry = asm.Assembler(source, isa=self.isa).assemble()
        self.assertEqual(entry, asm.TEXT_BASE + 12)
        self.assertEqual(symbols["target"], (".text", entry))
        self.assertEqual(len(sections[0].data), 16)
        oscillating = "li t0, 0x100000000 * ((tail >> 2) & 1)\ntail:"
        with self.assertRaisesRegex(dialect.AsmError, "did not settle") as error:
            asm.Assembler(oscillating, "loop.s", isa=self.isa).assemble()
        self.assertEqual(error.exception.source, "loop.s")
        self.assertIsNone(error.exception.line)
        self.assertEqual(str(error.exception), f"loop.s: {error.exception.detail}")

    def test_la_requires_a_representable_displacement_after_layout(self) -> None:
        # The two signed fields cover a range shifted down by half a page.
        lower = -(1 << 31) - 2048
        upper = (1 << 31) - 2049
        for displacement in (lower, upper):
            with self.subTest(displacement=displacement):
                unit = asm.Assembler(f"la ct0, . + {displacement}", isa=self.isa, text_base=1 << 32)
                self.assertEqual(len(unit.assemble()[0][0].data), 8)
        for displacement in (lower - 1, upper + 1):
            with (
                self.subTest(displacement=displacement),
                self.assertRaisesRegex(dialect.AsmError, "outside PC-relative range"),
            ):
                asm.Assembler(
                    f"la ct0, . + {displacement}", isa=self.isa, text_base=1 << 32
                ).assemble()
        # The provisional target of zero is out of range, the actual label is not.
        asm.Assembler("la ct0, end\nend:", isa=self.isa, text_base=1 << 32).assemble()

    def test_alignment_sites_and_data(self) -> None:
        for alignment in (".align 4", ".p2align 4", ".balign 16"):
            with self.subTest(alignment=alignment):
                source = f'nop\n{alignment}\nret\n.data\n.asciz "a,b", "c"\n{alignment}\n.byte 9'
                unit = asm.Assembler(source, "dir/pad.s", isa=self.isa)
                expected = [
                    asm.Site(f"pad#{i:05d}", asm.TEXT_BASE + 4 * i, "addi", 0x13, line, ".text")
                    for i, line in enumerate((1, 2, 2, 2))
                ]
                expected.append(
                    asm.Site("pad#00004", asm.TEXT_BASE + 16, "cjalr", 0x8067, 3, ".text")
                )
                for _ in range(2):
                    sections, _, _ = unit.assemble()
                    self.assertEqual(unit.sites, expected)
                    self.assertEqual(
                        sections[0].data, struct.pack("<5I", *(s.word for s in expected))
                    )
                    self.assertEqual(sections[1].data, b"a,b\0c\0" + bytes(10) + b"\x09")

    def test_forward_constants_reassignment_and_imports(self) -> None:
        source = """\
.data
.word total, count
.equ total, factor * imported + 1
.set count, 3
.word count
.set count, count + 4
.word count
.equ here, .
.dword here, end - here
end:
.equ factor, 5
"""
        unit = asm.Assembler(source, isa=self.isa, externals={"imported": 8})
        sections, symbols, _ = unit.assemble()
        here = asm.DATA_BASE + 16
        self.assertEqual(sections[1].data, struct.pack("<4I2Q", 41, 3, 3, 7, here, 16))
        self.assertEqual(symbols, {"end": (".data", here + 16)})
        self.assertEqual(
            unit.constants,
            {
                "imported": (8, ""),
                "count": (7, ".data"),
                "here": (here, ".data"),
                "total": (41, ".data"),
                "factor": (5, ".data"),
            },
        )

    def test_interleaved_sections_use_final_offsets_and_zero_fill(self) -> None:
        source = """\
_start: beq zero, zero, done
.data
.byte 1
.space 3
.word ., .
.text
.zero 4
done: ret
.data
.ascii "end"
.balign 8
.space 2
"""
        unit = asm.Assembler(source, isa=self.isa, text_base=0x100, data_base=0x200)
        (text, data), symbols, entry = unit.assemble()
        self.assertEqual(entry, 0x100)
        self.assertEqual(symbols["done"], (".text", 0x108))
        self.assertEqual(text.data, struct.pack("<3I", 0x463, 0, 0x8067))
        self.assertEqual(data.data, struct.pack("<3I", 1, 0x204, 0x208) + b"end" + bytes(3))
        self.assertEqual([site.address for site in unit.sites], [0x100, 0x108])
        self.assertEqual(unit.assemble(record_sites=False), ([text, data], symbols, entry))

    def test_source_map_is_optional_and_only_exposed_on_success(self) -> None:
        unit = asm.Assembler("nop\n.align 8\nret", isa=self.isa)
        expected = unit.assemble()
        self.assertEqual(len(unit.sites), 65)
        self.assertEqual(unit.assemble(record_sites=False), expected)
        self.assertEqual(unit.sites, [])
        self.assertEqual(unit.assemble(), expected)
        self.assertEqual(len(unit.sites), 65)

        bad = asm.Assembler(".equ n, 2048\nnop\naddi t0, t0, n", isa=self.isa)
        with self.assertRaisesRegex(dialect.AsmError, "outside"):
            bad.assemble()
        self.assertEqual(bad.sites, [])
        self.assertEqual(bad.constants, {})

    def test_missing_alignment_instruction_identifies_directive(self) -> None:
        isa = dialect.Dialect({"add": self.isa.table["add"]})
        with self.assertRaisesRegex(dialect.AsmError, r"pad\.s:2: \.align: no instruction addi"):
            asm.Assembler(".word 0\n.align 4", "pad.s", isa=isa).assemble()

    def test_structured_diagnostics_preserve_display_text(self) -> None:
        # A composite name can itself look like a line reference.
        name = "harness:10: part.s"
        for line, detail in (
            (".word 1,,2", "missing operand"),
            (".space -1", "negative item size"),
            ("beq t1, t2, missing", "no symbol missing"),
            ("addi a0, a1, 2048", "addi: imm 2048 is outside [-2048, 2047]"),
        ):
            with self.subTest(line=line):
                with self.assertRaises(dialect.AsmError) as failure:
                    asm.Assembler(f"nop\n{line}", name, isa=self.isa).assemble()
                error = failure.exception
                self.assertEqual((error.source, error.line, error.detail), (name, 2, detail))
                self.assertEqual(str(error), f"{name}:2: {detail}")
        with self.assertRaises(dialect.AsmError) as failure:
            self.isa.encode("missing", [], 0)
        error = failure.exception
        self.assertEqual(
            (error.source, error.line, error.detail), (None, None, "no instruction missing")
        )
        self.assertEqual(str(error), error.detail)

    def test_operand_syntax_checked_before_sizing_later_items(self) -> None:
        unit = asm.Assembler("addi a0, x99, 1\n.space 100", "bad.s", isa=self.isa, section_limit=8)
        with self.assertRaisesRegex(dialect.AsmError, r"bad\.s:1: no register x99"):
            unit.assemble()

    def test_diagnostics_identify_source_line(self) -> None:
        for line, reason in (
            ("addi x1, x1, 2048", "outside"),
            ("beq x1, x2, . + 3", "multiple"),
            ("vadd.vv v1, v2, v3, v1.t", "vector mask"),
            ("vadc.vvm v1, v2, v3, v1", "mask register spelled v0"),
            ("csrr t0, misspelt", "no symbol"),
            (".equ val, 1, 2", "takes a name and a value"),
            (".equ val, 1 / 0", "invalid constant expression"),
            (".equ val, val", "cyclic constant"),
            (".set base, 3", "imported"),
            ("start: nop", "duplicate symbol"),
            (".equ start, 1", "duplicate symbol"),
            (".balign 0", "alignment"),
            (".space -1", "negative"),
            (".align 4, 1", "explicit fill"),
            (".balign 2", "whole 32-bit instructions"),
            (".word 1,", "missing operand"),
            (".word 1,,2", "missing operand"),
            (".word (2", "unbalanced parenthesis"),
            (".word 0x_", "invalid integer"),
            (".word 1__2", "invalid integer"),
            (".word " + "-" * 2000 + "1", "nested too deeply"),
            ('.asciz "unterminated', "unterminated"),
            ('.ascii "one" "two"', "quoted string"),
            (".space 1, 2", "no fill value"),
            (".data ignored", "takes no operands"),
            (".globl 9", "symbol names"),
            (".set ., 0", "takes a name"),
            (".: nop", "location counter"),
            (".half", "at least one value"),
            (".asciz", "at least one string"),
        ):
            with (
                self.subTest(line=line),
                self.assertRaisesRegex(dialect.AsmError, rf"bad\.s:2: .*{reason}"),
            ):
                asm.Assembler(
                    f"start: .byte 0\n{line}", "bad.s", isa=self.isa, externals={"base": 8}
                ).assemble()

    def test_quoted_delimiters_and_integer_separators(self) -> None:
        source = r""" .data
.asciz "a\",#()//", "é" # ignored "
.byte ',', '(', 01_2, 0x_f, 0b1_0
"""
        sections, _, _ = asm.Assembler(source, isa=self.isa).assemble()
        self.assertEqual(sections[1].data, 'a",#()//\0é\0,('.encode() + bytes([12, 15, 2]))

    def test_operand_and_comment_delimiters(self) -> None:
        for comment in (" # text // more", " // text # more", " # unmatched '"):
            self.assertEqual(asm.without_comment("ret" + comment), "ret ")
        self.assertEqual(asm.without_comment("li x1, 8 / 2"), "li x1, 8 / 2")
        self.assertEqual(asm.split_operands(" a0,\tt0, -1 "), ["a0", "t0", "-1"])
        self.assertEqual(asm.split_operands("a, (b, c), d"), ["a", "(b, c)", "d"])
        for text in (",a", "a, ", "a,,b", "a, (b), "):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "missing operand"):
                asm.split_operands(text)

    def test_invalid_placement_and_limits(self) -> None:
        for limit in (0, -1, True):
            with self.subTest(limit=limit), self.assertRaisesRegex(ValueError, "section limit"):
                asm.Assembler("nop", isa=self.isa, section_limit=limit)
        for base in (-1, 1 << 64, False):
            with self.subTest(base=base), self.assertRaisesRegex(ValueError, "section bases"):
                asm.Assembler("nop", isa=self.isa, text_base=base)
        with self.assertRaisesRegex(dialect.AsmError, "64-bit address"):
            asm.Assembler("nop", isa=self.isa, text_base=(1 << 64) - 3).assemble()
        with self.assertRaisesRegex(dialect.AsmError, r"huge\.s:2: section exceeds the host"):
            asm.Assembler(f".byte 0\n.space {sys.maxsize}", "huge.s", isa=self.isa).assemble()

    def test_signed_expressions_and_precedence(self) -> None:
        text = (
            ".data\n.dword -13/5, -13%5, 13/-5, 13%-5, -13/-5, -13%-5\n"
            ".dword 21/3%4, 8-3+4, 2<<3+1, 2+3*4, 1|3^3&1, ~-2, -~2, 10-(-4-2)"
        )
        unit = asm.Assembler(text, isa=self.isa, section_limit=112)
        sections, _, _ = unit.assemble()
        self.assertEqual(
            struct.unpack("<14q", sections[1].data),
            (-3, 2, -3, -2, 2, -3, 3, 9, 32, 14, 3, 1, 3, 16),
        )

    def test_expression_cache_does_not_capture_resolved_values(self) -> None:
        text = ".data\n.set n, 1\n.byte n+., n+.\n.set n, 8\n.byte n+., n+."
        for base in (0, 10):
            unit = asm.Assembler(text, isa=self.isa, data_base=base)
            sections, _, _ = unit.assemble()
            self.assertEqual(sections[1].data, bytes(base + n for n in (1, 2, 10, 11)))

    def test_numeric_data_wraps_at_each_width(self) -> None:
        for directive, width in (("byte", 1), ("half", 2), ("word", 4), ("dword", 8)):
            with self.subTest(directive=directive):
                span = 1 << (8 * width)
                source = f".{directive} {-span}, {-span - 1}, {span + 1}, ."
                unit = asm.Assembler(source, isa=self.isa, text_base=2)
                expected = (0, span - 1, 1, 2 + 3 * width)
                self.assertEqual(
                    unit.assemble()[0][0].data,
                    b"".join(n.to_bytes(width, "little") for n in expected),
                )

    def test_expression_fault_order_and_forward_values(self) -> None:
        unit = asm.Assembler(
            ".equ quotient, 8 / divisor\n.data\n.byte quotient\ndivisor:",
            isa=self.isa,
            data_base=1,
        )
        sections, _, _ = unit.assemble()
        self.assertEqual(sections[1].data, b"\x04")
        for expr, message in (
            ("1 / 0 unknown", "invalid constant expression: division by zero"),
            ("1 / 0 ?", "cannot read '?'"),
            ("1 << -2", "invalid constant expression: negative shift count"),
            ("1 << 129", "left shift exceeds the bounded expression width"),
            ("1 << 128 >> 128", "constant exceeds the bounded expression width"),
            ("~(1 << 128)", "constant exceeds the bounded expression width"),
        ):
            with self.subTest(expr=expr), self.assertRaises(dialect.AsmError) as failed:
                asm.Assembler(".word " + expr, isa=self.isa, section_limit=4).assemble()
            self.assertEqual(failed.exception.detail, message)

    def test_expression_depth_counts_pending_operators(self) -> None:
        expression = "2" + " + 1" * 3000
        unit = asm.Assembler(".word " + expression, isa=self.isa, section_limit=4)
        self.assertEqual(unit.assemble()[0][0].data, struct.pack("<I", 3002))
        for prefix in ("-" * sys.getrecursionlimit(), "(" * (sys.getrecursionlimit() // 2)):
            nested = prefix + "1" + ")" * prefix.count("(")
            with self.assertRaisesRegex(dialect.AsmError, "nested too deeply"):
                asm.Assembler(".word " + nested, isa=self.isa).assemble()

    def test_resource_bounds(self) -> None:
        sections, _, _ = asm.Assembler(
            "nop\n.data\n.space 4", isa=self.isa, section_limit=4
        ).assemble()
        self.assertEqual([len(s.data) for s in sections], [4, 4])
        for source in (
            "nop\nnop",
            ".space 5",
            ".align 3",
            ".word 1 << 129",
            ".word (1 << 127) * 2",
        ):
            with self.subTest(source=source), self.assertRaisesRegex(dialect.AsmError, "bounded"):
                asm.Assembler(source, isa=self.isa, section_limit=4).assemble()

    def test_file_output_and_site_publication(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "input.s"
            elf = Path(tmp) / "output.elf"
            source.write_text("nop\n.data\n.half 7", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "output must differ"):
                asm.assemble_file(source, source, isa=self.isa)
            sites: list[asm.Site] = []
            self.assertEqual(asm.assemble_file(source, elf, sites, isa=self.isa), 6)
            original = elf.read_bytes()
            self.assertEqual(image.read_fixed_loads(original).entry, asm.TEXT_BASE)
            source.write_text("nop\nbad_opcode", encoding="utf-8")
            with self.assertRaisesRegex(dialect.AsmError, r"input\.s:2: no instruction"):
                asm.assemble_file(source, elf, sites, isa=self.isa)
            self.assertEqual(elf.read_bytes(), original)
            self.assertEqual(
                sites, [asm.Site("input#00000", asm.TEXT_BASE, "addi", 0x13, 1, ".text")]
            )
