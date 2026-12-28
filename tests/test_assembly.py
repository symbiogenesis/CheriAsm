# SPDX-License-Identifier: Apache-2.0
"""Exercise the assembly API against the example dialect."""

import struct
import tempfile
import unittest
from pathlib import Path

import cheriasm
from cheriasm import asm, dialect, image

TABLE = Path(cheriasm.__file__).resolve().parents[1] / "examples" / "dialect-table.json"


class AssemblyTests(unittest.TestCase):
    isa: dialect.Dialect

    @classmethod
    def setUpClass(cls) -> None:
        cls.isa = dialect.load(TABLE)

    def test_instruction_words(self) -> None:
        for source, word in (
            ("addi\tt0, t1, -1", 0xFFF30293),
            ("lc ct2, 16(cs1)", 0x0104A38F),
            ("cld cra, csp[x3 << 2]", 0x0431308B),
            ("cspecialrw cx1, mtcc, cx2", 0x03C100DB),
            ("csrr t0, mstatus", 0x300022F3),
            ("fence iorw, rw", 0x0F30000F),
            ("vadd.vv v1, v2, v3", 0x022180D7),
            ("vadd.vv v1, v2, v3, v0.t", 0x002180D7),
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
        unit = asm.Assembler("la ct0, payload\nret\n.data\npayload: .byte 7", isa=self.isa,
                             text_base=0x1000, data_base=0x1800)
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
        with self.assertRaisesRegex(dialect.AsmError, "did not settle"):
            asm.Assembler(oscillating, isa=self.isa).assemble()

    def test_alignment_sites_and_data(self) -> None:
        for alignment in (".align 4", ".p2align 4", ".balign 16"):
            with self.subTest(alignment=alignment):
                source = f'nop\n{alignment}\nret\n.data\n.asciz "a,b", "c"\n{alignment}\n.byte 9'
                unit = asm.Assembler(source, "dir/pad.s", isa=self.isa)
                expected = [
                    asm.Site(f"pad#{i:05d}", asm.TEXT_BASE + 4 * i, "addi", 0x13, line, ".text")
                    for i, line in enumerate((1, 2, 2, 2))
                ]
                expected.append(asm.Site("pad#00004", asm.TEXT_BASE + 16, "cjalr", 0x8067, 3, ".text"))
                for _ in range(2):
                    sections, _, _ = unit.assemble()
                    self.assertEqual(unit.sites, expected)
                    self.assertEqual(sections[0].data, struct.pack("<5I", *(s.word for s in expected)))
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
        self.assertEqual(unit.constants, {
            "imported": (8, ""), "count": (7, ".data"), "here": (here, ".data"),
            "total": (41, ".data"), "factor": (5, ".data"),
        })

    def test_diagnostics_identify_source_line(self) -> None:
        for line, reason in (
            ("addi x1, x1, 2048", "outside"),
            ("beq x1, x2, . + 3", "multiple"),
            ("vadd.vv v1, v2, v3, v1.t", "vector mask"),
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
        ):
            with self.subTest(line=line), self.assertRaisesRegex(dialect.AsmError, rf"bad\.s:2: .*{reason}"):
                asm.Assembler(f"start: .byte 0\n{line}", "bad.s", isa=self.isa, externals={"base": 8}).assemble()

    def test_resource_bounds(self) -> None:
        sections, _, _ = asm.Assembler("nop\n.data\n.space 4", isa=self.isa, section_limit=4).assemble()
        self.assertEqual([len(s.data) for s in sections], [4, 4])
        for source in ("nop\nnop", ".space 5", ".align 3", ".word 1 << 129", ".word (1 << 127) * 2"):
            with self.subTest(source=source), self.assertRaisesRegex(dialect.AsmError, "bounded"):
                asm.Assembler(source, isa=self.isa, section_limit=4).assemble()

    def test_file_output_and_site_publication(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "input.s"
            elf = Path(tmp) / "output.elf"
            source.write_text("nop\n.data\n.half 7", encoding="utf-8")
            sites: list[asm.Site] = []
            self.assertEqual(asm.assemble_file(source, elf, sites, isa=self.isa), 6)
            original = elf.read_bytes()
            self.assertEqual(image.read_fixed_loads(original).entry, asm.TEXT_BASE)
            source.write_text("nop\nbad_opcode", encoding="utf-8")
            with self.assertRaisesRegex(dialect.AsmError, r"input\.s:2: no instruction"):
                asm.assemble_file(source, elf, sites, isa=self.isa)
            self.assertEqual(elf.read_bytes(), original)
            self.assertEqual(sites, [asm.Site("input#00000", asm.TEXT_BASE, "addi", 0x13, 1, ".text")])
