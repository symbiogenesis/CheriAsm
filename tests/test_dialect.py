# SPDX-License-Identifier: Apache-2.0
"""Exercise the table schema and agreement between encoding and matching."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import override
from unittest.mock import patch

from cheriasm import asm, dialect


class DialectTests(unittest.TestCase):
    @override
    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "table.json"
        self.slot: dict[str, object] = {
            "kind": "sym",
            "name": "target",
            "width": 3,
            "signed": True,
            "align": 2,
            "pieces": [[1, 0, 2, 1]],
        }

    def load_table(self, **fields: object) -> dialect.Dialect:
        row = {
            "ctor": "BRANCH",
            "site": "branch.sail",
            "word": 0,
            "mask": 0xFFFF_FFFC,
            "signature": ["sym"],
            "slots": [self.slot],
            "guard": "",
            "requires": [],
            **fields,
        }
        table = {"header": {"version": 1, "admitted": 1}, "rows": {"branch": row}}
        self.path.write_text(json.dumps(table), encoding="utf-8")
        return dialect.load(self.path)

    def test_malformed_fields_have_instruction_context(self) -> None:
        for fields in (
            {"ctor": 1},
            {"site": None},
            {"guard": []},
            {"requires": {}},
            {"requires": [["ne", "target", [False]]]},
            {"slots": [{**self.slot, "pieces": [[1, False, 2, 1]]}]},
            {"slots": [{**self.slot, "pieces": [[1, 0, 2]]}]},
            {"slots": [{**self.slot, "signed": 1}]},
            {"slots": {}, "signature": "", "mask": 0xFFFF_FFFF},
        ):
            with (
                self.subTest(fields=fields),
                self.assertRaisesRegex(ValueError, "invalid instruction branch"),
            ):
                self.load_table(**fields)

    def test_table_geometry_requires_disjoint_complete_fields(self) -> None:
        full = (1 << 32) - 1
        # The largest possible pair of coverage masks must survive packing.
        wide = {**self.slot, "width": 32, "align": 1, "pieces": [[31, 0, 31, 0]]}
        isa = self.load_table(slots=[wide], mask=0)
        self.assertEqual(isa.encode("branch", [-1], 0), full)
        for slot, reason in (
            ({"align": 3}, "width or alignment"),
            ({"width": 33}, "width or alignment"),
            ({"width": -1}, "width or alignment"),
            ({"pieces": [[0, -1, 2, 1]]}, "invalid bit slice"),
            ({"pieces": [[1, 0, 2, 2]]}, "invalid bit slice"),
            ({"pieces": [[1, 0, 2, 1], [2, 2, 0, 0]]}, "overlapping"),
            ({"pieces": [[1, 1, 2, 2], [0, 0, 2, 2]]}, "overlapping"),
            ({"pieces": [[1, 1, 2, 2], [1, 1, 1, 1]]}, "overlapping"),
            ({"pieces": [[1, 1, 2, 2]]}, "incomplete operand"),
        ):
            with self.subTest(slot=slot), self.assertRaisesRegex(ValueError, reason):
                self.load_table(slots=[{**self.slot, **slot}])
        with self.assertRaisesRegex(ValueError, "incomplete instruction"):
            self.load_table(mask=0)

    def test_signed_target_guard_uses_displacement_in_both_directions(self) -> None:
        isa = self.load_table(guard="target == -2", requires=[["in", "target", [-2]]])
        word = isa.encode("branch", (98,), 100)
        self.assertEqual(word, 0b11)
        self.assertTrue(dialect.matches_encoding(isa.table["branch"], word))
        self.assertFalse(dialect.matches_encoding(isa.table["branch"], 0b01))
        with self.assertRaisesRegex(dialect.AsmError, "when"):
            isa.encode("branch", (102,), 100)

    def test_guards_compare_exact_signed_values_before_masking(self) -> None:
        isa = self.load_table(
            guard="selected displacement",
            requires=[["in", "target", [-2, 2, -2, 8, 1 << 80]], ["ne", "target", [2]]],
        )
        row = isa.table["branch"]
        for pc in (-1 << 180, 0, 1 << 180):
            with self.subTest(pc=pc):
                self.assertEqual(isa.encode("branch", [pc - 2], pc), 3)
                for delta in (-4, 0, 1, 2, 6, 16, 1 << 81):
                    with self.assertRaisesRegex(dialect.AsmError, "selected displacement"):
                        isa.encode("branch", [pc + delta], pc)
                for delta in (8, 1 << 80):
                    with self.assertRaisesRegex(dialect.AsmError, "outside"):
                        isa.encode("branch", [pc + delta], pc)
        self.assertEqual([dialect.matches_encoding(row, n) for n in range(4)], [False] * 3 + [True])

    def test_exclusion_cannot_accept_a_failed_field_read(self) -> None:
        isa = self.load_table(guard="target != 0", requires=[["ne", "target", [0]]])
        row = isa.table["branch"]
        self.assertTrue(dialect.matches_encoding(row, 3))
        with patch.object(dialect._encoding, "Insert", return_value=1 << 32):
            self.assertFalse(dialect.matches_encoding(row, 3))

    def test_aligned_displacement_bounds(self) -> None:
        for signed, low, high in ((True, -4, 2), (False, 0, 6)):
            with self.subTest(signed=signed):
                isa = self.load_table(slots=[{**self.slot, "signed": signed}])
                for delta in range(low, high + 1, 2):
                    self.assertEqual(isa.encode("branch", [100 + delta], 100), (delta >> 1) & 3)
                for delta in (low - 2, high + 2):
                    with self.assertRaisesRegex(dialect.AsmError, rf"outside \[{low}, {high}\]"):
                        isa.encode("branch", [100 + delta], 100)
                with self.assertRaisesRegex(dialect.AsmError, "not a multiple of 2"):
                    isa.encode("branch", [100 + low + 1], 100)

    def test_huge_operand_diagnostics_keep_source_context(self) -> None:
        isa = self.load_table()
        for operand, reason in (
            ("1 << 15000", r"\(15001 bits\) is outside"),
            ("(1 << 15000) + 1", r"\(15001 bits\) is not a multiple"),
            ("4", r"4 is outside \[-4, 2\]"),
        ):
            with (
                self.subTest(operand=operand),
                self.assertRaisesRegex(
                    dialect.AsmError, rf"bad\.s:1: branch: displacement {reason}"
                ),
            ):
                asm.Assembler(f"branch {operand}", "bad.s", isa=isa, text_base=0).assemble()

    def test_encoder_rejects_wrong_arity_and_boolean_inputs(self) -> None:
        isa = self.load_table()
        with self.assertRaisesRegex(dialect.AsmError, "operands"):
            isa.encode("branch", [], 0)
        with self.assertRaisesRegex(dialect.AsmError, "integer"):
            isa.encode("branch", [False], 0)
        with self.assertRaisesRegex(dialect.AsmError, "integer"):
            isa.encode("branch", [0], False)
        self.assertFalse(dialect.matches_encoding(isa.table["branch"], False))
