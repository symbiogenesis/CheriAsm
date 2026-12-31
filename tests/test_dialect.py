# SPDX-License-Identifier: Apache-2.0
"""Exercise the table schema and agreement between encoding and matching."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import override
from unittest.mock import patch

from cheriasm import asm, dialect
from tests.test_support import load_single_row


class DialectTests(unittest.TestCase):
    @override
    def setUp(self) -> None:
        self.path = Path(self.enterContext(TemporaryDirectory())) / "table.json"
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
        return load_single_row(self.path, "branch", row)

    def test_header_error_priority(self) -> None:
        for version, count, reason in (
            (-1, 0, "requires dialect table version 1"),
            (2, 1, "requires dialect table version 1"),
            (1, -1, "inconsistent instruction count"),
            (1, 2, "inconsistent instruction count"),
            (1, 1, "generated fence duplicates"),
        ):
            with (
                self.subTest(version=version, count=count),
                self.assertRaisesRegex(ValueError, reason),
            ):
                header = {"version": version, "admitted": count}
                self.path.write_text(json.dumps({"header": header, "rows": {"fence": {}}}))
                dialect.load(self.path)

    def test_piece_checks_coordinates_before_reporting_length(self) -> None:
        for piece in ([False], [1, 0, 2, 1, False]):
            with self.subTest(piece=piece), self.assertRaisesRegex(ValueError, "expected int"):
                self.load_table(slots=[dict(self.slot, pieces=[piece])])

    def test_fence_matches_only_the_authored_pattern(self) -> None:
        isa = self.load_table()
        row = isa.table["fence"]
        for pred in range(16):
            for succ in range(16):
                expected = (pred << 24) | (succ << 20) | 15
                self.assertEqual(isa.encode("fence", [pred, succ], 0), expected)
                self.assertTrue(dialect.matches_encoding(row, expected))
        for bit in (*range(20), *range(28, 33)):
            self.assertFalse(dialect.matches_encoding(row, 15 ^ (1 << bit)))
        self.assertFalse(dialect.matches_encoding(row, 15 - (1 << 32)))

    def test_row_checks_precede_field_errors(self) -> None:
        for fields, reason in (
            ({"word": -1}, "invalid fixed bits"),
            ({"word": 1}, "invalid fixed bits"),
            ({"mask": -1}, "invalid fixed bits"),
            ({"mask": 1 << 32}, "invalid fixed bits"),
            ({"mask": 0xFFFF_FFFF, "signature": ["unknown"], "slots": []}, "operand signature"),
            ({"slots": [{**self.slot, "name": "", "width": 0}]}, "ambiguous operand name"),
            (
                {"slots": [self.slot, {**self.slot, "align": -1}], "signature": ["sym", "sym"]},
                "ambiguous operand name",
            ),
        ):
            with self.subTest(fields=fields), self.assertRaisesRegex(ValueError, reason):
                self.load_table(**fields)
        for guard in (["other", "target", [2]], ["in", "missing", [2]], ["ne", "target", []]):
            with (
                self.subTest(guard=guard),
                self.assertRaisesRegex(ValueError, "invalid operand constraint"),
            ):
                self.load_table(requires=[guard])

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

    def test_shared_slot_geometry_preserves_name_checks(self) -> None:
        self.load_table()
        for name in ("target", ""):
            other = {**self.slot, "name": name, "pieces": [[3, 2, 2, 1]]}
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "ambiguous operand"):
                self.load_table(
                    mask=0xFFFF_FFF0, slots=[self.slot, other], signature=["sym", "sym"]
                )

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

    def test_guards_read_independent_slots_of_a_memory_operand(self) -> None:
        # The sign bit lies below the base register, the remaining offset bit above.
        offset = dict(self.slot, kind="imm", name="offset", pieces=[[0, 0, 2, 2], [2, 2, 1, 1]])
        base = {
            "kind": "reg",
            "name": "base",
            "width": 1,
            "signed": False,
            "align": 1,
            "pieces": [[1, 1, 0, 0]],
        }
        isa = self.load_table(
            mask=0xFFFF_FFF8,
            signature=["mem"],
            slots=[offset, base],
            requires=[["ne", "base", [0]], ["in", "offset", [-4, 2]]],
        )
        row = isa.table["branch"]
        self.assertEqual([n for n in range(8) if dialect.matches_encoding(row, n)], [3, 6])
        self.assertEqual(isa.encode("branch", [-4, 1], 0), 3)
        self.assertEqual(isa.encode("branch", [2, 1], 0), 6)
        with self.assertRaisesRegex(dialect.AsmError, "base"):
            isa.encode("branch", [2, 0], 0)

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
