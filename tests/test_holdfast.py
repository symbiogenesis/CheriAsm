# SPDX-License-Identifier: Apache-2.0
"""Check the opt-in encoding comparison without installing HoldFast."""

import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from cheriasm import dialect
from scripts import check_holdfast


class HoldFastTests(unittest.TestCase):
    def test_explicit_checkout_required(self) -> None:
        with TemporaryDirectory() as root, self.assertRaisesRegex(ValueError, "missing HoldFast"):
            check_holdfast.with_holdfast(dialect.Dialect({}), Path(root))

    def test_native_argument_conversion_rejects_wrapping(self) -> None:
        check_holdfast._check_abi("Fit", (32, 1, False, False, 2**64 - 1))
        for value in (-1, 2**64, 2**64 + 1, 2**128, False):
            with self.subTest(value=value), self.assertRaisesRegex(dialect.AsmError, "u64"):
                check_holdfast._check_abi("Fit", (32, 1, False, False, value))
            with self.subTest(value=value), self.assertRaisesRegex(dialect.AsmError, "u64"):
                check_holdfast._check_abi("Insert", (0, value, 1, 32, 128))
        with self.assertRaisesRegex(ValueError, "Boolean"):
            check_holdfast._check_abi("Fit", (32, 1, 1, False, 0))

    def test_split_jump_fields_detect_a_permuted_immediate(self) -> None:
        reference = dialect.load(check_holdfast.EXAMPLES / "dialect-table.json")
        row = reference.table["cjal"]
        rd, target = row.slots
        # Rotate bits 1..4. An all-ones value alone cannot distinguish the two layouts.
        pieces = tuple(piece for piece in target.pieces if piece != (24, 21, 4, 1))
        changed = replace(target, pieces=(*pieces, (24, 24, 1, 1), (23, 21, 4, 2)))
        candidate = dialect.Dialect({**reference.table, "cjal": replace(row, slots=(rd, changed))})
        with self.assertRaisesRegex(ValueError, "cjal"):
            check_holdfast.check(reference, candidate, "ret")
        with self.assertRaisesRegex(ValueError, "cjal"):
            check_holdfast.check(reference, reference, "ret", native=candidate)

    def test_comparison_detects_changed_words_and_refusals(self) -> None:
        reference = dialect.load(check_holdfast.EXAMPLES / "dialect-table.json")
        row = reference.table["addi"]
        rd, rs, immediate = row.slots
        for changed in (
            replace(row, word=row.word ^ 1),
            replace(row, slots=(rd, rs, replace(immediate, signed=False))),
        ):
            candidate = dialect.Dialect({**reference.table, "addi": changed})
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "addi"):
                check_holdfast.check(reference, candidate, "ret")
