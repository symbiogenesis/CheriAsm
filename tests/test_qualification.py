# SPDX-License-Identifier: Apache-2.0
"""Qualification controls that run without installing either consumer."""

import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from cheriasm import dialect
from scripts import check_holdfast as hf
from scripts import qualify_holdfast as qualification


class QualificationTests(unittest.TestCase):
    def test_table_identity_is_consumer_specific(self) -> None:
        raw = (hf.EXAMPLES / "dialect-table.json").read_bytes()
        self.assertIn("addi", qualification._load("FreeHold", raw).table)
        for name, data in (("HoldFast", raw), ("FreeHold", raw + b"\n")):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "reviewed table"):
                qualification._load(name, data)

    def test_boundary_inputs_and_independent_readback(self) -> None:
        isa = dialect.load(hf.EXAMPLES / "dialect-table.json")
        slot = isa.table["beq"].slots[-1]
        cases = qualification._boundaries(slot)
        for value in (-4096, 2, 32, 2048, 4094):
            self.assertTrue(cases[value])
        for value in (-4098, -1, 1, 4096):
            self.assertFalse(cases[value])
        args = [1, 2, qualification.PC - 4096]
        word = isa.encode("beq", args, qualification.PC)
        qualification._read_back(isa.table["beq"], word, args)
        with self.assertRaisesRegex(ValueError, "read back"):
            qualification._read_back(isa.table["beq"], word ^ (1 << 31), args)

    def test_changed_encoder_fails_both_word_and_elf_checks(self) -> None:
        isa = dialect.load(hf.EXAMPLES / "dialect-table.json")
        row = isa.table["addi"]
        reference = dialect.Dialect({"addi": row})
        changed = dialect.Dialect({"addi": replace(row, word=row.word ^ 1)})
        with self.assertRaisesRegex(ValueError, "addi"):
            qualification._sweep(reference, reference, changed)
        with self.assertRaises(qualification.ELFMismatch):
            qualification._check_elf(reference, reference, changed, "addi x14, x0, 8")
        with self.assertRaisesRegex(ValueError, "empty"):
            qualification._sweep(dialect.Dialect({}), reference, changed)

    def test_negative_control_rejects_an_unrelated_failure_or_survival(self) -> None:
        inputs = {
            name: (hf.SCRIPTS / name).read_bytes() for name in ("encoding.hf", "EncodingProofs.v")
        }
        isa = dialect.Dialect({})
        mutated = Mock()
        mutated.call.return_value = 4096
        with (
            patch.object(hf, "_prepare_pure", return_value=(mutated, "test")),
            patch.object(hf, "_prove") as replay,
        ):
            replay.side_effect = RuntimeError("compiler unavailable")
            with self.assertRaisesRegex(RuntimeError, "compiler unavailable"):
                qualification._controls(Path.cwd(), isa, isa, inputs)
            replay.side_effect = None
            with self.assertRaisesRegex(ValueError, "proof accepted"):
                qualification._controls(Path.cwd(), isa, isa, inputs)
