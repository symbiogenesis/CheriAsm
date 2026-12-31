# SPDX-License-Identifier: Apache-2.0
"""Exercise the generated expression machine with the ordinary host adapter."""

import sys
import unittest

from cheriasm import asm, dialect
from scripts import qualify_holdfast


class ExpressionTests(unittest.TestCase):
    def test_frozen_expression_results(self) -> None:
        # All operator pairs, signed arithmetic, first errors, and deferred faults.
        qualify_holdfast._check_expressions()

    def test_frame_cost_is_restored_after_a_group_and_a_reduction(self) -> None:
        # One outer level, one pending binary operator and two levels for
        # parentheses leave exactly limit - 5 prefixes before the cutoff.
        prefix = "+" * (sys.getrecursionlimit() - 5)
        group = f"({prefix}1)"
        isa = dialect.Dialect({})
        unit = asm.Assembler(f".byte 1 + {group} + {group}", isa=isa)
        self.assertEqual(unit.assemble()[0][0].data, b"\x03")
        with self.assertRaisesRegex(dialect.AsmError, "nested too deeply"):
            asm.Assembler(f".byte 1 + {group} + -{group}", isa=isa).assemble()

    def test_longest_prefix_keeps_the_unmatched_suffix(self) -> None:
        text = "0x" + "F" * 2048
        self.assertEqual(
            asm._lex(f"{text}>>0b+٠٢"),
            (("hex", text), ("op", ">>"), ("dec", "0"), ("name", "b"), ("op", "+"), ("dec", "٠٢")),
        )
        with self.assertRaisesRegex(ValueError, "cannot read '<1'"):
            asm._lex(text + "<1")

    def test_validate_the_whole_literal_before_encoding(self) -> None:
        isa = dialect.Dialect({})
        with self.assertRaisesRegex(dialect.AsmError, "expected a quoted string"):
            asm.Assembler('.ascii "\ud800" "second"', isa=isa)
        with self.assertRaisesRegex(dialect.AsmError, "surrogates not allowed"):
            asm.Assembler('.ascii "\ud800"', isa=isa)

    def test_string_runs_and_character_escapes_match(self) -> None:
        run = "雪" * 2048
        source = rf""".ascii "{run}\n\0\q"
.byte '\n', '\0', '\q'"""
        unit = asm.Assembler(source, isa=dialect.Dialect({}))
        self.assertEqual(unit.assemble()[0][0].data, run.encode() + b"\n\0q" * 2)
