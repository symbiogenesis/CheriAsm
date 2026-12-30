# SPDX-License-Identifier: Apache-2.0
"""Check the opt-in encoding comparison without installing HoldFast."""

import unittest
from contextlib import redirect_stderr
from dataclasses import replace
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cheriasm import dialect, image
from scripts import assemble_holdfast, check_holdfast


class HoldFastTests(unittest.TestCase):
    def test_explicit_checkout_required(self) -> None:
        with TemporaryDirectory() as root, self.assertRaisesRegex(ValueError, "missing HoldFast"):
            check_holdfast.with_holdfast(dialect.Dialect({}), Path(root))

    def test_native_argument_conversion_rejects_wrapping(self) -> None:
        check_holdfast._check_abi((0, 32, 1, False, False, 2**64 - 1))
        for value in (-1, 2**64, 2**64 + 1, 2**128, False):
            with self.subTest(value=value), self.assertRaisesRegex(dialect.AsmError, "u64"):
                check_holdfast._check_abi((0, 32, 1, False, False, value))
            with self.subTest(value=value), self.assertRaisesRegex(dialect.AsmError, "u64"):
                check_holdfast._check_abi((value, 32, 1, True, False, 0))
        with self.assertRaisesRegex(ValueError, "Boolean"):
            check_holdfast._check_abi((0, 32, 1, 1, False, 0))

    def test_native_operand_is_one_vector_and_one_call(self) -> None:
        isa = dialect.load(check_holdfast.EXAMPLES / "dialect-table.json")
        _, slot = isa.table["cjal"].slots
        fields = check_holdfast._geometry(slot)
        self.assertEqual(len(fields), len(slot.pieces) * 3)
        self.assertGreater(len(fields), 3)
        self.assertIs(fields, check_holdfast._geometry(slot))

        def spy(*args: object) -> int:
            calls.append(args)
            return 3

        calls: list[tuple[object, ...]] = []
        selected = check_holdfast._NativeDialect(isa.table, spy)
        self.assertEqual(selected._insert_operand(3, slot, -2), 3)
        self.assertEqual(calls, [(fields, 3, 1 << slot.width, 2, True, True, 2)])
        for result, reason in ((1 << 32, "outside"), ((1 << 32) + 1, "bit slice")):
            candidate = replace(selected, pack=lambda *_, result=result: result)
            with self.assertRaisesRegex((dialect.AsmError, ValueError), reason):
                candidate._insert_operand(3, slot, 1 << 21)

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


class HoldFastCommandTests(unittest.TestCase):
    def test_requested_encoder_writes_the_elf(self) -> None:
        table = check_holdfast.EXAMPLES / "dialect-table.json"
        isa = dialect.load(table)
        # A distinct legal bit pattern exposes a silent return to the bootstrap dialect.
        changed = replace(isa.table["addi"], word=0x1B)
        selected = dialect.Dialect({**isa.table, "addi": changed})
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source, output = root / "input.s", root / "out.elf"
            source.write_bytes(b"addi x14, x0, 8")
            args = [
                str(source),
                "--table",
                str(table),
                "-o",
                str(output),
                "--holdfast-root",
                directory,
            ]
            for backend, options in (("with_holdfast", []), ("with_native", ["--native"])):
                with (
                    self.subTest(backend=backend),
                    patch.object(assemble_holdfast, backend, return_value=selected) as encoder,
                ):
                    output.write_bytes(b"old")
                    assemble_holdfast.main([*args, *options])
                    encoder.assert_called_once()
                    loads = image.read_fixed_loads(output.read_bytes())
                    self.assertEqual(loads.executable_image().word(loads.entry), 0x0080071B)

    def test_invalid_requests_preserve_inputs_and_output(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source, table, output = root / "input.s", root / "table.json", root / "out.elf"
            source.write_bytes(b"ret")
            table.write_bytes((check_holdfast.EXAMPLES / "dialect-table.json").read_bytes())
            output.write_bytes(b"keep")
            args = [str(source), "--table", str(table), "--holdfast-root", directory]
            for target, options, reason in (
                (source, [], "output must differ"),
                (table, [], "output must differ"),
                (output, ["--section-limit", "0"], "must be positive"),
                (output, ["--native", "--prove"], "not allowed"),
                (output, [], "missing HoldFast toolchain"),
            ):
                before = target.read_bytes()
                errors = StringIO()
                with (
                    self.subTest(reason=reason, target=target),
                    redirect_stderr(errors),
                    self.assertRaises(SystemExit) as failure,
                ):
                    assemble_holdfast.main([*args, "-o", str(target), *options])
                self.assertEqual(failure.exception.code, 2)
                self.assertIn(reason, errors.getvalue())
                self.assertEqual(target.read_bytes(), before)
