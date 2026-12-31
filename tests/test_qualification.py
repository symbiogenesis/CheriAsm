# SPDX-License-Identifier: Apache-2.0
"""Qualification controls that run without installing either consumer."""

import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from cheriasm import _encoding, asm, dialect
from scripts import check_holdfast as hf
from scripts import generate_holdfast as generate
from scripts import qualify_holdfast as qualification


class QualificationTests(unittest.TestCase):
    def test_qualification_requires_exact_holdfast_checkout(self) -> None:
        pin = (hf.SCRIPTS / "holdfast-revision").read_bytes()
        self.assertRegex(pin, rb"^[0-9a-f]{40}\n\Z")
        for malformed in (b"G" + pin[1:], pin[:-1], pin + b"\n", pin[:20] + b"\n"):
            with self.subTest(pin=malformed), self.assertRaisesRegex(ValueError, "revision pin"):
                hf._checked_revision(Path.cwd(), malformed)
        for head in (b"\n" + b"0" * 40 + b"\n", b"subdir/\n" + pin):
            with (
                patch.object(hf.subprocess, "check_output", return_value=head),
                self.assertRaisesRegex(ValueError, "checkout root"),
            ):
                hf._checked_revision(Path.cwd(), pin)
        for status in (b"M  tools/source.py\n", b"?? tools/new.py\n", b" M tools/source.py\n"):
            with (
                patch.object(hf.subprocess, "check_output", side_effect=[b"\n" + pin, status]),
                self.assertRaisesRegex(ValueError, "uncommitted"),
            ):
                hf._checked_revision(Path.cwd(), pin)
        with patch.object(hf.subprocess, "check_output", side_effect=[b"\n" + pin, b""]):
            self.assertEqual(hf._checked_revision(Path.cwd(), pin), pin[:-1].decode())

    def test_checked_in_bindings_and_immediate_sequences(self) -> None:
        artifact = generate.TARGET.read_bytes()
        for name in generate.SOURCES:
            digest = qualification._digest((generate.HOLDFAST / name).read_bytes())
            self.assertIn(f"# {name} sha256 {digest}\n".encode(), artifact)
        with (
            patch.object(generate, "render", return_value=artifact),
            self.assertRaisesRegex(ValueError, "stale HoldFast"),
        ):
            generate.check(Path.cwd(), {}, artifact + b"\n")
        qualification._check_immediates()

    def test_signed_guard_oracle_rejects_changed_matching(self) -> None:
        report = qualification._check_guards()
        for key in ("accepted", "refused", "matched"):
            self.assertGreater(int(report[key]), 0)
        with (
            patch.object(_encoding, "Permit", return_value=0),
            self.assertRaisesRegex(ValueError, "guard validation changed"),
        ):
            qualification._check_guards()

    def test_register_and_operand_plans(self) -> None:
        self.assertEqual(qualification._check_registers()["names"], 223)
        with self.assertRaisesRegex(ValueError, "register evaluator mismatch"):
            qualification._check_registers(lambda *_: 0)
        with (
            patch.dict(dialect.REGISTERS, {"cfp": 9}),
            self.assertRaisesRegex(ValueError, "register tables changed"),
        ):
            qualification._check_registers()
        report = qualification._check_operands()
        self.assertEqual((report["accepted"], report["refused"]), (477, 194))
        with (
            patch.object(_encoding, "MemoryOperand", return_value=1),
            self.assertRaisesRegex(ValueError, "operand result changed"),
        ):
            qualification._check_operands()
        with self.assertRaisesRegex(ValueError, "invalid register entry"):
            dialect._bank(lambda _: 1)
        with self.assertRaisesRegex(ValueError, "invalid register entry"):
            dialect._bank(lambda _: 4096 * 97)
        self.assertEqual(dialect._slot_kinds(8), ("imm", "reg"))
        self.assertEqual(dialect._slot_kinds(9), ("reg",))
        self.assertEqual(dialect._slot_kinds(10), ("reg", "reg", "imm"))
        self.assertEqual(dialect._slot_kinds(11), ())
        for invalid in (0, 12):
            with self.assertRaisesRegex(ValueError, "invalid HoldFast slot kind"):
                dialect._slot_kinds(invalid)

    def test_layout_limits_and_scanner_diagnostics(self) -> None:
        for run, names in (
            (qualification._check_layout, {"Place", "PlaceAligned", "Directive"}),
            (qualification._check_directives, {"Directive", "ScanStep", "ScanEnd"}),
            (qualification._check_scanner, {"ScanStep", "ScanEnd"}),
        ):
            with self.subTest(names=names):
                report = run()
                self.assertGreater(int(report["accepted"]), 0)
                self.assertGreater(int(report["refused"]), 0)
                with self.assertRaisesRegex(RuntimeError, "assembly evaluator mismatch"):
                    qualification._compare_assembly(lambda *_: -1, run, names)
        with (
            patch.object(_encoding, "PowerOfTwo", return_value=1),
            self.assertRaisesRegex(ValueError, "layout result changed"),
        ):
            qualification._check_layout()
        with (
            patch.object(_encoding, "ScanEnd", return_value=5),
            self.assertRaisesRegex(ValueError, "scanner result changed"),
        ):
            qualification._check_scanner()

    def test_selected_scanner_is_used_for_both_comments_and_fields(self) -> None:
        scan = Mock(side_effect=asm._groups)
        isa = dialect.Dialect({}, _scanner=scan)
        unit = asm.Assembler('.asciz "x,#", "y" // ignored', isa=isa)
        self.assertEqual(unit.items[0].payload, b"x,#\0y\0")
        self.assertEqual([args.args[1] for args in scan.call_args_list], [True, False])

    def test_labels_and_operand_names_share_the_expression_alphabet(self) -> None:
        for code in (*range(128), 0xA0, 0x3BB, 0x660, 0xD800):
            c = chr(code)
            starts = c.isascii() and (c.isalpha() or c in "_.$")
            continues = starts or "0" <= c <= "9"
            self.assertEqual(asm.LABEL_RE.fullmatch(c + ":") is not None, starts)
            self.assertEqual(asm._MEMORY.fullmatch(f"({c})") is not None, continues)
            self.assertEqual(asm._INDEX.fullmatch(f"x1[{c}]") is not None, continues)

    def test_expression_lexer_preserves_spelling_and_diagnostics(self) -> None:
        report = qualification._check_lexer()
        self.assertGreater(int(report["accepted"]), 0)
        self.assertGreater(int(report["refused"]), 0)
        self.assertEqual(
            asm._lex("0x+٠٢"), (("dec", "0"), ("name", "x"), ("op", "+"), ("dec", "٠٢"))
        )
        with self.assertRaisesRegex(ValueError, "lexer result changed"):
            qualification._check_lexer(lambda _: ())

    def test_selected_lexer_is_used_for_constant_dependencies_and_values(self) -> None:
        lexer = Mock(side_effect=asm._lex)
        unit = asm.Assembler(
            ".equ x, y+1\n.equ y, 3\n.word x", isa=dialect.Dialect({}, _lexer=lexer)
        )
        self.assertEqual(unit.assemble()[0][0].data, b"\x04\0\0\0")
        self.assertEqual([args.args[0] for args in lexer.call_args_list[:2]], ["y+1", "3"])
        self.assertIn("x", [args.args[0] for args in lexer.call_args_list])

    def test_string_decoder_and_refusal(self) -> None:
        qualification._check_literals()
        with (
            patch.object(_encoding, "Unescape", return_value=0),
            self.assertRaisesRegex(ValueError, "quoted string result changed"),
        ):
            qualification._check_literals()
        literal = Mock(side_effect=[b"", b"hi", None])
        isa = dialect.Dialect({}, _literal=literal)
        unit = asm.Assembler('.asciz "1", "2"', isa=isa)
        self.assertEqual(unit.items[0].payload, b"\0hi\0")
        with self.assertRaisesRegex(dialect.AsmError, "expected a quoted string"):
            asm.Assembler('.ascii "3"', isa=isa)
        self.assertEqual(literal.call_count, 3)

    def test_elf_writer_preserves_complete_records(self) -> None:
        result = qualification._check_writer()
        self.assertEqual(result["images"], 513)
        with self.assertRaisesRegex(RuntimeError, "ELF evaluator mismatch"):
            qualification._compare_elf(lambda *_: 0, writer=True)
        with (
            patch.object(_encoding, "SymbolRecord", return_value=0),
            self.assertRaisesRegex(ValueError, "ELF writer result changed"),
        ):
            qualification._check_writer()

    def test_elf_readers_preserve_results_and_refusal_order(self) -> None:
        result = qualification._check_readers()
        self.assertGreater(int(result["accepted"]), 0)
        self.assertGreater(int(result["refused"]), 0)
        with (
            patch.object(_encoding, "Carrier", return_value=0),
            self.assertRaisesRegex(ValueError, "ELF reader result changed"),
        ):
            qualification._check_readers()
        with self.assertRaisesRegex(RuntimeError, "ELF evaluator mismatch"):
            qualification._compare_elf(lambda *_: 0, writer=False)

    def test_fixed_pseudos_preserve_expansion_and_diagnostic_order(self) -> None:
        qualification._check_pseudos()
        with self.assertRaisesRegex(ValueError, "pseudoinstruction evaluator mismatch"):
            qualification._check_pseudos(lambda *_: 0)
        for invalid in (0, 0x123, 0x10000, 0x1117, 0x1440, 0x1180):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "HoldFast"):
                asm._fixed(invalid)

    def test_repeated_pseudoinstructions_have_distinct_operand_lists(self) -> None:
        unit = asm.Assembler("", isa=dialect.Dialect({}))
        for name, expected in (("nop", [0, 0, 0]), ("ret", [0, 1, 0])):
            item = asm.AssemblyItem("insn", 1, ".text", text=name)
            first = unit._expand(item, 0)
            first[0][1].clear()
            self.assertEqual(unit._expand(item, 4)[0][1], expected)

    def test_plan_mismatch_and_broken_register_dependencies_are_detected(self) -> None:
        with self.assertRaisesRegex(ValueError, "li evaluator mismatch"):
            qualification._check_immediates(lambda *_: _encoding.Load(1))
        with self.assertRaisesRegex(ValueError, "uninitialized"):
            qualification._replay([("addiw", [7, 7, 1])])
        for invalid in (0, 8, 1 << (23 * 8)):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "HoldFast"):
                list(asm._instructions(7, invalid))

    def test_generated_binding_is_the_only_default_packing_path(self) -> None:
        isa = dialect.load(hf.EXAMPLES / "dialect-table.json")
        with (
            patch.object(_encoding, "Fit", wraps=_encoding.Fit) as fit,
            patch.object(_encoding, "Insert", wraps=_encoding.Insert) as insert,
        ):
            word = isa.encode("lc", [1, 0, 2], 0)
            self.assertEqual(fit.call_count, 3)
            count = insert.call_count
            self.assertGreaterEqual(count, 3)
            self.assertTrue(dialect.matches_encoding(isa.table["lc"], word))
            self.assertGreater(insert.call_count, count)
        with (
            patch.object(_encoding, "Fit", return_value=32),
            self.assertRaisesRegex(dialect.AsmError, "outside"),
        ):
            isa.encode("lc", [1, 0, 2], 0)

    def test_table_identity_is_consumer_specific(self) -> None:
        raw = (hf.EXAMPLES / "dialect-table.json").read_bytes()
        self.assertIn("addi", qualification._load("FreeHold", raw).table)
        for name, data in (("HoldFast", raw), ("FreeHold", raw + b"\n")):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "reviewed table"):
                qualification._load(name, data)

    def test_direct_assembler_uses_selected_planner_for_layout_and_emission(self) -> None:
        isa = dialect.load(hf.EXAMPLES / "dialect-table.json")
        program = "li x7, 0x74268ffdefff\nla c8, . + 2048"
        planner = Mock(
            side_effect=lambda name, *_: (
                _encoding.Load(0) if name == "Load" else _encoding.Address(False, 0)
            )
        )
        packer = Mock(side_effect=lambda name, *args: getattr(_encoding, name)(*args))
        selected = hf._EvaluatedDialect(isa.table, packer, planner)
        result = hf.assemble(selected, program)
        self.assertEqual(result, hf.assemble(isa, "li x7, 0\nla c8, ."))
        self.assertNotEqual(result, hf.assemble(isa, program))
        self.assertEqual({args.args[0] for args in planner.call_args_list}, {"Load", "Address"})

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

    def test_proofs_require_one_matching_module(self) -> None:
        for text in (b"", b"module Elf;", b"module Encoding;\nmodule Encoding;"):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "proof module"):
                hf._prove("", b"", text)

    def test_negative_control_rejects_an_unrelated_failure_or_survival(self) -> None:
        inputs = {
            "encoding.hf": (hf.HOLDFAST / "encoding.hf").read_bytes(),
            "proofs/encoding.hf": (hf.PROOFS / "encoding.hf").read_bytes(),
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
