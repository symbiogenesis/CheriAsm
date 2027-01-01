# SPDX-License-Identifier: Apache-2.0
"""Host operations and proof replay for the three CheriAsm packing paths.

The corpus generators and independent result checks live in src/holdfast/qualification.hf.
This adapter records expected exceptions, freezes digests, and selects toolchain backends.
"""

import hashlib
import itertools
import json
import operator
import platform
import struct
import sys
from collections.abc import Callable
from dataclasses import replace
from functools import cache
from pathlib import Path
from tempfile import TemporaryDirectory
from types import ModuleType
from typing import Never
from unittest.mock import patch

from cheriasm import __main__ as cli
from cheriasm import _encoding, _json, asm, dialect, image, pin
from scripts import _qualification
from scripts import check_holdfast as hf
from scripts import generate_holdfast as generate
from scripts.check_holdfast import PC
from scripts.generate_holdfast import digest as _digest

type Evaluator = Callable[..., int]
type Report = dict[str, int | str]
type Results = dict[str, dict[str, object]]
type Segment = tuple[int, int, str]
type Placement = tuple[int, int]
type Kinds = tuple[str, ...]
type Pieces = tuple[dialect._Piece, ...]
type Expansion = tuple[str, list[str], list[asm.Instr] | str]

_MAX_SIZE = sys.maxsize
_product = itertools.product
_replace = replace
_program = struct.Struct("<IIQQQQQQ")
_contains = operator.contains
_slice = slice
_repr = repr
_invalid = ValueError
_unicode_error = UnicodeEncodeError


def _shl(value: int, shift: int) -> int:
    return value << shift


def _only[T](value: T) -> tuple[T]:
    return (value,)


def _fail(message: str) -> Never:
    raise ValueError(message)


# Updating a table requires reviewing its changed rows and guard conventions.
TABLES = {
    "FreeHold": "1ee4e6d6bd072110987cfb65ad5f39b5a619a1f0c7866cf2aa84f54375387c04",
    "HoldFast": "21f4193822901bfa90a6e95e0946e7326ca107ed910dbdf2a811b77ed3824570",
}

# Frozen before migration with CheriAsm a7f56bf21582e847b714aa0778b107a7f7bd40a9.
PLAN_DIGEST = "a359b551b00987bb8a6fde12ab302995e909710fc8a27997ad2e8eadbe316c8e"
ELF_DIGESTS = {
    "copy.s": "79a0d055b62e27aafe1835423be452c2ec968eafafa7cec57ba3b083c995fc59",
    "packing.s": "fdb53c35a10d85d23aaa847d44de8de618c916bd1873bcb70d630207938bf6c5",
    "immediate.s": "ce969d1911039214a61f5e878f9b63e20a7219580bd160c4cc81fa86e4f330d8",
}


def _compact_json(value: object) -> str:
    return json.dumps(value, separators=(",", ":"))


class _Cases:
    """Count outcomes and check the original line format of each frozen corpus."""

    def __init__(self) -> None:
        self.digest = hashlib.sha256()
        self.accepted = self.refused = 0

    def add(self, line: str, *, refused: bool = False) -> None:
        self.digest.update(line.encode() + b"\n")
        if refused:
            self.refused += 1
        else:
            self.accepted += 1

    def observe[**P](
        self,
        error: type[Exception],
        diagnostic: Callable[[str], str],
        operation: Callable[P, str],
        /,
        *args: P.args,
        **kwargs: P.kwargs,
    ) -> None:
        """Run one observation and preserve the corpus-specific diagnostic format."""
        try:
            line = operation(*args, **kwargs)
        except error as exc:
            self.add(diagnostic(str(exc)), refused=True)
        else:
            self.add(line)

    def tagged[**P](
        self,
        errors: type[Exception] | tuple[type[Exception], ...],
        operation: Callable[P, object],
        /,
        *args: P.args,
        **kwargs: P.kwargs,
    ) -> None:
        """Record a tagged JSON result, catching only the expected diagnostics."""
        try:
            value = operation(*args, **kwargs)
        except errors as exc:
            self.add(_compact_json(("error", str(exc))), refused=True)
        else:
            self.add(_compact_json(("ok", value)))

    def check(self, label: str, expected: str, **counts: int) -> dict[str, int | str]:
        digest = self.digest.hexdigest()
        if digest != expected:
            raise ValueError(f"{label} changed: {digest}")
        return {"accepted": self.accepted, "refused": self.refused, **counts, "sha256": digest}


# Frozen before the ELF migration with CheriAsm 35fc5ab5a83227835b190a42025d93deef872ec7.
READER_DIGEST = "2e162cd51042051960540467990364474ea71f7dc182ac9b93deb54ec386243c"


# Frozen on CheriAsm 53686483c3a77c04cb54fd34e4c65c72003443d1.
LAYOUT_DIGEST = "d9fc82876fd4b4409b95c39956dc0f09301f08b94f1aad149cca3e7d9c59d47d"
SCANNER_DIGEST = "9d87336a047981c9b2436dc338045e756d4e208edbe1e833de063010cd52f5da"


# Frozen before migrating registers and operands at 5427338b131c40f69b217bd289992c40daf3404b.
REGISTER_DIGEST = "e90888b17ddf80c38cbb473ed60d467b0a24aed03d881db1b4448e8846b917a5"
OPERAND_DIGEST = "f4728f09ae411284e7a75c8548e9afc2a0734df3a03cb770739ff5e033a9a4e0"


def _check_registers(call: Evaluator | None = None) -> Report:
    return _qualification.CheckRegisters(call)


def _operand(unit: asm.Assembler, item: asm.AssemblyItem) -> tuple[str, bool]:
    try:
        return str(unit._operands("test", item, PC)), False
    except dialect.AsmError as error:
        return str(error), True


_check_operands = _qualification.CheckOperands


# Frozen on CheriAsm f84660a1bfaff7b4c289959ff39c5eac8afe8159.
DIRECTIVE_DIGEST = "9313d9b50581af606fc64a4a8078120e8e35798ee94ea1be391d26f1c3239c21"


_check_directives = _qualification.CheckDirectives
_check_layout = _qualification.CheckLayout


def _check_scanner(scan: dialect.Scanner | None = None) -> Report:
    return _qualification.CheckScanner(scan)


# Frozen from the quoted-string decoder at 0737610bd6263d295eadbb7c746c013e5c64ef2e.
LITERAL_DIGEST = "857425996b34139e34a732caeb2d7678dc5376a9fb718892c81156c3e3f67b65"


def _check_literals(isa: dialect.Dialect | None = None) -> Report:
    return _qualification.CheckLiterals(isa)


# Frozen on CheriAsm 8755a07a444cf47ff80516cb4fa3cf097083acf9.
EXPRESSION_DIGEST = "428b46f0bb1edf667c69a1d5485b840ac40cc805dd0575ed860795431456cde3"


def _check_expressions(isa: dialect.Dialect | None = None) -> Report:
    return _qualification.CheckExpressions(isa)


# Frozen before replacing the expression regex at 2996a86ee3d07fa1f472005aa9a9b279db58392e.
LEXER_DIGEST = "24dd86ff25afb2f264f8ec1dd58aa63e51d0c3d20fbe3f31085d94fbd7e43cc4"


def _check_lexer(lex: dialect.Lexer = asm._lex) -> Report:
    return _qualification.CheckLexer(lex)


# Captured with the bit-mask validator in 0f7d61b92bc315ad27abfb22edad18fac5e30b38.
FIELD_DIGEST = "e63a5f56343e1d237efd6214cf0da374d6aa1ab8e5ab3817cfb3bfb06712f32e"


_check_fields = _qualification.CheckFields


# Frozen on 4e35d6a7654195c275b2127ba7c211089feb74e3 before moving
# PC-relative operands and signed guard matching into HoldFast.
GUARD_DIGEST = "e5de57ddafa3d209abb18ec621b1e49237e297bda1583ff957328c32795d0516"


def _branch(isa: dialect.Dialect, target: int, pc: int) -> int | str:
    try:
        return isa.encode("b", [target], pc)
    except dialect.AsmError as exc:
        return exc.detail


_check_guards = _qualification.CheckGuards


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
ASSEMBLY_THEOREMS = (
    "definition_spec",
    "assignment_spec",
    "round_spec",
    "fill_spec",
    "truncation_spec",
)
LAYOUT_THEOREMS = (
    "advance_spec",
    "padding_spec",
    "padding_minimal",
    "header_spec",
    "slot_start_spec",
)


# Frozen with CheriAsm e10e166596b6064c31cc49506ac0f98e81c33f81.
ASSEMBLY_DIGEST = "b4c2f43fba548e5b1e693b371ed154849aa5f98ea607aba29491a4907769e4b7"


_check_assembly = _qualification.CheckAssembly


def _compare_assembly(
    call: Callable[..., int],
    run: Callable[[], dict[str, int | str]],
    expected: set[str],
    target: ModuleType = asm,
) -> dict[str, int | str]:
    """Compare each distinct binding call with its HoldFast evaluation."""
    domain = "ELF" if target is image else "assembly"
    seen: set[str] = set()

    @cache
    def check(name: str, *args: int) -> int:
        generated = getattr(_encoding, name)(*args)
        evaluated = call(name, *args)
        # The evaluator checks each declared Nat/bool result. Preserve that distinction
        # for assembly width checks too, since Python considers True and 1 equal.
        if (
            type(generated) not in (int, bool)
            or type(generated) is not type(evaluated)
            or generated != evaluated
        ):
            raise RuntimeError(f"{domain} evaluator mismatch for {name}{args}")
        seen.add(name)
        return generated

    class Compared:
        def __getattr__(self, name: str) -> Callable[..., int]:
            return lambda *args: check(name, *args)

    # Previous table checks must not hide field decisions from the observer.
    if target is dialect:
        dialect._slot_start.cache_clear()
        dialect._reserve.cache_clear()
    with patch.object(target, "_encoding", Compared()):
        results = run()
    if seen != expected:
        coverage = "ELF policy" if target is image else "assembly"
        raise ValueError(f"incomplete {coverage} coverage: {sorted(seen)}")
    results["distinct_calls"] = check.cache_info().currsize
    return results


def _compare_modules(
    run: Callable[[], dict[str, int | str]],
    *modules: tuple[Callable[..., int], set[str]],
    target: ModuleType = asm,
) -> dict[str, int | str]:
    """Use the expected functions of each module to select their evaluator."""
    bindings = {name: call for call, names in modules for name in names}

    def evaluate(name: str, *args: int) -> int:
        if name not in bindings:
            raise RuntimeError(f"unexpected assembly binding {name}")
        return bindings[name](name, *args)

    return _compare_assembly(evaluate, run, set(bindings), target)


# Frozen from the struct-based writer at 0737610bd6263d295eadbb7c746c013e5c64ef2e.
WRITER_DIGEST = "da0c7ffa32adb0441e10360ed130e2eb966c8b06540e4369eac75fbf52253962"


_check_writer = _qualification.CheckWriter
_check_readers = _qualification.CheckReaders


ELF_THEOREMS = (
    "load_extent",
    "instruction_end",
    "carrier_spec",
    "carrier_bounds",
    "word_fields",
    "program_fields",
)


def _compare_elf(call: Evaluator, *, writer: bool) -> Report:
    return _qualification.CompareElf(call, writer)


# Capture output operands and the first diagnostic, including reversed branches.
PSEUDO_DIGEST = "a4b0c5f0d684868be6aed326b7dcd085c1b8c1b6491d7299c9cfa35802d794a4"


def _expand(unit: asm.Assembler, item: asm.AssemblyItem) -> list[asm.Instr] | str:
    try:
        return asm.PSEUDO_INSTRUCTIONS[item.text](unit, item, PC)
    except dialect.AsmError as error:
        return str(error)


def _check_pseudos(call: Evaluator | None = None) -> Report:
    return _qualification.CheckPseudos(call)


_replay = _qualification.Replay


def _check_immediates(call: Evaluator | None = None) -> Report:
    return _qualification.CheckImmediates(call)


def _load(name: str, data: bytes) -> dialect.Dialect:
    if _digest(data) != TABLES[name]:
        raise ValueError(f"{name} dialect differs from the reviewed table")
    with TemporaryDirectory(prefix="cheriasm-table-") as directory:
        path = Path(directory) / "dialect-table.json"
        path.write_bytes(data)
        return dialect.load(path)


_boundaries = _qualification.Boundaries
_sweep = _qualification.Sweep


class ELFMismatch(ValueError):
    """The selected encoders produced distinct complete images."""


def _elf_mismatch() -> Never:
    raise ELFMismatch("encoder produced a different ELF")


_check_elf = _qualification.CheckElf
_change = _qualification.Change
_check_native_vector = _qualification.CheckNativeVector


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
    consumers = {"FreeHold": freehold, "HoldFast": root}
    paths = {
        **{name: base / "tools/generated/dialect-table.json" for name, base in consumers.items()},
        **{name: hf.EXAMPLES / name for name in ELF_DIGESTS},
        **{
            path.name: path
            for path in (Path(m.__file__) for m in (cli, _json, asm, dialect, image, pin))
        },
        **{name: generate.output_path(name) for name in generate.OUTPUTS},
        **{
            f"toolchain/{name}": root / "tools/toolchain" / name
            for name in (
                "__init__.py",
                "parser.py",
                "pure_host.py",
                "surface_host.py",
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
                "assembly.hf",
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
                "sync.py",
            )
        },
    }
    data = {name: path.read_bytes() for name, path in paths.items()}
    revision = hf._checked_revision(root, data["holdfast-revision"])
    tables = {name: _load(name, data[name]) for name in consumers}
    generate.check(root, data)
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
    slices = (layout, {"FieldSpan", "StartSlot", "ReserveSlice", "MatchFixed"})
    fields = _compare_modules(
        _check_fields, slices, (layout, {"FenceFixed", "FenceWidth", "FenceLow"}), target=dialect
    )
    expression, expr_translation = hf._evaluator(root, data["expression.hf"])
    guards = _compare_modules(
        _check_guards,
        (pure.call, {"Fit", "Insert"}),
        slices,
        (layout, {"PowerOfTwo", "SliceRadix", "ValidGuard"}),
        (expression, {"ReadOperand", "SignedValue", "Permit", "OperandLimits", "Displacement"}),
        target=dialect,
    )
    scanner, scan_translation = hf._evaluator(root, data["scanner.hf"])
    _qualification.CheckScannerRoles(scanner)
    assembly, assembly_translation = hf._evaluator(root, data["assembly.hf"])
    symbols = (assembly, {"SymbolSource"})
    arithmetic = (expression, {"ExprStep", "ExprUnary", "ExprBinary"})
    unescape = (scanner, {"Unescape"})
    # Every corpus constructing an Assembler validates its two base addresses.
    widths = (pure.call, {"FitsUnsigned"})
    expressions = _compare_modules(_check_expressions, widths, arithmetic, unescape, symbols)
    replay("Expression", expr_translation, EXPRESSION_THEOREMS)

    registers, register_translation = hf._evaluator(root, data["registers.hf"])
    aliases = _check_registers(registers)
    operands, operand_translation = hf._evaluator(root, data["operands.hf"])
    _qualification.CheckSlotKinds(operands)

    parsed = _compare_modules(
        _check_operands,
        widths,
        (operands, {"OperandArity", "ScalarOperand", "MemoryOperand"}),
        arithmetic,
        symbols,
    )
    replay("Operands", operand_translation, OPERAND_THEOREMS)

    directive, directive_translation = hf._evaluator(root, data["directives.hf"])

    actions = (directive, {"Directive", "NameCount"})
    scan = (scanner, {"ScanStep", "ScanEnd"})
    directives = _compare_modules(
        _check_directives, widths, actions, scan, (scanner, {"LiteralBounds"})
    )
    positions = _compare_modules(
        _check_layout,
        widths,
        actions,
        (layout, {"Place", "PlaceAligned"}),
        (expression, {"ExprStep", "ExprUnary"}),
    )
    replay("Layout", placement_translation, LAYOUT_THEOREMS)
    replay("Directives", directive_translation, DIRECTIVE_THEOREMS)
    units = _compare_modules(
        _check_assembly,
        widths,
        actions,
        arithmetic,
        symbols,
        (layout, {"Place", "PlaceAligned"}),
        (
            assembly,
            {"Definition", "AssignmentIndex", "NextPass", "DataSpan", "DataBits", "PaddingWords"},
        ),
    )
    replay("Assembly", assembly_translation, ASSEMBLY_THEOREMS)
    scanning = _compare_modules(_check_scanner, scan)
    literals = _compare_modules(
        _check_literals, widths, (scanner, {"LiteralBounds", "LiteralEscape"})
    )
    if native._scanner is None or native._literal is None:
        raise ValueError("native scanner or string decoder unavailable")
    native_literals = _check_literals(native)
    native_scanning = _check_scanner(native._scanner)
    if native._lexer is None:
        raise ValueError("native expression lexer unavailable")
    lexer, lexer_translation = hf._evaluator(root, data["lexer.hf"])
    _qualification.CheckTransitions(lexer)
    lexing = _check_lexer()
    native_lexing = _check_lexer(native._lexer)
    native_expressions = _check_expressions(native)
    results = _qualification.CompareTables(tables, pure, native, data)
    _controls(root, first, pure, data)
    hf._checked_revision(root, data["holdfast-revision"])
    for name, path in paths.items():
        if path.read_bytes() != data[name]:
            raise ValueError(f"{name} changed during qualification")
    return {
        "schema": "cheriasm-packing/11",
        "holdfast_revision": revision,
        "fields": fields,
        "guards": guards,
        "expressions": expressions,
        "expression_theorems": EXPRESSION_THEOREMS,
        "layout": positions,
        "assembly": units,
        "assembly_theorems": ASSEMBLY_THEOREMS,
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
            "assembly_gallina": _digest(assembly_translation.encode()),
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
