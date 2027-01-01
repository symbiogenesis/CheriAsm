# SPDX-License-Identifier: Apache-2.0
"""Host operations and reviewed baselines for the three CheriAsm packing paths.

The HoldFast driver in src/holdfast/qualification.hf checks the corpora, runs the
proofs and builds the report. This adapter captures exceptions and observes calls.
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

type Evaluator = Callable[..., int]
type Report = dict[str, int | str]
type CorpusRunner = Callable[[], Report]
type Arguments = tuple[int, ...]
type Summary = dict[str, object]
type Results = dict[str, dict[str, object]]
type Segment = tuple[int, int, str]
type Placement = tuple[int, int]
type Kinds = tuple[str, ...]
type Theorems = tuple[str, ...]
type Pieces = tuple[dialect._Piece, ...]
type Expansion = tuple[str, list[str], list[asm.Instr] | str]

_MAX_SIZE = sys.maxsize
_product = itertools.product
_replace = replace
_program = struct.Struct("<IIQQQQQQ")
_contains = operator.contains
_is = operator.is_
_type = type
_python_version = platform.python_version
_machine = platform.machine
_digest = generate.digest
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


def _runtime(message: str) -> Never:
    raise RuntimeError(message)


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
    """Capture only the expected exceptions for each frozen corpus."""

    def __init__(self) -> None:
        self.digest = hashlib.sha256()
        self.accepted = self.refused = 0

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
            _qualification.Record(self, diagnostic(str(exc)), refused=True)
        else:
            _qualification.Record(self, line, refused=False)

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
            _qualification.Record(self, _compact_json(("error", str(exc))), refused=True)
        else:
            _qualification.Record(self, _compact_json(("ok", value)), refused=False)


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


THEOREMS = frozendict(_qualification.ProofPlan(hf.THEOREMS))
EXPRESSION_THEOREMS = THEOREMS["Expression"]
OPERAND_THEOREMS = THEOREMS["Operands"]
DIRECTIVE_THEOREMS = THEOREMS["Directives"]
ASSEMBLY_THEOREMS = THEOREMS["Assembly"]
LAYOUT_THEOREMS = THEOREMS["Layout"]
ELF_THEOREMS = THEOREMS["Elf"]


# Frozen with CheriAsm e10e166596b6064c31cc49506ac0f98e81c33f81.
ASSEMBLY_DIGEST = "b4c2f43fba548e5b1e693b371ed154849aa5f98ea607aba29491a4907769e4b7"


_check_assembly = _qualification.CheckAssembly


def _observe_bindings(
    call: Evaluator, run: CorpusRunner, target: ModuleType, label: str
) -> tuple[Report, set[str], int]:
    """Observe each distinct binding call once and always restore the original module."""
    seen: set[str] = set()

    @cache
    def check(name: str, *args: int) -> int:
        generated = getattr(_encoding, name)(*args)
        result = _qualification.CheckResult(label, name, args, generated, call(name, *args))
        seen.add(name)
        return result

    class Compared:
        def __getattr__(self, name: str) -> Evaluator:
            return lambda *args: check(name, *args)

    with patch.object(target, "_encoding", Compared()):
        results = run()
    return results, seen, check.cache_info().currsize


def _compare_assembly(
    call: Evaluator, run: CorpusRunner, expected: set[str], target: ModuleType = asm
) -> Report:
    return _qualification.Compare(call, run, expected, target)


def _compare_modules(
    run: CorpusRunner,
    *modules: tuple[Evaluator, set[str]],
    target: ModuleType = asm,
) -> Report:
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


def _parse_table(data: bytes) -> dialect.Dialect:
    with TemporaryDirectory(prefix="cheriasm-table-") as directory:
        path = Path(directory) / "dialect-table.json"
        path.write_bytes(data)
        return dialect.load(path)


_load = _qualification.Load
_boundaries = _qualification.Boundaries
_sweep = _qualification.Sweep


class ELFMismatch(ValueError):
    """The selected encoders produced distinct complete images."""


def _elf_mismatch() -> Never:
    raise ELFMismatch("encoder produced a different ELF")


_check_elf = _qualification.CheckElf
_change = _qualification.Change
_check_native_vector = _qualification.CheckNativeVector


def _proof_rejected(gallina: str, changed: bytes, properties: bytes, theorems: Theorems) -> bool:
    try:
        hf._prove(gallina, changed, properties, theorems=theorems)
    except RuntimeError as error:
        if not _qualification.BoundFailure(str(error)):
            raise
        return True
    return False


def _elf_rejected(
    reference: dialect.Dialect, pure: dialect.Dialect, native: dialect.Dialect, probe: str
) -> bool:
    try:
        _check_elf(reference, pure, native, probe)
    except ELFMismatch:
        return True
    return False


def _runtime_paths() -> tuple[Path, ...]:
    return tuple(Path(m.__file__) for m in (cli, _json, asm, dialect, image, pin))


_controls = _qualification.Controls


def qualify(root: Path, freehold: Path) -> Summary:
    """Return a report only after every mandatory path, control and consistency check."""
    return _qualification.Qualify(root, freehold)
