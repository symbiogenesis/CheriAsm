# SPDX-License-Identifier: Apache-2.0
"""Compare the HoldFast host bindings with the direct evaluator and native encoder."""

import argparse
import ctypes
import json
import operator
import re
import subprocess
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import lru_cache, partial
from importlib import import_module
from pathlib import Path
from shutil import which
from tempfile import TemporaryDirectory
from typing import Never, override

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root / "src"), str(root)]

from cheriasm import __main__ as cli
from cheriasm import asm, dialect, image
from scripts import _comparison
from scripts import generate_holdfast as generate
lazy from scripts import qualify_holdfast

type _Encoders = tuple[dialect.Dialect, ...]
type _Arguments = tuple[int | bool, ...]
type _Outcome = int | str
type _Theorems = tuple[str, ...]
type _Cases = tuple[int, int, int]
type _ProofUnit = tuple[str, bytes]
_toolchain = generate.toolchain
HOLDFAST = generate.HOLDFAST
SCRIPTS = generate.SCRIPTS
_elf_bytes = image.elf_bytes
_marks = re.compile(rb"[\x01-\x07]\x00*+")
DEFAULT_SECTION_LIMIT = cli.DEFAULT_SECTION_LIMIT
_slice = slice
_is = operator.is_
_type = type
_declarations = operator.attrgetter("module.declarations")
_shl = operator.lshift
_shr = operator.rshift


def _invalid(message: str) -> Never:
    raise ValueError(message)


def _runtime_error(message: str) -> Never:
    raise RuntimeError(message)


PROOFS = SCRIPTS.parent / "tests/proofs"
EXAMPLES = SCRIPTS.parent / "examples"
THEOREMS = ("fit_spec", "unsigned_width", "insert_spec", "insert_fields", "insert_bound")
PC = 0x8000_18E0
COMMAND_ERRORS = (OSError, RuntimeError, ValueError, dialect.AsmError, subprocess.SubprocessError)


@dataclass(frozen=True)
class _HoldFastDialect(dialect.Dialect):
    call: Callable[..., int]

    @override
    def _insert_operand(self, word: int, slot: dialect.Slot, operand: int) -> int:
        return _comparison.InsertEvaluated(self, word, slot, operand)


@dataclass(frozen=True)
class _EvaluatedDialect(_HoldFastDialect):
    plan: Callable[..., int]

    @override
    def _load_plan(self, bits: int) -> int:
        return self.plan("Load", bits)

    @override
    def _address_plan(self, delta: int, strict: bool) -> int:
        return _comparison.AddressPlan(self, delta, strict)


def _git(root: Path, *args: str) -> bytes:
    executable = which("git")
    if executable is None:
        raise FileNotFoundError("Git is required for HoldFast qualification")
    return subprocess.check_output(
        [executable, "--no-replace-objects", "--no-optional-locks", *args], cwd=root
    )


_checked_revision = _comparison.CheckedRevision


def _prove(
    gallina: str,
    source: bytes,
    properties: bytes,
    module: str = "Encoding",
    theorems: _Theorems = THEOREMS,
) -> dict[str, str]:
    """Recheck the evaluator's definitions before replaying the universal properties."""
    return _comparison.Prove(gallina, source, properties, module, theorems)


def _verify_rocq(units: list[_ProofUnit], audit: str, refs: list[str], name: str) -> object:
    rocq = import_module("toolchain.rocq_cache")
    try:
        axioms, _, _ = rocq.verify_gallina_units(
            units,
            audit_imports=(audit,),
            theorem_refs=refs,
            module_name=name,
            use_cache=False,
        )
    except subprocess.CalledProcessError as error:
        raise ValueError(f"Rocq replay failed: {error.stderr or error.stdout or error}") from error
    return axioms


_check_abi = _comparison.CheckAbi
_geometry = lru_cache(maxsize=512)(_comparison.Geometry)


@dataclass(frozen=True)
class _NativeDialect(dialect.Dialect):
    pack: Callable[[bytes, int, int, int, bool, bool, int], int]

    @override
    def _insert_operand(self, word: int, slot: dialect.Slot, operand: int) -> int:
        return _comparison.InsertNative(self, word, slot, operand)


def with_native(isa: dialect.Dialect, root: Path) -> dialect.Dialect:
    """Compile the u64 specialization and keep only the loaded Linux library in memory."""
    native, _ = _compile_native(isa, root, (HOLDFAST / "bounded.hf").read_bytes())
    return native


_span_exports = _comparison.SpanExports
_bind_spans = _comparison.BindSpans
_native_compiler = _comparison.NativeCompiler


def _build_library(cc: str, source: Path, library: Path) -> ctypes.CDLL:
    command = [cc, "-std=c11", "-fPIC", "-shared", "-O2", str(source), "-o", str(library)]
    subprocess.run(command, check=True, timeout=60)
    return ctypes.CDLL(str(library))


def _literal_bytes(text: str) -> tuple[bytes, bool]:
    # Let the decoder validate quotes before reporting any encoding failure in the payload.
    try:
        return text.encode(), True
    except UnicodeEncodeError:
        return text.encode("utf-8", "surrogatepass"), False


def _compile_native(
    isa: dialect.Dialect, root: Path, bounded: bytes
) -> tuple[_NativeDialect, dict[str, str]]:
    cc = _native_compiler()
    _toolchain(root)
    with TemporaryDirectory(prefix="cheriasm-native-") as tmp:
        loaded, artifacts = _comparison.BuildNative(root, bounded, cc, Path(tmp))

    table = _comparison.CheckSpans(loaded)

    def pack(fields: bytes, *args: int | bool) -> int:
        return _comparison.Pack(loaded, fields, args)

    def scan(text: str, comments: bool) -> Iterator[str]:
        data = str.encode(text, "utf-8", "surrogatepass")
        start: int | None = 0
        while start is not None:
            group, start = _comparison.ScanGroup(loaded, data, start, comments)
            yield group

    native = _NativeDialect(
        isa.table,
        pack,
        _scanner=scan,
        _literal=partial(_comparison.Literal, loaded),
        _lexer=asm._cached_lexer(partial(_comparison.Lex, loaded, table)),
    )
    return native, artifacts


def with_holdfast(isa: dialect.Dialect, root: Path, *, prove: bool = False) -> dialect.Dialect:
    """Use a trusted HoldFast checkout. Parse and elaborate once per encoder."""
    return _comparison.WithHoldFast(isa, root, prove)


def _prepare_pure(
    isa: dialect.Dialect, root: Path, source: bytes, *, immediate: bytes | None = None
) -> tuple[_EvaluatedDialect, str]:
    return _comparison.PreparePure(isa, root, source, immediate)


class _Evaluator:
    """Keep one elaborator and its definitions alive across variadic calls."""

    def __init__(self, root: Path) -> None:
        self.pure = _toolchain(root)
        self.engine = self.pure._Elaborator()

    def __call__(self, name: str, *arguments: int | bool) -> int:
        return _comparison.Evaluate(self, name, arguments)


_evaluator = _comparison.Evaluator
assemble = _comparison.Assemble


def _outcome(isa: dialect.Dialect, name: str, operands: list[int]) -> _Outcome:
    """Keep assembly refusals distinct from errors in an encoder or its adapter."""
    try:
        return isa.encode(name, operands, PC)
    except dialect.AsmError as error:
        return error.detail


_matching_elf = _comparison.MatchingElf
_sample_operands = _comparison.SampleOperands
_read_back = _comparison.ReadBack
_encoding_mismatch = _comparison.Mismatch


def check(
    reference: dialect.Dialect,
    candidate: dialect.Dialect,
    source: str,
    *,
    native: dialect.Dialect | None = None,
) -> int:
    """Compare each bundled row, refusal boundaries and a complete executable."""
    encoders = (reference, candidate) if native is None else (reference, candidate, native)
    return _comparison.Check(encoders, source)


def check_proof_support(parser: argparse.ArgumentParser, *, prove: bool) -> None:
    if prove and sys.platform == "win32":
        parser.error("run --prove in WSL with HoldFast's Linux toolchain")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    generate.add_holdfast_root(parser)
    parser.add_argument("--source", type=Path, help="comparison assembly input (default copy.s)")
    parser.add_argument("--freehold-root", type=Path, help="FreeHold checkout for qualification")
    parser.add_argument(
        "--qualify",
        action="store_true",
        help="require proofs, native packing, consumer tables and negative controls",
    )
    parser.add_argument(
        "--prove", action="store_true", help="replay the Rocq proofs on Linux or in WSL"
    )
    parser.add_argument(
        "--native",
        action="store_true",
        help="also compile and compare the u64 version on Linux or in WSL",
    )
    args = parser.parse_args()
    if args.qualify:
        if args.freehold_root is None or args.source is not None:
            parser.error("--qualify requires --freehold-root and uses fixed assembly sources")
        if sys.platform != "linux":
            parser.error("run --qualify on Linux or in WSL")
    elif args.freehold_root is not None:
        parser.error("--freehold-root requires --qualify")
    check_proof_support(parser, prove=args.prove)
    if args.native and sys.platform != "linux":
        parser.error("run --native on Linux or in WSL")
    try:
        if args.qualify:
            report = qualify_holdfast.qualify(args.holdfast_root, args.freehold_root)
            sys.stdout.write(json.dumps(report, sort_keys=True, indent=2) + "\n")
            return
        source = args.source if args.source is not None else EXAMPLES / "copy.s"
        isa = dialect.load(EXAMPLES / "dialect-table.json")
        candidate = with_holdfast(isa, args.holdfast_root, prove=args.prove)
        native = with_native(isa, args.holdfast_root) if args.native else None
        count = check(isa, candidate, source.read_text(encoding="utf-8"), native=native)
    except COMMAND_ERRORS as error:
        parser.error(str(error))
    if args.prove:
        sys.stdout.write("Rocq checked the pure HoldFast translation with no assumptions.\n")
    modes = "Evaluated and native HoldFast" if args.native else "Evaluated HoldFast"
    sys.stdout.write(f"{modes} matched {count} cases and {source} ELF bytes.\n")


if __name__ == "__main__":
    main()
