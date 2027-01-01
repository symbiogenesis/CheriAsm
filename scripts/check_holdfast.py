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
from functools import lru_cache
from importlib import import_module
from pathlib import Path
from shutil import which
from tempfile import TemporaryDirectory
from typing import Never, override

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root / "src"), str(root)]

from cheriasm import asm, dialect, image
from cheriasm.__main__ import DEFAULT_SECTION_LIMIT
from scripts import _comparison
from scripts.generate_holdfast import HOLDFAST, SCRIPTS, add_holdfast_root, digest
from scripts.generate_holdfast import toolchain as _toolchain
lazy from scripts import qualify_holdfast

type _Encoders = tuple[dialect.Dialect, ...]
type _Arguments = tuple[int | bool, ...]
type _Outcome = int | str
_shl = operator.lshift
_shr = operator.rshift


def _invalid(message: str) -> Never:
    raise ValueError(message)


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
        # Magnitudes at least 2^32 cannot fit either side of the signed window.
        return self.plan("Address", delta < 0, min(abs(delta), 1 << 32), strict)


def _checked_revision(root: Path, pin: bytes) -> str:
    """Require a trusted checkout at the reviewed revision, before and after qualification."""
    if not re.fullmatch(rb"[0-9a-f]{40}\n", pin):
        raise ValueError("invalid HoldFast revision pin")
    git = which("git")
    if git is None:
        raise FileNotFoundError("Git is required for HoldFast qualification")
    command = [git, "--no-replace-objects", "--no-optional-locks"]
    head = subprocess.check_output([*command, "rev-parse", "--show-prefix", "HEAD"], cwd=root)
    revision = pin[:-1].decode("ascii")
    if head != b"\n" + pin:
        raise ValueError(f"expected a HoldFast checkout root at {revision}")
    if subprocess.check_output(
        [*command, "status", "--porcelain=v1", "--untracked-files=normal", "--", "tools"],
        cwd=root,
    ):
        raise ValueError("HoldFast tools contain uncommitted changes")
    return revision


def _prove(
    gallina: str,
    source: bytes,
    properties: bytes,
    *,
    module: str = "Encoding",
    theorems: tuple[str, ...] = THEOREMS,
) -> dict[str, str]:
    """Recheck the evaluator's definitions before replaying the universal properties."""
    header = f"module {module};".encode()
    if properties.count(header) != 1:
        raise ValueError(f"missing or duplicate {module} proof module")
    compiler = import_module("toolchain")
    hosted = import_module("toolchain.hosted")
    ledger = import_module("toolchain.solver_ledger")
    rocq = import_module("toolchain.rocq_cache")
    production = compiler.check_source(source)
    checked = compiler.check_source(source + b"\n" + properties.replace(header, b""))
    size = len(production.module.declarations)
    if (
        production.translation.gallina != gallina
        or checked.module.declarations[:size] != production.module.declarations
    ):
        raise ValueError(f"{module} proof inputs disagree with the evaluator")
    names = {item.name.text for item in checked.module.declarations[size:]}
    if not names.issuperset(theorems):
        raise ValueError(f"missing {module} proof predicate")
    # Split operand counts into zero, one, two and an unbounded tail.
    cases = {}
    if module == "Directives":
        cases = {name: (3, 0, 0) for name in theorems if name != "spelling_spec"}
    proofs = hosted.predicate_proofs(
        checked, theorems, source_unit=f"{module}Source", proof_module=f"{module}Proof", cases=cases
    )
    units = [(f"{module}Source.v", checked.translation.gallina), (f"{module}Proofs.v", proofs)]
    for _, text in units:
        if ledger.ledger(text):
            raise ValueError("unexpected trusted obligations in encoder proofs")
    try:
        axioms, _, _ = rocq.verify_gallina_units(
            [(name, text.encode()) for name, text in units],
            audit_imports=(f"{module}Proofs",),
            theorem_refs=[f"{module}Proof.{name}" for name in theorems],
            module_name=f"{module}Proof",
            use_cache=False,
        )
    except subprocess.CalledProcessError as error:
        raise ValueError(f"Rocq replay failed: {error.stderr or error.stdout or error}") from error
    if axioms:
        raise ValueError(f"unexpected encoder assumptions: {axioms}")
    return {name: digest(text.encode()) for name, text in units}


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


def _span_exports() -> str:
    hosted = import_module("toolchain.hosted")
    exports = (
        hosted.span_export("Pack", ("u64", "u64", "u64", "bool", "bool", "u64"), result="u64")
        + hosted.span_export("Scan", ("usize", "bool"))
        + hosted.span_export("DecodeLiteral", writable=True)
        + hosted.span_export("Tokenize", writable=True, spans=2)
    )
    if not isinstance(exports, str) or not exports:
        raise ValueError("missing HoldFast span exports")
    return exports


def _bind_spans(loaded: ctypes.CDLL) -> None:
    word = ctypes.c_ulong
    loaded.hf_Pack.argtypes = [
        ctypes.c_char_p,
        word,
        word,
        word,
        word,
        ctypes.c_int,
        ctypes.c_int,
        word,
    ]
    loaded.hf_Pack.restype = word
    loaded.hf_Scan.argtypes = [ctypes.c_char_p, word, word, ctypes.c_int]
    loaded.hf_Scan.restype = word
    loaded.hf_DecodeLiteral.argtypes = [ctypes.POINTER(ctypes.c_char), word]
    loaded.hf_DecodeLiteral.restype = word
    loaded.hf_Tokenize.argtypes = [ctypes.POINTER(ctypes.c_char), word, word]
    loaded.hf_Tokenize.restype = word


def _native_compiler() -> str:
    if sys.platform != "linux" or ctypes.sizeof(ctypes.c_ulong) != 8:
        raise ValueError("run --native on LP64 Linux or in WSL")
    cc = which("cc")
    if cc is None:
        raise ValueError("--native requires a C11 compiler named cc")
    return cc


def _compile_native(
    isa: dialect.Dialect, root: Path, bounded: bytes
) -> tuple[_NativeDialect, dict[str, str]]:
    cc = _native_compiler()
    _toolchain(root)
    lowering = import_module("toolchain.sync_lowering")
    with TemporaryDirectory(prefix="cheriasm-native-") as tmp:
        source = Path(tmp) / "bounded.c"
        library = Path(tmp) / "encoder.so"
        module = Path(tmp) / "bounded.hf"
        module.write_bytes(bounded)
        receipt = lowering.lower_file(root.resolve(), module, output_c=source)
        lowered = source.read_bytes()
        lowered_digest = digest(lowered)
        if (
            receipt["source_sha256"] != digest(bounded)
            or receipt["lowered_c_sha256"] != lowered_digest
        ):
            raise ValueError("HoldFast lowering differs from its receipt")
        exports = _span_exports().encode()
        source.write_bytes(lowered + exports)
        command = [
            cc,
            "-std=c11",
            "-fPIC",
            "-shared",
            "-O2",
            str(source),
            "-o",
            str(library),
        ]
        subprocess.run(command, check=True, timeout=60)
        loaded = ctypes.CDLL(str(library))
        artifacts = {
            "lowered_c": lowered_digest,
            "exports": digest(exports),
            "library": digest(library.read_bytes()),
        }

    _bind_spans(loaded)
    refused = (1 << 64) - 1
    if (
        loaded.hf_Pack(None, 0, 0, 2, 1, 0, 0, 0) != refused
        or loaded.hf_DecodeLiteral(None, 0) != refused
        or loaded.hf_Scan(None, 0, 0, 0) != refused
        or loaded.hf_Scan(b"", 0, 1, 0) != refused
        or loaded.hf_Scan(b"", 0, 0, 2) != refused
        or loaded.hf_Scan(b",", 1, 1, 0) != 1
    ):
        raise ValueError("invalid HoldFast byte span boundary")

    def pack(fields: bytes, *args: int | bool) -> int:
        if type(fields) is not bytes:
            raise ValueError("expected an immutable vector of field coordinates")
        _check_abi(args)
        result = loaded.hf_Pack(fields, len(fields), *args)
        if type(result) is not int:
            raise ValueError("expected a u64 from Pack")
        return result

    def scan(text: str, comments: bool) -> Iterator[str]:
        data = str.encode(text, "utf-8", "surrogatepass")
        length = len(data)
        start = 0
        while True:
            stop = loaded.hf_Scan(data, length, start, comments)
            if stop in (length + 1, length + 2):
                raise ValueError(asm._SCAN_ERRORS[stop - length + 5])
            if not start <= stop <= length:
                raise RuntimeError("invalid HoldFast scanner boundary")
            yield data[start:stop].decode("utf-8", "surrogatepass")
            if stop == length or comments:
                return
            start = stop + 1

    def literal(text: str) -> bytes | None:
        # Validate the quotes before reporting any encoding failure in the payload.
        try:
            data = text.encode()
            strict = True
        except UnicodeEncodeError:
            data = text.encode("utf-8", "surrogatepass")
            strict = False
        scratch = ctypes.create_string_buffer(data, len(data))
        count = loaded.hf_DecodeLiteral(scratch, len(data))
        if count == len(data):
            return None
        if not 0 <= count <= len(data) - 2:
            raise RuntimeError("invalid HoldFast string length")
        result = ctypes.string_at(scratch, count)
        return result if strict else result.decode("utf-8", "surrogatepass").encode()

    table = b"".join(asm._LEX_ROWS)
    prefix = len(table)
    if (
        loaded.hf_Tokenize(None, 0, 0) != refused
        or loaded.hf_Tokenize(ctypes.create_string_buffer(1), 0, 1) != refused
    ):
        raise ValueError("invalid HoldFast token table boundary")

    # A bad character class, state or acceptance tag must never index
    # outside the transition table or the host's token-name sequence.
    for offset, value in ((prefix, 131), (ord("A") + 1, 17), (5 * 132, 8)):
        probe = ctypes.create_string_buffer(table + b"A")
        probe[offset] = value
        if loaded.hf_Tokenize(probe, prefix, 1) != refused:
            raise ValueError("invalid HoldFast token table entry was accepted")

    marks = re.compile(rb"[\x01-\x07]\x00*+")

    def lex(text: str) -> tuple[asm.Token, ...]:
        length = len(text)
        source = table + asm._lex_codes(text)
        scratch = ctypes.create_string_buffer(source, len(source))
        stop = loaded.hf_Tokenize(scratch, prefix, length)
        if stop < length:
            raise ValueError(f"cannot read {text[stop:]!r}")
        if stop != length:
            raise RuntimeError("invalid HoldFast lexing status")
        tags = scratch.raw[prefix:]
        tokens: list[asm.Token] = []
        start = 0
        while start < length:
            if not (token := marks.prefixmatch(tags, start)):
                raise RuntimeError("invalid HoldFast token kind")
            if tags[start] != 7:
                tokens.append((asm._TOKEN_NAMES[tags[start]], text[start : token.end()]))
            start = token.end()
        return tuple(tokens)

    return _NativeDialect(
        isa.table, pack, _scanner=scan, _literal=literal, _lexer=asm._cached_lexer(lex)
    ), artifacts


def with_holdfast(isa: dialect.Dialect, root: Path, *, prove: bool = False) -> dialect.Dialect:
    """Use a trusted HoldFast checkout. Parse and elaborate once per encoder."""
    source = (HOLDFAST / "encoding.hf").read_bytes()
    candidate, gallina = _prepare_pure(isa, root, source)
    if prove:
        _prove(gallina, source, (PROOFS / "encoding.hf").read_bytes())
    return candidate


def _prepare_pure(
    isa: dialect.Dialect, root: Path, source: bytes, *, immediate: bytes | None = None
) -> tuple[_EvaluatedDialect, str]:
    call, gallina = _evaluator(root, source)
    if immediate is None:
        immediate = (HOLDFAST / "immediate.hf").read_bytes()
    plan, _ = _evaluator(root, immediate)
    return _EvaluatedDialect(isa.table, call, plan), gallina


def _evaluator(root: Path, source: bytes) -> tuple[Callable[..., int], str]:
    pure = _toolchain(root)
    engine = pure._Elaborator()
    translation = pure._translate(source, pure.parse_module(source), elaborator=engine)

    def call(name: str, *arguments: int | bool) -> int:
        _, function = engine.functions[name]
        inputs = {}
        for (param, kind), value in zip(function.parameters, arguments, strict=True):
            if (
                type(value) is not (bool if kind == "bool" else int)
                or not 0 <= value <= pure.MAX_STATIC_NAT
            ):
                raise ValueError(f"invalid input for {name}.{param.text}")
            inputs[param.text] = pure._StaticValue(kind, value)
        engine.static_work = pure.MAX_STATIC_WORK
        result = engine._evaluate_block(function.body, inputs, 0).value
        if not isinstance(result, int) or type(result) is not (
            bool if function.result == "bool" else int
        ):
            raise ValueError(f"expected a {function.result} from {name}")
        return result

    gallina = translation.gallina
    if not isinstance(gallina, str) or not gallina:
        raise ValueError("missing HoldFast translation")
    return call, gallina


def assemble(isa: dialect.Dialect, source: str) -> bytes:
    unit = asm.Assembler(source, isa=isa, section_limit=DEFAULT_SECTION_LIMIT)
    return image.elf_bytes(*unit.assemble(record_sites=False))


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
    add_holdfast_root(parser)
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
