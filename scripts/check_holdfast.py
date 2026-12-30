# SPDX-License-Identifier: Apache-2.0
"""Compare HoldFast operand packing with the Python bootstrap encoder."""

import argparse
import ctypes
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from importlib import import_module
from pathlib import Path
from shutil import which
from tempfile import TemporaryDirectory
from types import ModuleType
from typing import override

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cheriasm import asm, dialect, image

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


@dataclass(frozen=True)
class _HoldFastDialect(dialect.Dialect):
    call: Callable[..., int]

    @override
    def _insert_operand(self, word: int, slot: dialect.Slot, operand: int) -> int:
        span = 1 << slot.width
        value = self.call("Fit", span, slot.align, slot.signed, operand < 0, abs(operand))
        if value == span:
            raise dialect.AsmError(f"{slot.name} violates operand range or alignment")
        if not 0 <= value < span:
            raise ValueError("invalid HoldFast bit pattern")
        for _, low, top, bottom in slot.pieces:
            word = self.call("Insert", word, value, 1 << bottom, 1 << (top - bottom + 1), 1 << low)
            if not 0 <= word < 1 << 32:
                raise ValueError("HoldFast rejected a bit slice")
        return word


def _prove(gallina: str) -> None:
    """Check the actual translation with fresh compilation and a closed assumption audit."""
    ledger = import_module("toolchain.solver_ledger")
    rocq = import_module("toolchain.rocq_cache")
    proofs = Path(__file__).with_name("EncodingProofs.v").read_bytes()
    for text in (gallina, proofs.decode("utf-8")):
        if ledger.ledger(text):
            raise ValueError("unexpected trusted obligations in encoder proofs")
    theorems = ("fit_spec", "insert_spec", "insert_fields", "insert_bound")
    try:
        axioms, _, _ = rocq.verify_gallina_units(
            [("EncodingSource.v", gallina.encode("utf-8")), ("EncodingProofs.v", proofs)],
            audit_imports=("EncodingProofs",),
            theorem_refs=[f"EncodingProof.{name}" for name in theorems],
            module_name="EncodingProof",
            use_cache=False,
        )
    except subprocess.CalledProcessError as error:
        raise ValueError(f"Rocq replay failed: {error.stderr or error.stdout or error}") from error
    if axioms:
        raise ValueError(f"unexpected encoder assumptions: {axioms}")


def _toolchain(root: Path) -> ModuleType:
    tools = root.resolve() / "tools"
    package = tools / "toolchain" / "__init__.py"
    if not package.is_file():
        raise ValueError(f"missing HoldFast toolchain at {tools}")
    sys.path.insert(0, str(tools))
    try:
        pure = import_module("toolchain")
    finally:
        sys.path.pop(0)
    if pure.__file__ is None or not package.samefile(pure.__file__):
        raise ValueError("another toolchain is already loaded")

    return pure


def _check_abi(name: str, values: tuple[int | bool, ...]) -> None:
    """Reject narrowing before ctypes can wrap a magnitude into a legal operand."""
    if len(values) != 5 or name not in {"Fit", "Insert"}:
        raise ValueError("unknown native encoder signature")
    for index, value in enumerate(values):
        if name == "Fit" and index in (2, 3):
            if type(value) is not bool:
                raise ValueError("expected a Boolean flag")
        elif type(value) is not int or not 0 <= value < 1 << 64:
            raise dialect.AsmError(f"{name} argument {index} is outside u64")


def with_native(isa: dialect.Dialect, root: Path) -> dialect.Dialect:
    """Compile the u64 specialization and keep only the loaded Linux library in memory."""
    if sys.platform != "linux" or ctypes.sizeof(ctypes.c_ulong) != 8:
        raise ValueError("run --native on LP64 Linux or in WSL")
    cc = which("cc")
    if cc is None:
        raise ValueError("--native requires a C11 compiler named cc")
    _toolchain(root)
    lowering = import_module("toolchain.sync_lowering")
    scripts = Path(__file__).resolve().parent
    with TemporaryDirectory(prefix="cheriasm-native-") as tmp:
        source = Path(tmp) / "bounded.c"
        library = Path(tmp) / "encoder.so"
        lowering.lower_file(root.resolve(), scripts / "bounded.hf", output_c=source)
        command = [
            cc,
            "-std=c11",
            "-fPIC",
            "-shared",
            "-include",
            str(source),
            str(scripts / "encoding_abi.c"),
            "-o",
            str(library),
        ]
        subprocess.run(command, check=True, timeout=60)
        loaded = ctypes.CDLL(str(library))

    word = ctypes.c_ulong
    loaded.encode_fit.argtypes = [word, word, ctypes.c_int, ctypes.c_int, word]
    loaded.encode_fit.restype = word
    loaded.encode_insert.argtypes = [word] * 5
    loaded.encode_insert.restype = word

    def call(name: str, *arguments: int | bool) -> int:
        _check_abi(name, arguments)
        function = loaded.encode_fit if name == "Fit" else loaded.encode_insert
        result = function(*arguments)
        if type(result) is not int:
            raise ValueError(f"expected a u64 from {name}")
        return result

    return _HoldFastDialect(isa.table, call)


def with_holdfast(isa: dialect.Dialect, root: Path, *, prove: bool = False) -> dialect.Dialect:
    """Use a trusted HoldFast checkout. Parse and elaborate once per encoder."""
    pure = _toolchain(root)
    source = Path(__file__).with_name("encoding.hf").read_bytes()
    engine = pure._Elaborator()
    translation = pure._translate(source, pure.parse_module(source), elaborator=engine)
    if prove:
        _prove(translation.gallina)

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
        if type(result) is not int:
            raise ValueError(f"expected a Nat from {name}")
        return result

    return _HoldFastDialect(isa.table, call)


def check(
    reference: dialect.Dialect,
    candidate: dialect.Dialect,
    source: str,
    *,
    native: dialect.Dialect | None = None,
) -> int:
    """Compare each bundled row, refusal boundaries and a complete executable."""
    encoders = (reference, candidate) if native is None else (reference, candidate, native)
    pc = 0x8000_18E0
    count = 0

    def compare(name: str, operands: list[int], *, refuse: bool = False) -> None:
        nonlocal count
        words: list[int | None] = []
        for isa in encoders:
            try:
                words.append(isa.encode(name, operands, pc))
            except dialect.AsmError:
                words.append(None)
        if len(set(words)) != 1 or (words[0] is None) != refuse:
            raise ValueError(f"{name} {operands}: expected refusal={refuse}, got {words}")
        count += 1

    for name, row in reference.table.items():
        # Exercise nonzero bits in each field, respecting the sample table's guards.
        operands = []
        for slot in row.slots:
            value = (1 << (slot.width - int(slot.signed))) - slot.align
            for guard in row.requires:
                if guard.operand == slot.name and guard.kind == "in":
                    value = guard.values[-1]
            operands.append(value + pc if slot.kind == "sym" else value)
        compare(name, operands)

    for immediate in (-2049, -2048, -1, 0, 8, 2047, 2048):
        compare("addi", [14, 0, immediate], refuse=not -2048 <= immediate <= 2047)
    for huge in (2**64 - 1, 2**64, 2**64 + 8, -(2**64 + 1), 2**128):
        compare("addi", [14, 0, huge], refuse=True)
    for register in (-1, 0, 1, 31, 32):
        compare("cincoffset", [11, 11, register], refuse=not 0 <= register < 32)
    for delta in (-4098, -4096, -2048, -2, -1, 0, 2, 31, 32, 2048, 4094, 4096):
        compare("beq", [5, 7, pc + delta], refuse=delta % 2 != 0 or not -4096 <= delta <= 4094)

    # Set each encoded displacement bit in isolation, including the sign bit.
    for name, registers, sign_bit in (("beq", [5, 7], 12), ("cjal", [1], 20)):
        for bit in range(1, sign_bit + 1):
            delta = -(1 << bit) if bit == sign_bit else 1 << bit
            compare(name, [*registers, pc + delta])
    for delta in (-1_048_578, -1, 1_048_574, 1_048_576):
        compare("cjal", [1, pc + delta], refuse=delta != 1_048_574)

    def assemble(isa: dialect.Dialect) -> bytes:
        unit = asm.Assembler(source, isa=isa, section_limit=16 * 1024 * 1024)
        return image.elf_bytes(*unit.assemble(record_sites=False))

    expected = assemble(reference)
    for encoder in encoders[1:]:
        if assemble(encoder) != expected:
            raise ValueError("HoldFast and Python ELF bytes differ")
    return count


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "--holdfast-root", required=True, type=Path, help="trusted HoldFast checkout"
    )
    parser.add_argument("--source", type=Path, default=EXAMPLES / "copy.s")
    parser.add_argument(
        "--prove", action="store_true", help="replay the Rocq proofs on Linux or in WSL"
    )
    parser.add_argument(
        "--native",
        action="store_true",
        help="also compile and compare the u64 version on Linux or in WSL",
    )
    args = parser.parse_args()
    if args.prove and sys.platform == "win32":
        parser.error("run --prove in WSL with HoldFast's Linux toolchain")
    if args.native and sys.platform != "linux":
        parser.error("run --native on Linux or in WSL")
    try:
        isa = dialect.load(EXAMPLES / "dialect-table.json")
        candidate = with_holdfast(isa, args.holdfast_root, prove=args.prove)
        native = with_native(isa, args.holdfast_root) if args.native else None
        count = check(isa, candidate, args.source.read_text(encoding="utf-8"), native=native)
    except (
        OSError,
        RuntimeError,
        ValueError,
        dialect.AsmError,
        subprocess.SubprocessError,
    ) as error:
        parser.error(str(error))
    if args.prove:
        sys.stdout.write("Rocq checked the pure HoldFast translation with no assumptions.\n")
    modes = "Evaluated and native HoldFast" if args.native else "Evaluated HoldFast"
    sys.stdout.write(
        f"{modes} matched Python on {count} encoding cases and {args.source} ELF bytes.\n"
    )


if __name__ == "__main__":
    main()
