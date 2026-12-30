# SPDX-License-Identifier: Apache-2.0
"""Bounded qualification for the three CheriAsm packing paths."""

import hashlib
import platform
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from cheriasm import asm, dialect, image
from scripts import check_holdfast as hf

# Updating a table requires reviewing its changed rows and guard conventions.
TABLES = {
    "FreeHold": "1ee4e6d6bd072110987cfb65ad5f39b5a619a1f0c7866cf2aa84f54375387c04",
    "HoldFast": "21f4193822901bfa90a6e95e0946e7326ca107ed910dbdf2a811b77ed3824570",
}
PC = 0x8000_18E0


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load(name: str, data: bytes) -> dialect.Dialect:
    if _digest(data) != TABLES[name]:
        raise ValueError(f"{name} dialect differs from the reviewed table")
    with TemporaryDirectory(prefix="cheriasm-table-") as directory:
        path = Path(directory) / "dialect-table.json"
        path.write_bytes(data)
        return dialect.load(path)


def _boundaries(slot: dialect.Slot) -> dict[int, bool]:
    """For one slot, isolate each encoded source bit and straddle both bounds."""
    sign = 1 << (slot.width - 1)
    low, stop = (-sign, sign) if slot.signed else (0, 2 * sign)
    values = {0, low, stop - slot.align, low - slot.align, stop}
    if slot.align > 1:
        values.update((-1, 1))
    for bit in range(slot.align.bit_length() - 1, slot.width):
        mask = 1 << bit
        values.add(-mask if slot.signed and mask == sign else mask)
    return {n: low <= n < stop and n % slot.align == 0 for n in sorted(values)}


def _read_back(row: dialect.Row, word: int, operands: list[int]) -> None:
    """Recover every resolved bit independently of the encoder's packing loop."""
    if not dialect.matches_encoding(row, word):
        raise ValueError("word violates the row mask or guard")
    for slot, given in zip(row.slots, operands, strict=True):
        actual = 0
        for high, low, _, bottom in slot.pieces:
            for offset in range(high - low + 1):
                actual |= ((word >> (low + offset)) & 1) << (bottom + offset)
        if slot.signed and actual >= 1 << (slot.width - 1):
            actual -= 1 << slot.width
        expected = given - PC if slot.kind == "sym" else given
        if actual != expected:
            raise ValueError(f"{slot.name} read back as {actual}, expected {expected}")


def _sweep(
    reference: dialect.Dialect, pure: dialect.Dialect, native: dialect.Dialect
) -> dict[str, int]:
    accepted = refused = 0
    for name, row in reference.table.items():
        # The reviewed guards permit 1 except for the enumerated round count.
        baseline = []
        for slot in row.slots:
            value = slot.align
            for rule in row.requires:
                if rule.operand == slot.name and rule.kind == "in":
                    value = rule.values[0]
            baseline.append(value + PC if slot.kind == "sym" else value)
        for index, slot in enumerate(row.slots):
            cases = _boundaries(slot)
            for rule in row.requires:
                if rule.operand == slot.name:
                    cases.update(dict.fromkeys(rule.values, True))
            for value, fits in cases.items():
                permitted = fits and all(
                    (value in rule.values) == (rule.kind == "in")
                    for rule in row.requires
                    if rule.operand == slot.name
                )
                operands = baseline.copy()
                operands[index] = value + PC if slot.kind == "sym" else value
                words: list[int | None] = []
                for isa in (reference, pure, native):
                    try:
                        words.append(isa.encode(name, operands, PC))
                    except dialect.AsmError:
                        words.append(None)
                word = words[0]
                if len(set(words)) != 1 or (word is not None) != permitted:
                    raise ValueError(f"{name} {operands}: permitted={permitted}, got {words}")
                if word is None:
                    refused += 1
                else:
                    _read_back(row, word, operands)
                    accepted += 1
    if not accepted or not refused:
        raise ValueError("empty acceptance or refusal coverage")
    return {"accepted": accepted, "refused": refused}


class ELFMismatch(ValueError):
    """The selected encoders produced distinct complete images."""


def _check_elf(
    reference: dialect.Dialect, pure: dialect.Dialect, native: dialect.Dialect, text: str
) -> str:
    elf = hf.assemble(reference, text)
    for other in (pure, native):
        if hf.assemble(other, text) != elf:
            raise ELFMismatch("encoder produced a different ELF")
    loads = image.read_fixed_loads(elf)
    if loads.executable_image().word(loads.entry) is None:
        raise ValueError("expected an executable entry")
    return _digest(elf)


def _change(source: bytes, old: bytes, new: bytes) -> bytes:
    if source.count(old) != 1 or old == new:
        raise ValueError(f"control no longer identifies one expression: {old!r}")
    return source.replace(old, new)


def _controls(
    root: Path, reference: dialect.Dialect, pure: dialect.Dialect, inputs: dict[str, bytes]
) -> None:
    # Establish that the changed source elaborates and actually rejects the legal lower bound.
    changed = _change(inputs["encoding.hf"], b"magnitude <= span / 2", b"magnitude < span / 2")
    candidate, gallina = hf._prepare_pure(reference, root, changed)
    if candidate.call("Fit", 4096, 1, True, True, 2048) != 4096:
        raise ValueError("changed signed bound was not exercised")
    try:
        hf._prove(gallina, inputs["EncodingProofs.v"])
    except RuntimeError as error:
        message = str(error)
        if (
            "compilation of EncodingProofs.v failed" not in message
            or "Tactic failure" not in message
        ):
            raise
    else:
        raise ValueError("proof accepted the changed signed bound")

    # Compilation errors do not count. Observe the changed native result before comparison.
    bounded = _change(
        inputs["bounded.hf"], b"field.SaturatingMul(wordUnit)", b"field.SaturatingMul(1u64)"
    )
    native, _ = hf._compile_native(reference, root, bounded, inputs["encoding_abi.c"])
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
    table_path = Path("tools/generated/dialect-table.json")
    paths = {
        "FreeHold": freehold / table_path,
        "HoldFast": root / table_path,
        "copy.s": hf.EXAMPLES / "copy.s",
        "packing.s": hf.EXAMPLES / "packing.s",
        "asm.py": Path(asm.__file__),
        "dialect.py": Path(dialect.__file__),
        "image.py": Path(image.__file__),
        **{
            f"toolchain/{name}": root / "tools/toolchain" / name
            for name in (
                "__init__.py",
                "sync_lowering.py",
                "rocq_cache.py",
                "solver_ledger.py",
            )
        },
        **{
            name: hf.SCRIPTS / name
            for name in (
                "encoding.hf",
                "EncodingProofs.v",
                "bounded.hf",
                "encoding_abi.c",
                "check_holdfast.py",
                "qualify_holdfast.py",
            )
        },
    }
    data = {name: path.read_bytes() for name, path in paths.items()}
    tables = {name: _load(name, data[name]) for name in ("FreeHold", "HoldFast")}
    first = tables["FreeHold"]
    pure, gallina = hf._prepare_pure(first, root, data["encoding.hf"])
    hf._prove(gallina, data["EncodingProofs.v"])
    native, artifacts = hf._compile_native(first, root, data["bounded.hf"], data["encoding_abi.c"])
    results = {}
    for name, table in tables.items():
        evaluated = replace(pure, table=table.table)
        compiled = replace(native, table=table.table)
        count = hf.check(table, evaluated, data["copy.s"].decode(), native=compiled)
        sweep = _sweep(table, evaluated, compiled)
        images = {}
        for program in ("copy.s", "packing.s"):
            images[program] = _check_elf(table, evaluated, compiled, data[program].decode())
        results[name] = {
            "rows": len(table.table),
            "comparison_cases": count,
            "slot_cases": sweep,
            "elf_sha256": images,
        }
    _controls(root, first, pure, data)
    for name, path in paths.items():
        if path.read_bytes() != data[name]:
            raise ValueError(f"{name} changed during qualification")
    return {
        "schema": "cheriasm-packing/1",
        "accepted": True,
        "python": platform.python_version(),
        "machine": platform.machine(),
        "inputs_sha256": {name: _digest(content) for name, content in data.items()},
        "artifacts_sha256": {"pure_gallina": _digest(gallina.encode()), **artifacts},
        "pure_theorems": hf.THEOREMS,
        "native_evidence": "differential",
        "tables": results,
        "controls": [
            "changed_lower_bound_rejected_by_proof",
            "changed_native_field_detected_in_elf",
        ],
    }
