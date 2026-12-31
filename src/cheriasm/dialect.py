# SPDX-License-Identifier: Apache-2.0
# Adapted for CheriAsm from HoldFast and FreeHold.
"""Load an explicit generated table and supply the authored fence instruction."""

from bisect import bisect_left
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from functools import cached_property, lru_cache
from pathlib import Path
from typing import Final

from . import _encoding, _json

VERSION: Final = _encoding.TableVersion()


def _bank(entry: Callable[[int], int]) -> dict[str, int]:
    """Index the HoldFast register records once, preserving alias order."""
    table: dict[str, int] = {}
    while record := entry(len(table)):
        spelling, number = divmod(record, 4096)
        name = spelling.to_bytes((spelling.bit_length() + 7) // 8, "big").decode("ascii")
        if not name or name in table:
            raise ValueError(f"invalid register entry {name!r}")
        table[name] = number
    return table


REGISTERS: Final = _bank(_encoding.IntegerRegister)
VREGISTERS: Final = _bank(_encoding.VectorRegister)
CSRS: Final = _bank(_encoding.ControlRegister)
SCRS: Final = _bank(_encoding.SpecialRegister)
ABI_NAMES: Final = tuple(_bank(_encoding.AbiRegister))


class AsmError(Exception):
    """Assembly diagnostic with optional source name and one-based line number."""

    def __init__(self, detail: str, *, source: str | None = None, line: int | None = None) -> None:
        self.detail = detail
        self.source = source
        self.line = line
        location = source
        if line is not None:
            location = f"{source}:{line}" if source is not None else f"line {line}"
        super().__init__(f"{location}: {detail}" if location is not None else detail)


def _operand_count(name: str, wanted: int, given: int) -> str:
    return f"{name} takes {wanted} operands, given {given}"


# ---------------------------------------------------------------------------
# Encoding table structures

type _Piece = tuple[int, int, int, int]


@dataclass(frozen=True)
class Slot:
    """Operand bit slices (word_hi, word_lo, src_hi, src_lo) and power-of-two alignment.
    Unshifted operands use align=1.
    """

    kind: str
    name: str
    width: int
    signed: bool
    align: int
    pieces: tuple[_Piece, ...]

    @cached_property
    def _span(self) -> int:
        return _slot_start(self.width, self.align, True, False)[0]

    @cached_property
    def _fields(self) -> tuple[tuple[int, int, int], ...]:
        """Compute the source unit, radix and destination unit once per used slot."""
        unit = _encoding.PowerOfTwo
        return tuple(
            (unit(bottom), _encoding.SliceRadix(top, bottom), unit(low))
            for _, low, top, bottom in self.pieces
        )


@dataclass(frozen=True)
class Require:
    """Operand guard constraint (`ne` or `in`) extracted from the model's `when` clause."""

    kind: str
    operand: str
    values: tuple[int, ...]
    guard: str

    @cached_property
    def _codes(self) -> tuple[int, ...]:
        """Keep both common guard alternatives in one call, index larger sets once."""
        return tuple(sorted(_encoding.SignedValue(v < 0, abs(v)) for v in self.values))

    def _permits(self, code: int) -> bool:
        choices = self._codes
        if len(choices) <= 2:
            first, second = choices[0], choices[-1]
        else:
            index = bisect_left(choices, code)
            first = second = choices[index] if index < len(choices) else 0
        return bool(_encoding.Permit(self.kind == "in", code, first, second))


@dataclass(frozen=True)
class Row:
    """Encoding specification for one instruction mnemonic."""

    ctor: str
    site: str
    word: int
    mask: int
    guard: str
    signature: tuple[str, ...]
    slots: tuple[Slot, ...]
    requires: tuple[Require, ...]


# Human-readable labels for operand kinds in diagnostic messages.
KINDS: Final[dict[str, str]] = {
    "reg": "register",
    "vreg": "vector register",
    "vm": "vector mask",
    "csr": "CSR address",
    "scr": "special capability register",
    "imm": "",
    "sym": "displacement",
    "mem": "",
    "mem0": "",
    "index": "",
    "v0": "",
}


def _fence() -> Row:
    """Authored fence row fills operand slots absent from the model's assembly clause."""
    mask, word = divmod(_encoding.FenceFixed(), 1 << 32)
    width = _encoding.FenceWidth()

    def field_slot(name: str, predecessor: bool) -> Slot:
        low = _encoding.FenceLow(predecessor)
        return Slot("imm", name, width, False, 1, ((low + width - 1, low, width - 1, 0),))

    return Row(
        ctor="FENCE",
        site="model/model/extensions/I/base_insts.sail",
        word=word,
        mask=mask,
        guard="",
        signature=("imm", "imm"),
        slots=(field_slot("pred", True), field_slot("succ", False)),
        requires=(),
    )


# The HoldFast signature planner consumes one-based kind numbers.
_TAGS: Final = frozendict((kind, index) for index, kind in enumerate(KINDS, start=1))


def _slot_kinds(tag: int) -> tuple[str, ...]:
    names = tuple(KINDS)
    plan = _encoding.SlotKinds(tag)
    kinds = []
    while plan:
        plan, field = divmod(plan, 16)
        if not 1 <= field <= len(names):
            raise ValueError("invalid HoldFast slot kind")
        kinds.append(names[field - 1])
    return tuple(kinds)


_SHAPES: Final = frozendict((spec, _slot_kinds(tag)) for spec, tag in _TAGS.items())


# Reuse common shapes across rows. Failed checks raise before either
# cache can retain malformed field coordinates.
@lru_cache(maxsize=512)
def _slot_start(width: int, align: int, named: bool, duplicate: bool) -> tuple[int, int]:
    alignment = max(align, 0)
    span = _encoding.FieldSpan(max(width, 0), alignment)
    start = _encoding.StartSlot(named, duplicate, span, alignment)
    if start < 2:
        reason = "invalid operand width or alignment" if start else "ambiguous operand name"
        raise ValueError(reason)
    return span, start - 2


@lru_cache(maxsize=2048)
def _reserve(used: int, source: int, width: int, piece: _Piece) -> tuple[int, int]:
    state = _encoding.ReserveSlice(used, source, width, *piece) if min(piece) >= 0 else 0
    if state < 2:
        raise ValueError("overlapping bit slices" if state else "invalid bit slice")
    return divmod(state - 2, 1 << 32)


def _fixed(row: Row, word: int) -> bool:
    """Supply the host bitwise primitive for row validation and reverse matching."""
    if word < 0 or row.mask < 0 or row.word < 0:
        return False
    return _encoding.MatchFixed(word, row.mask, word & row.mask, row.word)


def _validate(row: Row) -> None:
    """Reject gaps, overlapping fields and constraints the encoder cannot enforce."""
    if not _fixed(row, row.word):
        raise ValueError("invalid fixed bits")
    # Unknown source kinds can never match a slot, even in a slotless row.
    expected = [*_SHAPES.get(spec, (None,)) for spec in row.signature]
    if expected != [s.kind for s in row.slots]:
        raise ValueError("operand signature disagrees with encoding slots")
    used = row.mask
    names: set[str] = set()
    for slot in row.slots:
        span, source = _slot_start(slot.width, slot.align, bool(slot.name), slot.name in names)
        names.add(slot.name)
        for piece in slot.pieces:
            used, source = _reserve(used, source, slot.width, piece)
        if source != span - 1:
            raise ValueError("incomplete operand")
    if used != 0xFFFF_FFFF:
        raise ValueError("incomplete instruction")
    for guard in row.requires:
        if not _encoding.ValidGuard(
            guard.kind == "in", guard.kind == "ne", guard.operand in names, len(guard.values)
        ):
            raise ValueError("invalid operand constraint")


def _object(value: _json.Value) -> dict[str, _json.Value]:
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def _array(value: _json.Value) -> list[_json.Value]:
    if not isinstance(value, list):
        raise ValueError("expected a JSON array")
    return value


def _scalar[T](value: object, expected: type[T]) -> T:
    # JSON true and false must never stand in for integers.
    if not isinstance(value, expected) or (expected is int and isinstance(value, bool)):
        raise ValueError(f"expected {expected.__name__}, got {type(value).__name__}")
    return value


def _piece(value: _json.Value) -> _Piece:
    hi, lo, top, bottom = (_scalar(index, int) for index in _array(value))
    return hi, lo, top, bottom


def _slot(value: _json.Value) -> Slot:
    item = _object(value)
    return Slot(
        kind=_scalar(item["kind"], str),
        name=_scalar(item["name"], str),
        width=_scalar(item["width"], int),
        signed=_scalar(item["signed"], bool),
        align=_scalar(item["align"], int),
        pieces=tuple(_piece(piece) for piece in _array(item["pieces"])),
    )


def _require(value: _json.Value, guard: str) -> Require:
    kind, operand, values = _array(value)
    return Require(
        _scalar(kind, str),
        _scalar(operand, str),
        tuple(_scalar(v, int) for v in _array(values)),
        guard,
    )


def _row(value: _json.Value) -> Row:
    record = _object(value)
    guard = _scalar(record["guard"], str)
    row = Row(
        ctor=_scalar(record["ctor"], str),
        site=_scalar(record["site"], str),
        word=_scalar(record["word"], int),
        mask=_scalar(record["mask"], int),
        guard=guard,
        signature=tuple(_scalar(kind, str) for kind in _array(record["signature"])),
        slots=tuple(_slot(slot) for slot in _array(record["slots"])),
        requires=tuple(_require(req, guard) for req in _array(record["requires"])),
    )
    _validate(row)
    return row


def matches_encoding(row: Row, word: int) -> bool:
    """Match fixed bits and the table's encoded operand restrictions for a 32-bit word."""
    if type(word) is not int or not _fixed(row, word):
        return False
    for requirement in row.requires:
        slot = next(slot for slot in row.slots if slot.name == requirement.operand)
        value = 0
        # Reverse the units to unpack disjoint source fields with the same operation.
        for source, radix, destination in slot._fields:
            value = _encoding.Insert(value, word, destination, radix, source)
        code = _encoding.ReadOperand(slot._span, slot.signed, value)
        if not requirement._permits(code):
            return False
    return True


def _operand_text(slot: Slot, value: int) -> str:
    """Keep diagnostics below Python's integer-to-decimal conversion limit."""
    bits = value.bit_length()
    text = str(value) if bits <= 128 else f"({bits} bits)"
    return f"{KINDS.get(slot.kind) or slot.name} {text}"


def _refusal(slot: Slot, value: int) -> AsmError:
    """Explain a rejected operand without converting unbounded integers to decimal."""
    limits = _encoding.OperandLimits(slot._span, slot.align, slot.signed, abs(value))
    if not limits:
        return AsmError(f"{_operand_text(slot, value)} is not a multiple of {slot.align}")
    magnitude, high = divmod(limits - 1, 1 << 32)
    low = -magnitude
    return AsmError(f"{_operand_text(slot, value)} is outside [{low}, {high}]")


def _required(row: Row, mnemonic: str, slot: Slot, value: int) -> None:
    """Check constraints on the signed or unsigned operand before masking."""
    for want in row.requires:
        if slot.name != want.operand or want._permits(_encoding.SignedValue(value < 0, abs(value))):
            continue
        spelled = ", ".join(str(v) for v in want.values)
        limit = "no" if want.kind == "ne" else "only"
        raise AsmError(
            f"{mnemonic} takes {limit} {slot.name} of {spelled}: the "
            f"model decodes it only `when {want.guard}`"
        )


def _signed(plan: int) -> int:
    magnitude = (plan - 16) >> 1
    return -magnitude if plan & 1 else magnitude


def _displacement(target: int, pc: int) -> int:
    return _signed(_encoding.Displacement(target < 0, abs(target), pc < 0, abs(pc)))


# Layout can revisit the same immediate many times. Cache only immutable plans.
_load_plan = lru_cache(maxsize=512)(_encoding.Load)


type Scanner = Callable[[str, bool], Iterator[str]]
type Lexer = Callable[[str], tuple[tuple[str, str], ...]]


@dataclass(frozen=True)
class Dialect:
    """An instruction table and its encoder, including the authored fence row."""

    table: dict[str, Row]
    _scanner: Scanner | None = field(default=None, kw_only=True, repr=False)
    _lexer: Lexer | None = field(default=None, kw_only=True, repr=False)
    _literal: Callable[[str], bytes | None] | None = field(default=None, kw_only=True, repr=False)

    def signature(self, mnemonic: str) -> tuple[str, ...]:
        """Return the expected operand-kind tuple for `mnemonic` in source order."""
        return self.table[mnemonic].signature

    def _load_plan(self, bits: int) -> int:
        return _load_plan(bits)

    def _address_plan(self, delta: int, strict: bool) -> int:
        return _encoding.Address(delta < 0, abs(delta), strict)

    def _insert_operand(self, word: int, slot: Slot, operand: int) -> int:
        """Place a resolved operand into the disjoint slices of a validated row."""
        span = slot._span
        value = _encoding.Fit(span, slot.align, slot.signed, operand < 0, abs(operand))
        if value == span:
            raise _refusal(slot, operand)
        for source, radix, destination in slot._fields:
            word = _encoding.Insert(word, value, source, radix, destination)
        return word

    def encode(self, mnemonic: str, operands: Sequence[int], pc: int) -> int:
        """Encode `mnemonic` with resolved `operands` at `pc` into a 32-bit instruction word."""
        if mnemonic not in self.table:
            raise AsmError(f"no instruction {mnemonic}")
        row = self.table[mnemonic]
        if len(operands) != len(row.slots):
            raise AsmError(_operand_count(mnemonic, len(row.slots), len(operands)))
        if type(pc) is not int:
            raise AsmError("instruction address must be an integer")
        word = row.word
        for slot, given in zip(row.slots, operands, strict=True):
            if type(given) is not int:
                raise AsmError(f"{mnemonic} operand {slot.name} must be an integer")
            # A guard on a target applies to the encoded displacement.
            operand = _displacement(given, pc) if slot.kind == "sym" else given
            if row.requires:
                _required(row, mnemonic, slot, operand)
            word = self._insert_operand(word, slot, operand)
        if not 0 <= word < (1 << 32):
            raise AssertionError(f"{mnemonic} encoded outside 32 bits: {word:#x}")
        return word


def load(path: Path) -> Dialect:
    """Load one versioned instruction set independently of other assemblers."""
    decoded = _json.load(path)
    try:
        raw = _object(decoded)
        header, rows = _object(raw["header"]), _object(raw["rows"])
        version = _scalar(header["version"], int)
        admitted = _scalar(header["admitted"], int)
    except (ValueError, KeyError) as error:
        raise ValueError(f"{path} has an invalid dialect header") from error
    error = _encoding.TableHeader(max(version, 0), max(admitted, 0), len(rows), "fence" in rows)
    if error:
        reasons = (
            f"{path} requires dialect table version {VERSION}",
            f"{path} has an inconsistent instruction count",
            "generated fence duplicates the authored encoding",
        )
        raise ValueError(reasons[error - 1])

    table: dict[str, Row] = {}
    for name, record in rows.items():
        try:
            table[name] = _row(record)
        except (KeyError, ValueError) as error:
            raise ValueError(f"{path}: invalid instruction {name}: {error}") from error
    table["fence"] = _fence()
    return Dialect(table)
