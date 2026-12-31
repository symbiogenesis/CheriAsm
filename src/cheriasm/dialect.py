# SPDX-License-Identifier: Apache-2.0
# Adapted for CheriAsm from HoldFast and FreeHold.
"""Load an explicit generated table and supply the authored fence instruction."""

import json
from bisect import bisect_left
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from functools import cached_property, lru_cache
from pathlib import Path
from typing import Final, cast

from . import _encoding

VERSION: Final = 1

# Architectural and ABI names for the 32 merged integer/capability registers.
ABI_NAMES: Final = (
    "zero",
    "ra",
    "sp",
    "gp",
    "tp",
    "t0",
    "t1",
    "t2",
    "s0",
    "s1",
    "a0",
    "a1",
    "a2",
    "a3",
    "a4",
    "a5",
    "a6",
    "a7",
    "s2",
    "s3",
    "s4",
    "s5",
    "s6",
    "s7",
    "s8",
    "s9",
    "s10",
    "s11",
    "t3",
    "t4",
    "t5",
    "t6",
)


def _registers() -> dict[str, int]:
    """Map xN, cN, cxN, ABI and c-prefixed ABI register names to 0..31."""
    table: dict[str, int] = {}
    for number, abi in enumerate(ABI_NAMES):
        table[f"x{number}"] = number
        table[f"c{number}"] = number
        table[f"cx{number}"] = number
        table[abi] = number
        table[f"c{abi}"] = number
    table["fp"] = 8
    table["cfp"] = 8
    table["cnull"] = 0
    return table


REGISTERS: Final[dict[str, int]] = _registers()

# Named Control and Status Registers (CSRs) and their 12-bit addresses.
CSRS: Final[dict[str, int]] = {
    "mstatus": 0x300,
    "misa": 0x301,
    "mie": 0x304,
    "mtvec": 0x305,
    "mepc": 0x341,
    "mcause": 0x342,
    "mtval": 0x343,
    "mip": 0x344,
    "mvendorid": 0xF11,
    "marchid": 0xF12,
    "mimpid": 0xF13,
    "mhartid": 0xF14,
    "mconfigptr": 0xF15,
    "vstart": 0x008,
    "vxsat": 0x009,
    "vxrm": 0x00A,
    "vcsr": 0x00F,
    "vl": 0xC20,
    "vtype": 0xC21,
    "vlenb": 0xC22,
    "dcsr": 0x7B0,
    "dpc": 0x7B1,
    "dscratch0": 0x7B2,
    "dscratch1": 0x7B3,
}

# Special Capability Registers (SCRs) addressed by `cspecialrw`.
SCRS: Final[dict[str, int]] = {"pcc": 0b00000, "mtcc": 0b11100, "mtdc": 0b11101, "mepcc": 0b11111}


def _vregisters() -> dict[str, int]:
    """Return vector register names `v0` through `v31`, separate from `REGISTERS`."""
    return {f"v{number}": number for number in range(32)}


VREGISTERS: Final[dict[str, int]] = _vregisters()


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
    def _fields(self) -> tuple[tuple[int, int, int], ...]:
        """Compute the source unit, radix and destination unit once per used slot."""
        return tuple(
            (1 << bottom, 1 << (top - bottom + 1), 1 << low) for _, low, top, bottom in self.pieces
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
    return Row(
        ctor="FENCE",
        site="model/model/extensions/I/base_insts.sail",
        word=0b0001111,
        mask=0xF00FFFFF,
        guard="",
        signature=("imm", "imm"),
        slots=(
            Slot(kind="imm", name="pred", width=4, signed=False, align=1, pieces=((27, 24, 3, 0),)),
            Slot(kind="imm", name="succ", width=4, signed=False, align=1, pieces=((23, 20, 3, 0),)),
        ),
        requires=(),
    )


_COMPOSITES: Final = frozendict[str, tuple[str, ...]](
    mem=("imm", "reg"),
    mem0=("reg",),
    index=("reg", "reg", "imm"),
    v0=(),
)


# The same field shapes recur across instruction rows. A failed
# validation raises before the cache can retain malformed coordinates.
@lru_cache(maxsize=512)
def _field_span(width: int, alignment: int) -> int:
    span = _encoding.FieldSpan(max(width, 0), max(alignment, 0))
    if not span:
        raise ValueError("invalid operand width or alignment")
    return span


@lru_cache(maxsize=2048)
def _reserve(used: int, source: int, width: int, piece: _Piece) -> tuple[int, int]:
    state = _encoding.ReserveSlice(used, source, width, *piece) if min(piece) >= 0 else 0
    if state < 2:
        raise ValueError("overlapping bit slices" if state else "invalid bit slice")
    return divmod(state - 2, 1 << 32)


def _validate(row: Row) -> None:
    """Reject gaps, overlapping fields and constraints the encoder cannot enforce."""
    if not 0 <= row.mask < 1 << 32 or row.word & ~row.mask:
        raise ValueError("invalid fixed bits")
    expected = [*_COMPOSITES.get(spec, (spec,)) for spec in row.signature]
    if any(spec not in KINDS for spec in row.signature) or expected != [s.kind for s in row.slots]:
        raise ValueError("operand signature disagrees with encoding slots")
    used = row.mask
    names: set[str] = set()
    for slot in row.slots:
        if not slot.name or slot.name in names:
            raise ValueError("ambiguous operand name")
        names.add(slot.name)
        span = _field_span(slot.width, slot.align)
        source = slot.align - 1
        for piece in slot.pieces:
            used, source = _reserve(used, source, slot.width, piece)
        if source != span - 1:
            raise ValueError("incomplete operand")
    if used != 0xFFFF_FFFF:
        raise ValueError("incomplete instruction")
    for guard in row.requires:
        if guard.kind not in ("in", "ne") or guard.operand not in names or not guard.values:
            raise ValueError("invalid operand constraint")


type _JSON = dict[str, _JSON] | list[_JSON] | str | int | float | None


def _unique(pairs: list[tuple[str, _JSON]]) -> dict[str, _JSON]:
    result: dict[str, _JSON] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _object(value: _JSON) -> dict[str, _JSON]:
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def _array(value: _JSON) -> list[_JSON]:
    if not isinstance(value, list):
        raise ValueError("expected a JSON array")
    return value


def _scalar[T](value: object, expected: type[T]) -> T:
    # JSON true and false must never stand in for integers.
    if not isinstance(value, expected) or (expected is int and isinstance(value, bool)):
        raise ValueError(f"expected {expected.__name__}, got {type(value).__name__}")
    return value


def _piece(value: _JSON) -> _Piece:
    hi, lo, top, bottom = (_scalar(index, int) for index in _array(value))
    return hi, lo, top, bottom


def _slot(value: _JSON) -> Slot:
    item = _object(value)
    return Slot(
        kind=_scalar(item["kind"], str),
        name=_scalar(item["name"], str),
        width=_scalar(item["width"], int),
        signed=_scalar(item["signed"], bool),
        align=_scalar(item["align"], int),
        pieces=tuple(_piece(piece) for piece in _array(item["pieces"])),
    )


def _require(value: _JSON, guard: str) -> Require:
    kind, operand, values = _array(value)
    return Require(
        _scalar(kind, str),
        _scalar(operand, str),
        tuple(_scalar(v, int) for v in _array(values)),
        guard,
    )


def _row(value: _JSON) -> Row:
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
    if type(word) is not int or not 0 <= word < (1 << 32) or word & row.mask != row.word:
        return False
    for requirement in row.requires:
        slot = next(slot for slot in row.slots if slot.name == requirement.operand)
        value = 0
        # Reverse the units to unpack disjoint source fields with the same operation.
        for source, radix, destination in slot._fields:
            value = _encoding.Insert(value, word, destination, radix, source)
        code = _encoding.ReadOperand(1 << slot.width, slot.signed, value)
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
    limits = _encoding.OperandLimits(1 << slot.width, slot.align, slot.signed, abs(value))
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

    def _address_plan(self, delta: int) -> int:
        return _encoding.Address(delta < 0, abs(delta))

    def _insert_operand(self, word: int, slot: Slot, operand: int) -> int:
        """Place a resolved operand into the disjoint slices of a validated row."""
        span = 1 << slot.width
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
            raise AsmError(f"{mnemonic} takes {len(row.slots)} operands, given {len(operands)}")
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
    decoded = cast(_JSON, json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique))
    try:
        raw = _object(decoded)
        header, rows = _object(raw["header"]), _object(raw["rows"])
        version = _scalar(header["version"], int)
        admitted = _scalar(header["admitted"], int)
    except (ValueError, KeyError) as error:
        raise ValueError(f"{path} has an invalid dialect header") from error
    if version != VERSION:
        raise ValueError(f"{path} requires dialect table version {VERSION}")
    if not rows or admitted != len(rows):
        raise ValueError(f"{path} has an inconsistent instruction count")
    if "fence" in rows:
        raise ValueError("generated fence duplicates the authored encoding")

    table: dict[str, Row] = {}
    for name, record in rows.items():
        try:
            table[name] = _row(record)
        except (KeyError, ValueError) as error:
            raise ValueError(f"{path}: invalid instruction {name}: {error}") from error
    table["fence"] = _fence()
    return Dialect(table)
