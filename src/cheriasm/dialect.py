# SPDX-License-Identifier: Apache-2.0
# Adapted for CheriAsm from HoldFast and FreeHold.
"""Python records, host services and cached bindings for the HoldFast dialect."""

import operator
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from functools import cached_property, lru_cache
from pathlib import Path
from typing import Final, Never

from . import _dialect, _encoding, _json
from ._json import Value

type _Entry = Callable[[int], int]
type _Piece = tuple[int, int, int, int]
type _Field = tuple[int, int, int]
type _Items[T] = tuple[T, ...]
type _Operands = Sequence[int]

_contains = operator.contains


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


def _invalid(detail: str) -> Never:
    raise ValueError(detail)


def _fail(error: AsmError) -> Never:
    raise error


def _overflow(mnemonic: str, word: int) -> Never:
    raise AssertionError(f"{mnemonic} encoded outside 32 bits: {word:#x}")


def _integer(value: object) -> bool:
    return type(value) is int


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
    def _fields(self) -> tuple[_Field, ...]:
        return _dialect.Fields(self)


@dataclass(frozen=True)
class Require:
    """Operand guard constraint (`ne` or `in`) extracted from the model's `when` clause."""

    kind: str
    operand: str
    values: tuple[int, ...]
    guard: str

    @cached_property
    def _codes(self) -> tuple[int, ...]:
        return _dialect.Codes(self)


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

    @property
    def _guards(self) -> tuple[Require, ...]:
        # HoldFast reserves `requires` for preconditions.
        return self.requires


_bank = _dialect.Bank
_slot_kinds = _dialect.SlotKinds
_fence = _dialect.Fence
_validate = _dialect.Validate
_operand_count = _dialect.OperandCount
_refusal = _dialect.Refusal
_signed = _dialect.Signed
_displacement = _dialect.Displacement

VERSION: Final = _encoding.TableVersion()
REGISTERS: Final = _bank(_encoding.IntegerRegister)
VREGISTERS: Final = _bank(_encoding.VectorRegister)
CSRS: Final = _bank(_encoding.ControlRegister)
SCRS: Final = _bank(_encoding.SpecialRegister)
ABI_NAMES: Final = tuple(_bank(_encoding.AbiRegister))
KINDS: Final = _dialect.Kinds()
_TAGS: Final = frozendict((kind, index) for index, kind in enumerate(KINDS, start=1))
_SHAPES: Final = frozendict((spec, _slot_kinds(tag)) for spec, tag in _TAGS.items())

# Only immutable results are cached. Failed field checks leave no entry.
_slot_start = lru_cache(maxsize=512)(_dialect.SlotStart)
_reserve = lru_cache(maxsize=2048)(_dialect.Reserve)
_load_plan = lru_cache(maxsize=512)(_encoding.Load)


def matches_encoding(row: Row, word: int) -> bool:
    """Match fixed bits and the table's encoded operand restrictions for a 32-bit word."""
    return _dialect.Matches(row, word)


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
        return _dialect.InsertOperand(word, slot, operand)

    def encode(self, mnemonic: str, operands: Sequence[int], pc: int) -> int:
        """Encode `mnemonic` with resolved `operands` at `pc` into a 32-bit instruction word."""
        return _dialect.Encode(self, mnemonic, operands, pc)


def _object(value: Value) -> dict[str, Value]:
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def _array(value: Value) -> list[Value]:
    if not isinstance(value, list):
        raise ValueError("expected a JSON array")
    return value


def _scalar[T](value: object, expected: type[T]) -> T:
    # JSON true and false must never stand in for integers.
    if not isinstance(value, expected) or (expected is int and isinstance(value, bool)):
        raise ValueError(f"expected {expected.__name__}, got {type(value).__name__}")
    return value


def _row(path: Path, name: str, value: Value) -> Row:
    try:
        return _dialect.DecodeRow(value)
    except (KeyError, ValueError) as error:
        raise ValueError(f"{path}: invalid instruction {name}: {error}") from error


def load(path: Path) -> Dialect:
    """Load one versioned instruction set independently of other assemblers."""
    decoded = _json.load(path)
    try:
        version, admitted, rows = _dialect.Header(decoded)
    except (ValueError, KeyError) as error:
        raise ValueError(f"{path} has an invalid dialect header") from error
    return _dialect.DecodeTable(path, version, admitted, rows)
