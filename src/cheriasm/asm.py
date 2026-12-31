# SPDX-License-Identifier: Apache-2.0
# Adapted for CheriAsm from HoldFast and FreeHold.
"""Python API and host operations for the HoldFast assembler."""

import operator
import re
import struct
import sys
from bisect import bisect_left
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from functools import lru_cache, partial
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
from typing import Final, Literal, Never, cast

from . import _asm, _encoding, dialect, image
from .dialect import AsmError

# Expanded instruction ready for encoding: a mnemonic in the selected dialect and its
# integer operands in source order.
type Instr = tuple[str, list[int]]

# Lexed expression token: `(group_name, text)`.
type Token = tuple[str, str]
type LexRows = tuple[bytes, ...]
type Tokens = tuple[Token, ...]
type Template = tuple[str, int, tuple[tuple[int, int], ...]]
type AssemblyResult = tuple[list[image.Section], dict[str, tuple[str, int]], int]


_slice = slice
_next = next
_MAX_SIZE = sys.maxsize


def _fail(error: AsmError) -> Never:
    raise error


def _invalid(message: str) -> Never:
    raise ValueError(message)


def _single[T](value: T) -> list[T]:
    return [value]


# Default 16-byte-aligned base addresses for `.text` and `.data`.
TEXT_BASE = 0x8000_0000
DATA_BASE = 0x8000_8000

_WORD = struct.Struct("<I")
_DATA_PACKERS: Final = frozendict(
    (s.size, s.pack_into)
    for s in (struct.Struct("<B"), struct.Struct("<H"), _WORD, struct.Struct("<Q"))
)
CANONICAL_BITS: Final = 8 * _WORD.size
_U64: Final = _encoding.DataSpan(8)
MASK64 = _U64 - 1
_PLACEMENT_ERRORS: Final = (
    "alignment exponent exceeds the bounded section size",
    "invalid alignment exponent",
    "alignment must be positive",
    "assembly exceeds the bounded section size",
    "negative item size",
    "section exceeds the 64-bit address space",
    "section exceeds the host buffer size limit",
)


_LEX_ROWS: Final = _asm.LexerTable()


def _name_class(state: int) -> str:
    """Compile the lexer transitions into the same ASCII class for labels and operands."""
    codes = bytes(c for c, step in enumerate(_LEX_ROWS[state][1:]) if step == 5)
    return "[" + re.escape(codes.decode("ascii")) + "]"


_NAME_TAIL: Final = _name_class(5)
_NAME: Final = _name_class(0) + _NAME_TAIL + "*"
_SYMBOL: Final = re.compile(_NAME)
LABEL_RE: Final = re.compile(rf"({_NAME})\s*:")
_INDEX: Final = re.compile(rf"({_NAME_TAIL}+)\s*\[\s*({_NAME_TAIL}+)\s*(?:<<\s*(.+?)\s*)?\]")
_BANKS: Final = frozendict(
    reg=dialect.REGISTERS, vreg=dialect.VREGISTERS, csr=dialect.CSRS, scr=dialect.SCRS
)
_SPELLINGS: Final = frozendict({"": 0, "v0": 1, "v0.t": 2})
_MEMORY: Final = re.compile(rf"(.*?)\(\s*({_NAME_TAIL}+)\s*\)")

_DIRECTIVES: Final = _encoding.DIRECTIVES
_DIRECTIVE_ERRORS: Final = (
    "no directive {0}",
    "{0} takes no operands",
    ".section takes a section name",
    "no section {1}: the image has .text and .data",
    "{0} takes one or more symbol names",
    "{0} takes a name and a value",
    "{0} takes at least one value",
    "{0} takes at least one string",
    "{0} takes a size and no fill value",
    "{0} takes a boundary",
    "{0} takes only a boundary; explicit fill is unsupported",
)


@dataclass(frozen=True, slots=True)
class Site:
    """Emitted 32-bit instruction site record for link-map and freeze-contract joins.

    `site_id` is `<unit_stem>#<ordinal:05d>` in emission order. `word` is the encoded
    32-bit instruction at `address` and `source` is the 1-based assembly line number.
    """

    site_id: str
    address: int
    opcode: str
    word: int
    source: int
    section: str

    def __post_init__(self) -> None:
        if type(self.word) is not int or not 0 <= self.word < 1 << CANONICAL_BITS:
            raise ValueError("instruction site word must be an unsigned 32-bit integer")


@dataclass(slots=True)
class AssemblyItem:
    """One parsed assembly item and its current position in the layout."""

    kind: Literal["insn", "data", "align", "space", "label", "equ"]
    line: int
    section: str
    text: str = ""
    args: list[str] = field(default_factory=list)
    address: int = 0
    size: int = 0
    payload: bytes | None = None


class Assembler:
    """Lay out a source unit using one explicit instruction table."""

    def __init__(
        self,
        source: str,
        name: str = "<source>",
        *,
        isa: dialect.Dialect,
        text_base: int = TEXT_BASE,
        data_base: int = DATA_BASE,
        externals: Mapping[str, int] | None = None,
        section_limit: int | None = None,
    ) -> None:
        """Parse `source` for unit `name` with the given section bases and imported `externals`."""
        if section_limit is not None and (type(section_limit) is not int or section_limit <= 0):
            raise ValueError("section limit must be a positive integer")
        for base in (text_base, data_base):
            if type(base) is not int or not 0 <= base <= MASK64:
                raise ValueError("section bases must be unsigned 64-bit integers")
        self.isa = isa
        self.global_symbols: set[str] = set()
        self.sites: list[Site] = []
        self.constants: dict[str, tuple[int, str]] = {}
        self.name = name
        self._stem = Path(name).stem
        self.text_base = text_base
        self.data_base = data_base
        self.section_limit = section_limit
        self.externals = dict(externals) if externals is not None else {}
        self.items: list[AssemblyItem] = []
        self.symbols: dict[str, int] = {}
        self.symbol_section: dict[str, str] = {}
        self.constant_lines: dict[str, list[int]] = {}
        self.constant_values: dict[int, int] = {}
        self.section = ".text"
        # Layout can provisionally use zero for unresolved forward references.
        # Final encoding requires every symbol to resolve.
        self.strict = False
        for lineno, raw in enumerate(source.splitlines(), 1):
            try:
                _asm.ParseLine(self, raw, lineno)
            except ValueError as error:
                raise self._error(lineno, str(error)) from None

    def _error(self, lineno: int, message: str) -> AsmError:
        return AsmError(message, source=self.name, line=lineno)

    def assemble(self, *, record_sites: bool = True) -> AssemblyResult:
        """Settle the layout and emit both sections, optionally recording each instruction."""
        return _asm.Assemble(self, record_sites)

    def _constant_line(self, name: str, use_line: int) -> int:
        """Bind a use to its preceding assignment, or the first forward definition."""
        lines = self.constant_lines[name]
        return lines[_encoding.AssignmentIndex(bisect_left(lines, use_line))]

    def _ordered_constants(self, definitions: dict[int, AssemblyItem]) -> list[AssemblyItem]:
        order = TopologicalSorter[int]()
        for line, item in definitions.items():
            order.add(line, *_asm.Dependencies(self, item))
        try:
            return [definitions[line] for line in order.static_order()]
        except CycleError as error:
            cycle = cast("list[int]", error.args[1])
            names = " -> ".join(definitions[line].text for line in cycle)
            raise self._error(cycle[0], f"cyclic constant definition: {names}") from None

    def _layout(self, *, first: bool = False) -> dict[str, int]:
        return _asm.Layout(self, first)

    def _encode_word(self, item: AssemblyItem, mnemonic: str, operands: list[int], pc: int) -> int:
        try:
            return self.isa.encode(mnemonic, operands, pc)
        except AsmError as error:
            raise self._error(item.line, f"{item.text}: {error}") from None

    def _expand(self, item: AssemblyItem, pc: int) -> list[Instr]:
        return _asm.Expand(self, item, pc)

    def _operands(self, name: str, item: AssemblyItem, pc: int) -> list[int]:
        return _asm.Operands(self, name, item, pc)

    def _eval(self, text: str, item: AssemblyItem, here: int) -> int:
        return _asm.Expression(text, self, item, here)

    def value_of(self, name: str, item: AssemblyItem, here: int) -> int:
        return _asm.ValueOf(self, name, item, here)


# The lexer has already checked the complete spelling of each operator.
_EXPR_CODES: Final = bytes(_encoding.Operator(code) for code in range(128))
_BIT_OPS: Final = (operator.or_, operator.xor, operator.and_, operator.lshift, operator.rshift)
_ARITHMETIC_ERRORS: Final = (
    "invalid constant expression: division by zero",
    "invalid constant expression: negative shift count",
    "left shift exceeds the bounded expression width",
)
_PARSE_ERRORS: Final = (
    "expression ended early",
    "cannot read {!r} here",
    "unbalanced parenthesis",
    "trailing input in {!r}",
    "expression nested too deeply",
    "constant exceeds the bounded expression width",
)


_TOKEN_NAMES: Final = ("", "hex", "bin", "dec", "char", "name", "op", "space")
_SHORT_EXPRESSION: Final = 256


_lex_codes = _asm.LexCodes
_lex = _asm.Lex


def _cached_lexer(lex: dialect.Lexer) -> dialect.Lexer:
    """Reuse short token sequences across layout passes, separately for each lexer."""
    cached = lru_cache(maxsize=512)(lex)

    def tokenize(text: str) -> tuple[Token, ...]:
        return cached(text) if len(text) <= _SHORT_EXPRESSION else lex(text)

    return tokenize


_default_lexer = _cached_lexer(_lex)


def _tokenize(text: str, asm: Assembler, line: int) -> tuple[Token, ...]:
    try:
        if asm.isa._lexer is not None:
            return asm.isa._lexer(text)
        return _default_lexer(text)
    except ValueError as error:
        raise asm._error(line, str(error)) from None


def _integer(text: str, base: int, asm: Assembler, line: int) -> int:
    try:
        return int(text, base)
    except ValueError:
        raise asm._error(line, f"invalid integer literal {text!r}") from None


def _bits(plan: int, left: int, right: int, asm: Assembler, line: int) -> int:
    try:
        return _BIT_OPS[plan](left, right)
    except (ValueError, ArithmeticError) as error:
        if asm.strict:
            raise asm._error(line, f"invalid constant expression: {error}") from None
        return 0


_ROLES: Final = bytes(_encoding.ScanRole(code) for code in range(128))
_SYNTAX: Final = "".join(chr(_ROLES.index(role)) for role in range(1, 9))
_SINGLE, _DOUBLE, _HASH, _ESCAPE, _COMMA, _CLOSE, _SLASH, _OPEN = _SYNTAX
_PAIRED_COMMENT: Final = _SLASH * 2
_SPECIAL: Final = re.escape(_SYNTAX)
_EVENTS: Final = re.compile(f"[{_SPECIAL}]|[^{_SPECIAL}]++")
_LITERAL: Final = re.compile(f"{re.escape(_DOUBLE)}|{re.escape(_ESCAPE)}(.)?", re.DOTALL)
_SCAN_ERRORS: Final = {6: "unbalanced parenthesis", 7: "unterminated quoted literal"}


def _groups(text: str, comments: bool) -> Iterator[str]:
    return iter(_asm.Groups(text, comments))


def without_comment(text: str, *, scan: dialect.Scanner | None = None) -> str:
    """Discard line comments, preserving quoted strings and character constants."""
    return _asm.WithoutComment(text, scan)


def split_operands(text: str, *, scan: dialect.Scanner | None = None) -> list[str]:
    """Split on commas outside parentheses and outside quotes."""
    return _asm.SplitOperands(text, scan)


# Cache single scalars without retaining their source strings.
_literal_escape = lru_cache(maxsize=256)(_asm.Escape)
_string = _asm.String


type PseudoInstructionExpander = Callable[[Assembler, AssemblyItem, int], list[Instr]]


# Decode the fixed-size instruction records from the HoldFast planner.
_FORMS: Final = frozendict((code, name) for name, code in _encoding.FORMS.items())
_IMMEDIATE_FORMS: Final = tuple(divmod(_encoding.ImmediateForm(tag), 4) for tag in range(8))


_instructions = _asm.Instructions


def materialize_immediate(rd: int, value: int, out: list[Instr]) -> None:
    """Append the HoldFast plan for the low 64 bits of `value` into `rd`."""
    bits = _encoding.DataBits(_U64, value < 0, abs(value))
    out.extend(_instructions(rd, dialect._load_plan(bits)))


_OPCODES: Final = frozendict((code, name) for name, code in _encoding.OPCODES.items())


def _fixed(plan: int) -> PseudoInstructionExpander:
    return partial(_asm.Fixed, _asm.DecodeTemplate(plan))


PSEUDO_INSTRUCTIONS: Final[dict[str, PseudoInstructionExpander]] = {
    **{name: _fixed(plan) for name, plan in _encoding.TEMPLATES.items()},
    "li": _asm.LoadImmediate,
    "la": _asm.LoadAddress,
    "fence": _asm.Fence,
}


def assemble_file(
    source: Path,
    elf: Path,
    sites: list[Site] | None = None,
    *,
    isa: dialect.Dialect,
    section_limit: int | None = None,
) -> int:
    """Write `elf`, append any requested sites and return the section byte count."""
    if elf.exists() and elf.samefile(source):
        raise ValueError("output must differ from the source")
    asm = Assembler(
        source.read_text(encoding="utf-8"), source.name, isa=isa, section_limit=section_limit
    )
    sections, symbols, entry = asm.assemble(record_sites=sites is not None)
    image.write_elf(elf, sections, symbols, entry)
    if sites is not None:
        sites += asm.sites
    return sum(len(s.data) for s in sections)
