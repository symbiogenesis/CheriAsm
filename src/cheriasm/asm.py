# SPDX-License-Identifier: Apache-2.0
# Adapted for CheriAsm from HoldFast and FreeHold.
"""Assemble the frozen purecap dialect.

Resolve text/data layout to a fixed point, expand pseudoinstructions,
encode 32-bit words via dialect.py and emit fixed ELF64 via image.py.
"""

import operator
import re
import struct
import sys
from bisect import bisect_left
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
from typing import Final, Literal, cast

from . import _encoding, dialect, image
from .dialect import AsmError, _operand_count

# Expanded instruction ready for encoding: a mnemonic in the selected dialect and its
# integer operands in source order.
type Instr = tuple[str, list[int]]

# Lexed expression token: `(group_name, text)`.
type Token = tuple[str, str]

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


def _lexer_table() -> tuple[bytes, ...]:
    """Freeze each acceptance tag followed by the 131 transitions once."""
    return tuple(
        bytes((_encoding.LexAccept(state), *(_encoding.LexStep(state, c) for c in range(131))))
        for state in range(17)
    )


_LEX_ROWS: Final = _lexer_table()


def _lex_class(state: int, target: int) -> bytes:
    """Build a regex class for all codes that take the same lexer transition."""
    codes = bytes(c for c, step in enumerate(_LEX_ROWS[state][1:]) if step == target)
    return b"[" + re.escape(codes) + b"]" if codes else b""


def _name_class(state: int) -> str:
    """Use the same ASCII alphabet in labels, names and register operands."""
    return _lex_class(state, 5).decode("ascii")


_NAME_TAIL: Final = _name_class(5)
_NAME: Final = _name_class(0) + _NAME_TAIL + "*"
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
        self._parse(source)

    # -- parsing ------------------------------------------------------------

    def _parse(self, source: str) -> None:
        for lineno, raw in enumerate(source.splitlines(), 1):
            try:
                self._parse_line(raw, lineno)
            except ValueError as error:
                raise self._error(lineno, str(error)) from None

    def _parse_line(self, raw: str, lineno: int) -> None:
        text = without_comment(raw, scan=self.isa._scanner).strip()
        while label := LABEL_RE.prefixmatch(text):
            if label[1] == ".":
                raise self._error(lineno, "cannot redefine the location counter")
            self.items.append(AssemblyItem("label", lineno, self.section, text=label[1]))
            text = text[label.end() :].strip()
        if not text:
            return
        parts = text.split(maxsplit=1)
        head = parts[0].lower()
        args = split_operands(parts[1], scan=self.isa._scanner) if len(parts) == 2 else []
        if head.startswith("."):
            self._directive(head, args, lineno)
        else:
            self.items.append(AssemblyItem("insn", lineno, self.section, text=head, args=args))

    def _directive(self, name: str, args: list[str], lineno: int) -> None:
        tag = _DIRECTIVES.get(name, 0)
        first = args[0] if args else ""
        names = _encoding.NameCount(tag, len(args))
        valid = all(arg != "." and re.fullmatch(_NAME, arg) for arg in args[:names])
        action = _encoding.Directive(tag, len(args), first in (".text", ".data"), valid)
        if action < len(_DIRECTIVE_ERRORS):
            raise self._error(lineno, _DIRECTIVE_ERRORS[action].format(name, first))
        if action in (11, 12):
            self.section = name if action == 11 else first
            return
        if action == 13:
            self.global_symbols.update(args)
            return
        if action == 14:
            return
        if action == 15:
            self.constant_lines.setdefault(first, []).append(lineno)
            item = AssemblyItem("equ", lineno, self.section, text=first, args=args[1:])
        elif action in (16, 17):
            # Terminate each argument separately, including empty strings.
            tail = b"\0" if action == 17 else b""
            blob = b"".join(_string(a, lineno, self) + tail for a in args)
            item = AssemblyItem(
                "data", lineno, self.section, text=name, payload=blob, size=len(blob)
            )
        elif action == 18:
            item = AssemblyItem("space", lineno, self.section, args=args)
        elif action == 19:
            item = AssemblyItem("align", lineno, self.section, text=name, args=args)
        else:
            size = (action - 20) * len(args)
            item = AssemblyItem("data", lineno, self.section, text=name, args=args, size=size)
        self.items.append(item)

    def _error(self, lineno: int, message: str) -> AsmError:
        return AsmError(message, source=self.name, line=lineno)

    # -- layout -------------------------------------------------------------

    def assemble(
        self, *, record_sites: bool = True
    ) -> tuple[list[image.Section], dict[str, tuple[str, int]], int]:
        """Iterate layout before encoding because symbol-valued li can change width.

        Set `record_sites=False` to omit the per-instruction source map.
        """
        self.sites = []
        self.constants = {}
        definitions: dict[str, AssemblyItem] = {}
        assignments: dict[int, AssemblyItem] = {}
        for item in self.items:
            if item.kind not in ("label", "equ"):
                continue
            first = definitions.get(item.text)
            action = _encoding.Definition(
                item.text in self.externals,
                item.kind == "label",
                first is not None,
                first is not None and first.kind == "label",
            )
            if action == 0:
                raise self._error(
                    item.line,
                    f"{item.text} is imported from another unit and cannot be defined here",
                )
            if action == 1 and first is not None:
                raise self._error(
                    item.line, f"duplicate symbol {item.text} (first defined on line {first.line})"
                )
            definitions[item.text] = item
            if action == 3:
                assignments[item.line] = item

        constants = self._ordered_constants(assignments) if assignments else []
        self.strict = False
        iteration = 1
        while iteration:
            labels = self.symbols.copy()
            addresses = [item.address for item in constants]
            self._evaluate_constants(constants)
            self._layout(first=iteration == 1)
            iteration = _encoding.NextPass(
                iteration, labels == self.symbols, addresses == [item.address for item in constants]
            )
            if iteration == 9:
                raise AsmError("layout did not settle in eight rounds", source=self.name)

        self.strict = True
        self._evaluate_constants(constants)
        ends = self._layout()
        # The settled layout gives exact sizes. Leave space and data padding zeroed.
        text = image.Section(
            ".text", self.text_base, bytearray(ends[".text"] - self.text_base), executable=True
        )
        data = image.Section(
            ".data", self.data_base, bytearray(ends[".data"] - self.data_base), writable=True
        )
        sections = {".text": text, ".data": data}
        sites: list[Site] | None = [] if record_sites else None

        for item in self.items:
            if item.kind in ("insn", "align", "data"):
                self._encode_item(item, sections[item.section], sites)

        # Publish the source map and assignments only after every item encoded.
        if sites is not None:
            self.sites = sites
        self.constants = {name: (value, "") for name, value in self.externals.items()}
        # Publish in source order so the last assignment wins, regardless of dependencies.
        for item in assignments.values():
            self.constants[item.text] = self.constant_values[item.line], item.section
        symbols = {name: (self.symbol_section[name], value) for name, value in self.symbols.items()}
        entry = self.symbols.get("_start", self.text_base)
        return [text, data], symbols, entry

    def _constant_line(self, name: str, use_line: int) -> int:
        """Bind a use to its preceding assignment, or the first forward definition."""
        lines = self.constant_lines[name]
        return lines[_encoding.AssignmentIndex(bisect_left(lines, use_line))]

    def _ordered_constants(self, definitions: dict[int, AssemblyItem]) -> list[AssemblyItem]:
        order = TopologicalSorter[int]()
        for line, item in definitions.items():
            dependencies = (
                self._constant_line(name, line)
                for kind, name in _tokenize(item.args[0], self, line)
                if kind == "name" and name in self.constant_lines
            )
            order.add(line, *dependencies)
        try:
            return [definitions[line] for line in order.static_order()]
        except CycleError as error:
            cycle = cast("list[int]", error.args[1])
            names = " -> ".join(definitions[line].text for line in cycle)
            raise self._error(cycle[0], f"cyclic constant definition: {names}") from None

    def _evaluate_constants(self, definitions: list[AssemblyItem]) -> None:
        for item in definitions:
            self.constant_values[item.line] = self._eval(item.args[0], item, item.address)

    def _layout(self, *, first: bool = False) -> dict[str, int]:
        """Place each item and return the end address of each section."""
        bases = {".text": self.text_base, ".data": self.data_base}
        cursor = bases.copy()
        budget = self.section_limit or 0
        budget_bits = budget.bit_length()
        for item in self.items:
            here = cursor[item.section]
            item.address = here
            if item.kind == "label":
                self.symbols[item.text] = here
                self.symbol_section[item.text] = item.section
            elif item.kind == "insn" and (first or item.text in PSEUDO_INSTRUCTIONS):
                # Check operand syntax on the first pass. Only pseudo-instructions
                # can change width as labels move. Encoding resolves all operands again.
                item.size = _WORD.size * len(self._expand(item, here))
            elif item.kind == "space":
                item.size = self._eval(item.args[0], item, here)
            if item.kind == "align":
                boundary = self._eval(item.args[0], item, here)
                result = _encoding.PlaceAligned(
                    bases[item.section],
                    here,
                    item.text != ".balign",
                    boundary < 0,
                    abs(boundary),
                    budget,
                    budget_bits,
                    sys.maxsize,
                )
            else:
                result = _encoding.Place(
                    bases[item.section], here, item.size < 0, abs(item.size), budget, sys.maxsize
                )
            if result < len(_PLACEMENT_ERRORS):
                raise self._error(item.line, _PLACEMENT_ERRORS[result])
            end = result - len(_PLACEMENT_ERRORS)
            item.size = end - here
            cursor[item.section] = end
        return cursor

    def _record(
        self, sites: list[Site], item: AssemblyItem, address: int, opcode: str, word: int
    ) -> None:
        sites.append(
            Site(
                f"{self._stem}#{len(sites):05d}",
                address,
                opcode,
                word,
                item.line,
                item.section,
            )
        )

    def _encode_word(self, item: AssemblyItem, mnemonic: str, operands: list[int], pc: int) -> int:
        try:
            return self.isa.encode(mnemonic, operands, pc)
        except AsmError as error:
            raise self._error(item.line, f"{item.text}: {error}") from None

    def _encode_item(
        self, item: AssemblyItem, section: image.Section, sites: list[Site] | None
    ) -> None:
        out = section.data
        offset = item.address - section.addr
        if item.kind == "align":
            words = _encoding.PaddingWords(section.executable, item.address, item.size) - 1
            if words < 0:
                raise self._error(item.line, "executable alignment needs whole 32-bit instructions")
            if not words:
                return
            word = self._encode_word(item, "addi", [0, 0, 0], item.address)
            if sites is not None:
                for address in range(item.address, item.address + item.size, _WORD.size):
                    self._record(sites, item, address, "addi", word)
            memoryview(out)[offset : offset + item.size] = _WORD.pack(word) * words
            return
        if item.kind == "data":
            if item.payload is not None:
                out[offset : offset + item.size] = item.payload
                return
            width = item.size // len(item.args)
            span = _encoding.DataSpan(width)
            pack = _DATA_PACKERS[width]
            for arg in item.args:
                value = self._eval(arg, item, section.addr + offset)
                pack(out, offset, _encoding.DataBits(span, value < 0, abs(value)))
                offset += width
            return
        pc = item.address
        instructions = self._expand(item, pc)
        if _WORD.size * len(instructions) != item.size:
            raise self._error(item.line, f"{item.text} changed size after layout")
        for mnemonic, operands in instructions:
            word = self._encode_word(item, mnemonic, operands, pc)
            _WORD.pack_into(out, pc - section.addr, word)
            if sites is not None:
                self._record(sites, item, pc, mnemonic, word)
            pc += _WORD.size

    # -- instructions -------------------------------------------------------

    def _expand(self, item: AssemblyItem, pc: int) -> list[Instr]:
        """One source instruction as the sequence of encodable ones it is."""
        name = item.text
        if name in PSEUDO_INSTRUCTIONS:
            return PSEUDO_INSTRUCTIONS[name](self, item, pc)
        if name not in self.isa.table:
            raise self._error(item.line, f"no instruction {name}")
        return [(name, self._operands(name, item, pc))]

    def _operands(self, name: str, item: AssemblyItem, pc: int) -> list[int]:
        wanted = self.isa.signature(name)
        given = item.args
        arity = _encoding.OperandArity(len(wanted), len(given), bool(wanted) and wanted[-1] == "vm")
        if arity == 2:
            given = [*given, ""]
        elif arity == 0:
            raise self._error(item.line, _operand_count(name, len(wanted), len(given)))
        return [
            *self._operand(spec, text, item, pc) for spec, text in zip(wanted, given, strict=True)
        ]

    def _scalar(self, spec: str, text: str, item: AssemblyItem, pc: int) -> list[int]:
        bank = _BANKS.get(spec)
        number = bank.get(text.strip().lower()) if bank is not None else None
        spelling = _SPELLINGS.get(text.lower(), 3) if spec in ("vm", "v0") else 3
        action = _encoding.ScalarOperand(dialect._TAGS.get(spec, 0), spelling, number is not None)
        if action == 1 and number is not None:
            return [number]
        if action == 2:
            return [self._eval(text, item, pc)]
        if action in (3, 4):
            return [action - 3]
        if action == 5:
            return []
        if action == 6:
            raise self._error(item.line, f"no {dialect.KINDS[spec]} {text}")
        if action == 7:
            raise self._error(item.line, f"the vector mask is spelled v0.t, given {text!r}")
        if action == 8:
            raise self._error(
                item.line, f"{item.text} takes the mask register spelled v0, given {text!r}"
            )
        raise AssertionError(f"no operand kind {spec}")

    def _operand(self, spec: str, text: str, item: AssemblyItem, pc: int) -> list[int]:
        text = text.strip()
        if spec not in ("index", "mem", "mem0"):
            return self._scalar(spec, text, item, pc)
        if spec == "index":
            # Omitted scale in cs1[rs2 << scale] encodes the unscaled case.
            match = _INDEX.fullmatch(text)
            if not match:
                raise self._error(item.line, f"{item.text} takes cs1[rs2 << scale], given {text!r}")
            scale = match.group(3)
            return [
                self._register(match.group(1), item),
                self._register(match.group(2), item),
                self._eval(scale, item, pc) if scale else 0,
            ]
        match = _MEMORY.fullmatch(text)
        offset = match.group(1).strip() if match else ""
        base = self._register(match.group(2) if match else text, item)
        mode = _encoding.MemoryOperand(spec == "mem0", bool(offset))
        if not mode:
            raise self._error(item.line, f"{item.text} takes no displacement")
        if mode == 1:
            return [base]
        return [self._eval(offset, item, pc) if mode == 3 else 0, base]

    def _register(self, text: str, item: AssemblyItem) -> int:
        return self._scalar("reg", text, item, item.address)[0]

    # -- expressions --------------------------------------------------------

    def _eval(self, text: str, item: AssemblyItem, here: int) -> int:
        return _expression(text, self, item, here)

    def value_of(self, name: str, item: AssemblyItem, here: int) -> int:
        source = _encoding.SymbolSource(
            name == ".",
            name in self.symbols,
            name in self.externals,
            name in self.constant_lines,
            self.strict,
        )
        if source == 1:
            return here
        if source == 2:
            return self.symbols[name]
        if source == 3:
            return self.externals[name]
        if source == 4:
            return self.constant_values[self._constant_line(name, item.line)]
        if source == 5:
            raise self._error(item.line, f"no symbol {name}")
        return 0


# ---------------------------------------------------------------------------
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


def _lexer_pattern() -> tuple[re.Pattern[bytes], bytes]:
    """Compile the HoldFast transitions once. Only self-loops repeat."""
    tags = [0]

    def step(state: int) -> bytes:
        row = _LEX_ROWS[state]
        loop = _lex_class(state, state) if state else b""
        choices = [
            _lex_class(state, target) + step(target) for target in sorted(set(row[1:]) - {0, state})
        ]
        # Try longer continuations first. An empty capture at a successful
        # exit gives its tag even after backing up from an incomplete prefix.
        if row[0]:
            choices.append(b"()")
            tags.append(row[0])
        run = loop + b"*+" if loop else b""
        return run + b"(?:" + b"|".join(choices) + b")"

    return re.compile(step(0)), bytes(tags)


_TOKEN, _LEX_TAGS = _lexer_pattern()


def _lex_codes(text: str) -> bytes:
    if text.isascii():
        return text.encode("ascii")
    return bytes(
        ord(c) if c.isascii() else 128 if c.isdecimal() else 129 if c.isspace() else 130
        for c in text
    )


def _lex(text: str) -> tuple[Token, ...]:
    codes = _lex_codes(text)
    tokens: list[Token] = []
    start = 0
    while start < len(codes):
        token = _TOKEN.prefixmatch(codes, start)
        if token is None or token.lastindex is None:
            raise ValueError(f"cannot read {text[start:]!r}")
        stop = token.end()
        tag = _LEX_TAGS[token.lastindex]
        if tag != 7:
            tokens.append((_TOKEN_NAMES[tag], text[start:stop]))
        start = stop
    return tuple(tokens)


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


def _value(token: Token, asm: Assembler, item: AssemblyItem, here: int) -> int:
    kind, text = token
    if kind == "name":
        return asm.value_of(text, item, here)
    if kind == "char":
        return _encoding.Unescape(ord(text[2])) if len(text) == 4 else ord(text[1])
    # Use decimal explicitly for leading zeros. int validates digit separators.
    try:
        return int(text, 10 if kind == "dec" else 0)
    except ValueError:
        raise asm._error(item.line, f"invalid integer literal {text!r}") from None


def _binary(frame: int, left: int, right: int, asm: Assembler, line: int) -> int:
    plan = _encoding.ExprBinary(
        frame, left < 0, abs(left), right < 0, abs(right), asm.strict, asm.section_limit is not None
    )
    if plan >= 16:
        return dialect._signed(plan)
    if plan >= len(_BIT_OPS):
        raise asm._error(line, _ARITHMETIC_ERRORS[plan - len(_BIT_OPS)])
    try:
        return _BIT_OPS[plan](left, right)
    except (ValueError, ArithmeticError) as error:
        if asm.strict:
            raise asm._error(line, f"invalid constant expression: {error}") from None
        return 0


def _expression(text: str, asm: Assembler, item: AssemblyItem, here: int) -> int:
    tokens = _tokenize(text, asm, item.line)
    bounded = asm.section_limit is not None
    limit = sys.getrecursionlimit()
    # The common single-leaf case needs neither stack.
    if len(tokens) == 1 and tokens[0][0] != "op":
        value = _value(tokens[0], asm, item, here)
        if bounded and _encoding.ExprStep(False, 0, 0, limit, value.bit_length()):
            raise asm._error(item.line, _PARSE_ERRORS[-1])
        return value
    operators = [0]
    values: list[int] = []
    needed = True
    at = 0
    while True:
        kind, spelling = tokens[at] if at < len(tokens) else ("op", "\0")
        token = _EXPR_CODES[ord(spelling[0])] if kind == "op" else 4
        bits = values[-1].bit_length() if bounded and not needed else 0
        action = _encoding.ExprStep(needed, operators[-1], token, limit, bits)
        if action == 0:
            return values[0]
        if action >= 16:
            operators.append(action)
            needed = True
        elif action == 1:
            values.append(_value(tokens[at], asm, item, here))
            needed = False
        elif action == 2:
            operators.pop()
        elif action == 3:
            value = values[-1]
            values[-1] = dialect._signed(
                _encoding.ExprUnary(operators.pop(), value < 0, abs(value))
            )
            continue
        elif action == 4:
            right = values.pop()
            values[-1] = _binary(operators.pop(), values[-1], right, asm, item.line)
            continue
        else:
            message = _PARSE_ERRORS[action - 5].format(spelling if action == 6 else text)
            raise asm._error(item.line, message)
        at += 1


# An ordinary run clears at most one pending escape and otherwise leaves
# the scanner unchanged. Pass its first code point in a single transition.
_ROLES: Final = bytes(_encoding.ScanRole(code) for code in range(128))
_SYNTAX: Final = "".join(chr(_ROLES.index(role)) for role in range(1, 9))
_SINGLE, _DOUBLE, _HASH, _ESCAPE, _COMMA, _CLOSE, _SLASH, _OPEN = _SYNTAX
_PAIRED_COMMENT: Final = _SLASH * 2
_SPECIAL: Final = re.escape(_SYNTAX)
_EVENTS: Final = re.compile(f"[{_SPECIAL}]|[^{_SPECIAL}]++")
_LITERAL: Final = re.compile(f"{re.escape(_DOUBLE)}|{re.escape(_ESCAPE)}(.)?", re.DOTALL)
_SCAN_ERRORS: Final = {6: "unbalanced parenthesis", 7: "unterminated quoted literal"}


def _groups(text: str, comments: bool) -> Iterator[str]:
    """Yield comment-free text or top-level operand groups in one pass."""
    state = start = 0
    for match in _EVENTS.finditer(text):
        at = match.start()
        state = _encoding.ScanStep(state, ord(text[at]), comments, text.startswith(_SLASH, at + 1))
        if state == 5:
            yield text[start:at]
            if comments:
                return
            state = 0
            start = at + 1
        elif state == 6:
            raise ValueError(_SCAN_ERRORS[state])
    status = _encoding.ScanEnd(state)
    if status != 5:
        raise ValueError(_SCAN_ERRORS[status])
    yield text[start:]


def _unquoted(text: str) -> bool:
    return _DOUBLE not in text and _SINGLE not in text


def without_comment(text: str, *, scan: dialect.Scanner | None = None) -> str:
    """Discard line comments, preserving quoted strings and character constants."""
    if scan is None and _unquoted(text):
        return text.partition(_HASH)[0].partition(_PAIRED_COMMENT)[0]
    return next((scan or _groups)(text, True))


def split_operands(text: str, *, scan: dialect.Scanner | None = None) -> list[str]:
    """Split on commas outside parentheses and outside quotes."""
    if not text.strip():
        return []
    if scan is None and _unquoted(text) and _OPEN not in text and _CLOSE not in text:
        fields = text.split(_COMMA)
    else:
        fields = (scan or _groups)(text, False)
    out = [field.strip() for field in fields]
    if not all(out):
        raise ValueError("missing operand")
    return out


@lru_cache(maxsize=256)
def _literal_escape(scalar: str | None) -> str | None:
    """Cache one decoded scalar at a time, never a match or its source string."""
    value = _encoding.LiteralEscape(scalar is not None, ord(scalar or "\0"))
    return chr(value - 1) if value else None


def _string(text: str, line: int, asm: Assembler) -> bytes:
    """Encode only after validating all quotes and escapes."""

    def invalid() -> AsmError:
        return asm._error(line, f"expected a quoted string, got {text!r}")

    def escape(match: re.Match[str]) -> str:
        decoded = _literal_escape(match[1])
        if decoded is None:
            raise invalid()
        return decoded

    if asm.isa._literal is not None:
        if (decoded := asm.isa._literal(text)) is not None:
            return decoded
    elif text and _encoding.LiteralBounds(len(text), ord(text[0]), ord(text[-1])):
        return _LITERAL.sub(escape, text[1:-1]).encode()
    raise invalid()


# ---------------------------------------------------------------------------
# Pseudo-instructions


type PseudoInstructionExpander = Callable[[Assembler, AssemblyItem, int], list[Instr]]


# Decode the fixed-size instruction records from the HoldFast planner.
_FORMS: Final = frozendict((code, name) for name, code in _encoding.FORMS.items())
_IMMEDIATE_FORMS: Final = tuple(divmod(_encoding.ImmediateForm(tag), 4) for tag in range(8))


def _instructions(rd: int, plan: int) -> Iterator[Instr]:
    if not 0 < plan < 1 << (8 * 23):
        raise ValueError("invalid HoldFast instruction plan")
    registers = ((rd,), (rd, 0), (rd, rd))
    while plan:
        plan, record = divmod(plan, 1 << 23)
        biased, tag = divmod(record, 8)
        immediate = biased - (1 << 19)
        if not tag:
            raise ValueError("invalid HoldFast instruction tag")
        opcode, mode = _IMMEDIATE_FORMS[tag]
        yield _FORMS[opcode], [*registers[mode], immediate]


def materialize_immediate(rd: int, value: int, out: list[Instr]) -> None:
    """Append the HoldFast plan for the low 64 bits of `value` into `rd`."""
    bits = _encoding.DataBits(_U64, value < 0, abs(value))
    out.extend(_instructions(rd, dialect._load_plan(bits)))


def _load_operands(asm: Assembler, item: AssemblyItem, pc: int, error: str) -> tuple[int, int]:
    if len(item.args) != 2:
        raise asm._error(item.line, error)
    return asm._register(item.args[0], item), asm._eval(item.args[1], item, pc)


def _expand_li(asm: Assembler, item: AssemblyItem, pc: int) -> list[Instr]:
    rd, value = _load_operands(asm, item, pc, "li takes a register and a value")
    bits = _encoding.DataBits(_U64, value < 0, abs(value))
    return list(_instructions(rd, asm.isa._load_plan(bits)))


def _expand_la(asm: Assembler, item: AssemblyItem, pc: int) -> list[Instr]:
    """Expand `la cd, symbol` into PC-relative `auipcc` + `cincoffsetimm`."""
    cd, target = _load_operands(asm, item, pc, "la takes a register and a symbol")
    delta = dialect._displacement(target, pc)
    plan = asm.isa._address_plan(delta, asm.strict)
    if not plan:
        raise asm._error(item.line, "la target outside PC-relative range")
    return list(_instructions(cd, plan))


# Decode fixed HoldFast templates once, independent of the selected table.
_OPCODES: Final = frozendict((code, name) for name, code in _encoding.OPCODES.items())
_LITERALS: Final = (0, 1, -1)
_INPUT_KINDS: Final = ("reg", "csr", "sym")


def _fixed(plan: int) -> PseudoInstructionExpander:
    count = _encoding.TemplateArity(plan)
    if count > 3:
        raise ValueError("invalid HoldFast pseudoinstruction")
    opcode, fields = divmod(plan, 4096)
    name = _OPCODES[opcode]
    first, rest = divmod(fields, 256)
    second, third = divmod(rest, 16)
    selectors = (first, second, third) if third else (first, second)
    sources = tuple(divmod(value, 4) for value in selectors)

    # No operand parsing is needed for nop and ret. The caller owns the list.
    literals = tuple(_LITERALS[kind - 1] for _, kind in sources) if not count else ()

    def expand(asm: Assembler, item: AssemblyItem, pc: int) -> list[Instr]:
        if len(item.args) != count:
            raise asm._error(item.line, _operand_count(item.text, count, len(item.args)))
        if literals:
            return [(name, list(literals))]
        operands = []
        for position, kind in sources:
            if not position:
                operands.append(_LITERALS[kind - 1])
            else:
                operands.extend(asm._scalar(_INPUT_KINDS[kind], item.args[position - 1], item, pc))
        return [(name, operands)]

    return expand


def _fence_set(asm: Assembler, item: AssemblyItem, text: str) -> int:
    mask = 0
    for char in text.strip().lower():
        mask = _encoding.FenceStep(mask, ord(char))
        if mask == 16:
            return asm._eval(text, item, item.address)
    return _encoding.FenceDefault(mask)


def _expand_fence(asm: Assembler, item: AssemblyItem, _pc: int) -> list[Instr]:
    if len(item.args) not in (0, 2):
        raise asm._error(item.line, "fence takes two ordering sets, or none")
    return [("fence", [_fence_set(asm, item, text) for text in item.args or ("", "")])]


PSEUDO_INSTRUCTIONS: Final[dict[str, PseudoInstructionExpander]] = {
    **{name: _fixed(plan) for name, plan in _encoding.TEMPLATES.items()},
    "li": _expand_li,
    "la": _expand_la,
    "fence": _expand_fence,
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
