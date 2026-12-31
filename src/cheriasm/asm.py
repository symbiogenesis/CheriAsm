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
from .dialect import AsmError

# Expanded instruction ready for encoding: a mnemonic in the selected dialect and its
# integer operands in source order.
type Instr = tuple[str, list[int]]

# Lexed expression token: `(group_name, text)`.
type Token = tuple[str, str]

# Default 16-byte-aligned base addresses for `.text` and `.data`.
TEXT_BASE = 0x8000_0000
DATA_BASE = 0x8000_8000

CANONICAL_BITS: Final = 32
MASK64 = (1 << 64) - 1
_WORD = struct.Struct("<I")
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


def _name_class(state: int) -> str:
    """Use the same ASCII alphabet in labels, names and register operands."""
    codes = bytes(c for c, target in enumerate(_LEX_ROWS[state][1:]) if target == 5)
    return "[" + re.escape(codes.decode("ascii")) + "]"


_NAME_TAIL: Final = _name_class(5)
_NAME: Final = _name_class(0) + _NAME_TAIL + "*"
LABEL_RE: Final = re.compile(rf"({_NAME})\s*:")
_INDEX: Final = re.compile(rf"({_NAME_TAIL}+)\s*\[\s*({_NAME_TAIL}+)\s*(?:<<\s*(.+?)\s*)?\]")
_MEMORY: Final = re.compile(rf"(.*?)\(\s*({_NAME_TAIL}+)\s*\)")

# Data directives and their byte widths.
_DATA_WIDTHS: Final = frozendict({".byte": 1, ".half": 2, ".word": 4, ".dword": 8})

_ESCAPED: Final = re.compile(r"\\(.)", re.DOTALL)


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
        if name in (".text", ".data"):
            if args:
                raise self._error(lineno, f"{name} takes no operands")
            self.section = name
        elif name == ".section":
            if not args:
                raise self._error(lineno, ".section takes a section name")
            if args[0] not in (".text", ".data"):
                raise self._error(lineno, f"no section {args[0]}: the image has .text and .data")
            self.section = args[0]
        elif name in (".globl", ".global"):
            if not args or any(not re.fullmatch(_NAME, s) or s == "." for s in args):
                raise self._error(lineno, f"{name} takes one or more symbol names")
            self.global_symbols.update(args)
        elif name in (".type", ".size"):
            pass
        elif name in (".equ", ".set"):
            if len(args) != 2 or not re.fullmatch(_NAME, args[0]) or args[0] == ".":
                raise self._error(lineno, f"{name} takes a name and a value")
            self.constant_lines.setdefault(args[0], []).append(lineno)
            self.items.append(
                AssemblyItem("equ", lineno, self.section, text=args[0], args=args[1:])
            )
        elif name in _DATA_WIDTHS:
            if not args:
                raise self._error(lineno, f"{name} takes at least one value")
            width = _DATA_WIDTHS[name]
            self.items.append(
                AssemblyItem(
                    "data", lineno, self.section, text=name, args=args, size=width * len(args)
                )
            )
        elif name in (".ascii", ".asciz", ".string"):
            if not args:
                raise self._error(lineno, f"{name} takes at least one string")
            # Terminate each argument separately. `.asciz "a", "b"` emits `a\0b\0`.
            tail = b"" if name == ".ascii" else b"\0"
            blob = b"".join(_string(a, lineno, self) + tail for a in args)
            self.items.append(
                AssemblyItem("data", lineno, self.section, text=name, payload=blob, size=len(blob))
            )
        elif name in (".space", ".zero"):
            if len(args) != 1:
                raise self._error(lineno, f"{name} takes a size and no fill value")
            self.items.append(AssemblyItem("space", lineno, self.section, args=args))
        elif name in (".align", ".p2align", ".balign"):
            if not args:
                raise self._error(lineno, f"{name} takes a boundary")
            if len(args) != 1:
                raise self._error(
                    lineno, f"{name} takes only a boundary; explicit fill is unsupported"
                )
            self.items.append(AssemblyItem("align", lineno, self.section, text=name, args=args))
        else:
            raise self._error(lineno, f"no directive {name}")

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
            if item.text in self.externals:
                raise self._error(
                    item.line,
                    f"{item.text} is imported from another unit and cannot be defined here",
                )
            first = definitions.get(item.text)
            if first is not None and (first.kind == "label" or item.kind == "label"):
                raise self._error(
                    item.line, f"duplicate symbol {item.text} (first defined on line {first.line})"
                )
            definitions[item.text] = item
            if item.kind == "equ":
                assignments[item.line] = item

        constants = self._ordered_constants(assignments) if assignments else []
        self.strict = False
        for iteration in range(8):
            previous = self.symbols.copy(), [item.address for item in constants]
            self._evaluate_constants(constants)
            self._layout(first=iteration == 0)
            if previous == (self.symbols, [item.address for item in constants]):
                break
        else:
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

    def _constant_line(self, name: str, use_line: int) -> int | None:
        """Bind a use to its preceding assignment, or the first forward definition."""
        lines = self.constant_lines.get(name)
        if lines is None:
            return None
        return lines[max(0, bisect_left(lines, use_line) - 1)]

    def _ordered_constants(self, definitions: dict[int, AssemblyItem]) -> list[AssemblyItem]:
        order = TopologicalSorter[int]()
        for line, item in definitions.items():
            dependencies = [
                self._constant_line(name, line)
                for kind, name in _tokenize(item.args[0], self, line)
                if kind == "name"
            ]
            order.add(line, *(dependency for dependency in dependencies if dependency is not None))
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
                item.size = 4 * len(self._expand(item, here))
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
            if item.section != ".text" or not item.size:
                return
            if item.address % 4 or item.size % 4:
                raise self._error(item.line, "executable alignment needs whole 32-bit instructions")
            word = self._encode_word(item, "addi", [0, 0, 0], item.address)
            if sites is not None:
                for address in range(item.address, item.address + item.size, 4):
                    self._record(sites, item, address, "addi", word)
            memoryview(out)[offset : offset + item.size] = _WORD.pack(word) * (item.size // 4)
            return
        if item.kind == "data":
            if item.payload is not None:
                out[offset : offset + item.size] = item.payload
                return
            width = _DATA_WIDTHS[item.text]
            mask = (1 << (8 * width)) - 1
            for i, arg in enumerate(item.args):
                value = self._eval(arg, item, item.address + i * width)
                out[offset : offset + width] = (value & mask).to_bytes(width, "little")
                offset += width
            return
        pc = item.address
        instructions = self._expand(item, pc)
        if 4 * len(instructions) != item.size:
            raise self._error(item.line, f"{item.text} changed size after layout")
        for mnemonic, operands in instructions:
            word = self._encode_word(item, mnemonic, operands, pc)
            _WORD.pack_into(out, pc - section.addr, word)
            if sites is not None:
                self._record(sites, item, pc, mnemonic, word)
            pc += 4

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
        # Supply an empty operand for an omitted trailing vector mask.
        if wanted and wanted[-1] == "vm" and len(given) == len(wanted) - 1:
            given = [*given, ""]
        if len(given) != len(wanted):
            raise self._error(item.line, f"{name} takes {len(wanted)} operands, given {len(given)}")
        return [
            *self._operand(spec, text, item, pc) for spec, text in zip(wanted, given, strict=True)
        ]

    def _operand(self, spec: str, text: str, item: AssemblyItem, pc: int) -> list[int]:
        text = text.strip()
        if spec == "reg":
            return [self._register(text, item)]
        if spec == "vreg":
            key = text.lower()
            if key not in dialect.VREGISTERS:
                raise self._error(item.line, f"no vector register {text}")
            return [dialect.VREGISTERS[key]]
        if spec == "vm":
            # The vm bit is set for unmasked instructions and cleared for v0.t.
            if not text:
                return [1]
            if text.lower() != "v0.t":
                raise self._error(item.line, f"the vector mask is spelled v0.t, given {text!r}")
            return [0]
        if spec in ("imm", "sym"):
            return [self._eval(text, item, pc)]
        if spec == "v0":
            # Assembly spells out v0. Its encoding bit is fixed.
            if text.lower() != "v0":
                raise self._error(
                    item.line, f"{item.text} takes the mask register spelled v0, given {text!r}"
                )
            return []
        if spec == "csr":
            key = text.lower()
            return [dialect.CSRS[key]] if key in dialect.CSRS else [self._eval(text, item, pc)]
        if spec == "scr":
            key = text.lower()
            if key not in dialect.SCRS:
                raise self._error(item.line, f"no special capability register {text}")
            return [dialect.SCRS[key]]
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
        if spec in ("mem", "mem0"):
            match = _MEMORY.fullmatch(text)
            if match:
                offset = match.group(1).strip()
                base = self._register(match.group(2), item)
            else:
                offset, base = "", self._register(text, item)
            if spec == "mem0":
                if offset:
                    raise self._error(item.line, f"{item.text} takes no displacement")
                return [base]
            return [self._eval(offset, item, pc) if offset else 0, base]
        raise AssertionError(f"no operand kind {spec}")

    def _register(self, text: str, item: AssemblyItem) -> int:
        key = text.strip().lower()
        if key not in dialect.REGISTERS:
            raise self._error(item.line, f"no register {text}")
        return dialect.REGISTERS[key]

    # -- expressions --------------------------------------------------------

    def _eval(self, text: str, item: AssemblyItem, here: int) -> int:
        return _expression(text, self, item, here)

    def value_of(self, name: str, item: AssemblyItem, here: int) -> int:
        if name == ".":
            return here
        if name in self.symbols:
            return self.symbols[name]
        if name in self.externals:
            return self.externals[name]
        definition = self._constant_line(name, item.line)
        if definition is not None:
            return self.constant_values[definition]
        if self.strict:
            raise self._error(item.line, f"no symbol {name}")
        return 0


# ---------------------------------------------------------------------------
# Operator numbers are shared with the HoldFast expression machine. Leaves
# and the end marker carry no operator spelling. Only the host supplies
# unbounded bit primitives and storage for the two stacks.
_EXPR_CODES: Final = frozendict(
    {
        name: i
        for i, name in enumerate(
            ("", "(", ")", "~", "atom", "|", "^", "&", "<<", ">>", "+", "-", "*", "/", "%")
        )
    }
)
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


def _lexer_runs() -> dict[int, re.Pattern[bytes]]:
    """Compile self-loops from the same table to skip long token runs."""
    runs: dict[int, re.Pattern[bytes]] = {}
    for state, row in enumerate(_LEX_ROWS[1:], start=1):
        codes = bytes(c for c, target in enumerate(row[1:]) if target == state)
        if codes and row[0]:
            runs[state] = re.compile(b"[" + re.escape(codes) + b"]++")
    return runs


_LEX_RUNS: Final = _lexer_runs()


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
    length = len(codes)
    while start < length:
        row = _LEX_ROWS[0]
        cursor = stop = start
        tag = 0
        while cursor < length:
            state = row[codes[cursor] + 1]
            if not state:
                break
            row = _LEX_ROWS[state]
            cursor += 1
            if (
                length > 256
                and (run := _LEX_RUNS.get(state))
                and (m := run.prefixmatch(codes, cursor))
            ):
                cursor = m.end()
            if row[0]:
                stop, tag = cursor, row[0]
        if not tag:
            raise ValueError(f"cannot read {text[start:]!r}")
        if tag != 7:
            tokens.append((_TOKEN_NAMES[tag], text[start:stop]))
        start = stop
    return tuple(tokens)


# Layout reuses short expressions, but names and locations can vary every pass.
_cached_lex = lru_cache(maxsize=512)(_lex)


def _tokenize(text: str, asm: Assembler, line: int) -> tuple[Token, ...]:
    try:
        if asm.isa._lexer is not None:
            return asm.isa._lexer(text)
        return _cached_lex(text) if len(text) <= 256 else _lex(text)
    except ValueError as error:
        raise asm._error(line, str(error)) from None


def _value(token: Token, asm: Assembler, item: AssemblyItem, here: int) -> int:
    kind, text = token
    if kind == "name":
        return asm.value_of(text, item, here)
    if kind == "char":
        return ord(_unescape(text[1:-1]))
    # Use decimal explicitly for leading zeros. int validates digit separators.
    try:
        return int(text, 10 if kind == "dec" else 0)
    except ValueError:
        raise asm._error(item.line, f"invalid integer literal {text!r}") from None


def _binary(op: int, left: int, right: int, asm: Assembler, line: int) -> int:
    plan = _encoding.ExprBinary(
        op, left < 0, abs(left), right < 0, abs(right), asm.strict, asm.section_limit is not None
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
        if bounded and _encoding.ExprStep(False, 0, 0, 1, limit, value.bit_length()):
            raise asm._error(item.line, _PARSE_ERRORS[-1])
        return value
    operators = [0]
    values: list[int] = []
    needed = True
    groups = at = 0
    while True:
        kind, spelling = tokens[at] if at < len(tokens) else ("op", "")
        token = _EXPR_CODES[spelling] if kind == "op" else 4
        top = operators[-1]
        bits = values[-1].bit_length() if bounded and not needed else 0
        action = _encoding.ExprStep(needed, top, token, len(operators) + groups, limit, bits)
        if action == 0:
            return values[0]
        if action >= 16:
            operators.append(action - 16)
            groups += action == 17
            needed = True
        elif action == 1:
            values.append(_value(tokens[at], asm, item, here))
            needed = False
        elif action == 2:
            operators.pop()
            groups -= 1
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
_EVENTS: Final = re.compile(r"""['"\\(),#/]|[^'"\\(),#/]++""")
_SCAN_ERRORS: Final = {6: "unbalanced parenthesis", 7: "unterminated quoted literal"}


def _groups(text: str, comments: bool) -> Iterator[str]:
    """Yield comment-free text or top-level operand groups in one pass."""
    state = start = 0
    for match in _EVENTS.finditer(text):
        at = match.start()
        state = _encoding.ScanStep(state, ord(text[at]), comments, text.startswith("/", at + 1))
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


def without_comment(text: str, *, scan: dialect.Scanner | None = None) -> str:
    """Discard line comments, preserving quoted strings and character constants."""
    if scan is None and '"' not in text and "'" not in text:
        return text.partition("#")[0].partition("//")[0]
    return next((scan or _groups)(text, True))


def split_operands(text: str, *, scan: dialect.Scanner | None = None) -> list[str]:
    """Split on commas outside parentheses and outside quotes."""
    if not text.strip():
        return []
    if scan is None and '"' not in text and "'" not in text and "(" not in text and ")" not in text:
        fields = text.split(",")
    else:
        fields = (scan or _groups)(text, False)
    out = [field.strip() for field in fields]
    if not all(out):
        raise ValueError("missing operand")
    return out


def _unescape(text: str) -> str:
    if "\\" not in text:
        return text
    return _ESCAPED.sub(lambda match: chr(_encoding.Unescape(ord(match[1]))), text)


def _string(text: str, line: int, asm: Assembler) -> bytes:
    if asm.isa._literal is not None:
        decoded = asm.isa._literal(text)
        if decoded is not None:
            return decoded
    elif re.fullmatch(r'"(?:[^"\\]|\\.)*+"', text):
        return _unescape(text[1:-1]).encode()
    raise asm._error(line, f"expected a quoted string, got {text!r}")


# ---------------------------------------------------------------------------
# Pseudo-instructions


type PseudoInstructionExpander = Callable[[Assembler, AssemblyItem, int], list[Instr]]


# Decode the fixed-size instruction records from the HoldFast planner.
_FORMS: Final = ("", "lui", "addiw", "addiw", "slli", "addi", "auipcc", "cincoffsetimm")


def _instructions(rd: int, plan: int) -> Iterator[Instr]:
    if not 0 < plan < 1 << (8 * 23):
        raise ValueError("invalid HoldFast instruction plan")
    while plan:
        plan, record = divmod(plan, 1 << 23)
        biased, tag = divmod(record, 8)
        immediate = biased - (1 << 19)
        if not tag:
            raise ValueError("invalid HoldFast instruction tag")
        if tag in (1, 6):
            yield _FORMS[tag], [rd, immediate]
        else:
            yield _FORMS[tag], [rd, 0 if tag == 2 else rd, immediate]


def materialize_immediate(rd: int, value: int, out: list[Instr]) -> None:
    """Append the HoldFast plan for the low 64 bits of `value` into `rd`."""
    out.extend(_instructions(rd, dialect._load_plan(value & MASK64)))


def _expand_li(asm: Assembler, item: AssemblyItem, pc: int) -> list[Instr]:
    if len(item.args) != 2:
        raise asm._error(item.line, "li takes a register and a value")
    rd = asm._register(item.args[0], item)
    bits = asm._eval(item.args[1], item, pc) & MASK64
    return list(_instructions(rd, asm.isa._load_plan(bits)))


def _expand_la(asm: Assembler, item: AssemblyItem, pc: int) -> list[Instr]:
    """Expand `la cd, symbol` into PC-relative `auipcc` + `cincoffsetimm`."""
    if len(item.args) != 2:
        raise asm._error(item.line, "la takes a register and a symbol")
    cd = asm._register(item.args[0], item)
    delta = dialect._displacement(asm._eval(item.args[1], item, pc), pc)
    plan = asm.isa._address_plan(delta)
    if not plan:
        if asm.strict:
            raise asm._error(item.line, "la target outside PC-relative range")
        # A forward target can still be zero. Only the size matters during layout.
        plan = asm.isa._address_plan(0)
    return list(_instructions(cd, plan))


# Decode fixed HoldFast templates once, independent of the selected table.
_OPCODES: Final = (
    "",
    "addi",
    "xori",
    "sub",
    "sltiu",
    "sltu",
    "csrrs",
    "csrrw",
    "cjal",
    "cjalr",
    "beq",
    "bne",
    "bge",
    "blt",
    "bltu",
    "bgeu",
)
_LITERALS: Final = (0, 1, -1)


def _fixed(plan: int) -> PseudoInstructionExpander:
    opcode, fields = divmod(plan, 4096)
    first, rest = divmod(fields, 256)
    second, third = divmod(rest, 16)
    selectors = (first, second, third) if third else (first, second)
    if not 0 < opcode < len(_OPCODES) or not all(selectors):
        raise ValueError("invalid HoldFast pseudoinstruction")
    name = _OPCODES[opcode]
    sources = tuple(divmod(value, 4) for value in selectors)
    inputs = sorted(index for index, _ in sources if index)
    count = len(inputs)
    if inputs != list(range(1, count + 1)) or any(pos and kind == 3 for pos, kind in sources):
        raise ValueError("invalid HoldFast operand selector")

    # No operand parsing is needed for nop and ret. The caller owns the list.
    literals = tuple(_LITERALS[kind - 1] for _, kind in sources) if not count else ()

    def expand(asm: Assembler, item: AssemblyItem, pc: int) -> list[Instr]:
        if len(item.args) != count:
            raise asm._error(
                item.line, f"{item.text} takes {count} operands, given {len(item.args)}"
            )
        if literals:
            return [(name, list(literals))]
        operands = []
        for position, kind in sources:
            if not position:
                operands.append(_LITERALS[kind - 1])
            elif kind == 0:
                operands.append(asm._register(item.args[position - 1], item))
            elif kind == 1:
                operands.extend(asm._operand("csr", item.args[position - 1], item, pc))
            else:
                operands.append(asm._eval(item.args[position - 1], item, pc))
        return [(name, operands)]

    return expand


def _fence_set(asm: Assembler, item: AssemblyItem, text: str) -> int:
    ordering = text.strip().lower()
    if all(c in "iorw" for c in ordering):
        return _encoding.Ordering(
            "i" in ordering, "o" in ordering, "r" in ordering, "w" in ordering
        )
    return asm._eval(text, item, item.address)


def _expand_fence(asm: Assembler, item: AssemblyItem, _pc: int) -> list[Instr]:
    if len(item.args) not in (0, 2):
        raise asm._error(item.line, "fence takes two ordering sets, or none")
    pred, succ = [*item.args, "", ""][:2]
    return [("fence", [_fence_set(asm, item, pred), _fence_set(asm, item, succ)])]


_TEMPLATES: Final = frozendict[str, int | PseudoInstructionExpander](
    {
        "nop": _encoding.ExpandNop(),
        "mv": _encoding.ExpandMv(),
        "not": _encoding.ExpandNot(),
        "neg": _encoding.ExpandNeg(),
        "seqz": _encoding.ExpandSeqz(),
        "snez": _encoding.ExpandSnez(),
        "li": _expand_li,
        "la": _expand_la,
        "fence": _expand_fence,
        "csrr": _encoding.ExpandCsrr(),
        "csrw": _encoding.ExpandCsrw(),
        "j": _encoding.ExpandJ(),
        "call": _encoding.ExpandCall(),
        "ret": _encoding.ExpandRet(),
        "cjr": _encoding.ExpandCjr(),
        "beqz": _encoding.ExpandBeqz(),
        "bnez": _encoding.ExpandBnez(),
        "blez": _encoding.ExpandBlez(),
        "bgez": _encoding.ExpandBgez(),
        "bltz": _encoding.ExpandBltz(),
        "bgtz": _encoding.ExpandBgtz(),
        "bgt": _encoding.ExpandBgt(),
        "ble": _encoding.ExpandBle(),
        "bgtu": _encoding.ExpandBgtu(),
        "bleu": _encoding.ExpandBleu(),
    }
)

PSEUDO_INSTRUCTIONS: Final[dict[str, PseudoInstructionExpander]] = {
    name: _fixed(plan) if isinstance(plan, int) else plan for name, plan in _TEMPLATES.items()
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
