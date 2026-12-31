# SPDX-License-Identifier: Apache-2.0
# Adapted for CheriAsm from HoldFast and FreeHold.
"""Write and inspect fixed-address ELF64 RISC-V executables.

Keep the Python image types and byte operations here. The generated
HoldFast bindings perform layout, emission and physical-load validation.
"""

import struct
from bisect import bisect_right
from collections.abc import Mapping, Sequence, Set
from dataclasses import dataclass, field
from operator import attrgetter, contains, itemgetter
from pathlib import Path
from typing import NamedTuple, Never

from . import _encoding, _image

EM_RISCV = 243
ET_EXEC = 2

PT_LOAD = 1
PF_X, PF_W, PF_R = 1, 2, 4

SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_NOBITS = 1, 2, 3, 8
SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 0x1, 0x2, 0x4

STB_LOCAL = 0
STB_GLOBAL = 1
STT_NOTYPE = 0

# Read whole little-endian words. The HoldFast reader decodes their fields.
_ELF_HEADER = struct.Struct("<8Q")
_PROGRAM_HEADER = struct.Struct("<6Q8x")
_SECTION_HEADER = struct.Struct("<5Q24x")
_REGION_ADDRESS = itemgetter(0)
_PHYSICAL = attrgetter("physical")
EHDR_SIZE, PHDR_SIZE = _ELF_HEADER.size, _PROGRAM_HEADER.size
SHDR_SIZE, SYM_SIZE = _SECTION_HEADER.size, 24
_contains = contains
_repr = repr


class _Header(NamedTuple):
    entry: int
    programs: range
    shoff: int
    numbers: int


class _ProgramHeader(NamedTuple):
    flags: int
    offset: int
    virtual: int
    physical: int
    file_size: int
    memory_size: int


class _SectionHeader(NamedTuple):
    tag: int
    flags: int
    address: int
    offset: int
    size: int


def _fail(message: str) -> Never:
    raise ValueError(message)


def _integer(value: object) -> bool:
    return type(value) is int


def _slice[T: (bytes, memoryview)](data: T, start: int, end: int) -> T:
    return data[start:end]


def _index32(index: int) -> int:
    """Keep the struct packing exception for out-of-range table indices."""
    if index < 0 or not _encoding.TableIndex(index):
        raise struct.error("'I' format requires 0 <= number <= 4294967295")
    return index


@dataclass(frozen=True)
class LoadSegment:
    """One verified PT_LOAD segment in the ELF64 executable."""

    address: int
    flags: int
    data: bytes


@dataclass(frozen=True)
class FixedElfLoads:
    entry: int
    segments: tuple[LoadSegment, ...]

    def executable_image(self) -> ExecutableImage:
        """Reuse the executable segments in the address order established by read_fixed_loads."""
        return _image.Executable(self)


def read_fixed_loads(raw: bytes, *, allow_empty_loads: bool = False) -> FixedElfLoads:
    """Read disjoint, fully initialized physical loads, omitting allowed empty loads."""
    return _image.ReadFixedLoads(raw, allow_empty_loads)


@dataclass(frozen=True)
class ExecutableImage:
    """Instruction lookup over validated executable regions in address order."""

    regions: tuple[tuple[int, bytes], ...]

    def word(self, pc: int) -> int | None:
        index = bisect_right(self.regions, pc, key=_REGION_ADDRESS)
        return _image.Instruction(self, pc, index)


class _SectionFlags:
    @property
    def writable(self) -> bool:
        raise NotImplementedError

    @property
    def executable(self) -> bool:
        raise NotImplementedError

    @property
    def flags(self) -> int:
        return _encoding.Permissions(self.writable, self.executable, False)

    @property
    def p_flags(self) -> int:
        return _encoding.Permissions(self.writable, self.executable, True)


@dataclass
class Section(_SectionFlags):
    """A loadable section built by a producer."""

    name: str
    addr: int
    data: bytearray = field(default_factory=bytearray)
    writable: bool = False
    executable: bool = False


@dataclass(frozen=True)
class FixedSection(_SectionFlags):
    """A placement of immutable package bytes."""

    name: str
    addr: int
    data: bytes
    writable: bool = False
    executable: bool = False


type _Block = bytes | bytearray
type _InputSection = Section | FixedSection
type _Sections = Sequence[_InputSection]
type _Symbols = Mapping[str, tuple[str, int]]
type _Exports = Set[str]


def elf_bytes(
    sections: Sequence[Section | FixedSection],
    symbols: Mapping[str, tuple[str, int]],
    entry: int,
    *,
    global_symbols: Set[str] | None = None,
) -> bytes:
    """Encode each retained section as an ELF64 load segment.

    Symbols map names to (section name, absolute address) pairs. Every
    symbol must have an emitted section. By default every symbol is
    global. Pass an explicit set to make the remaining symbols local.
    """
    return _image.ElfBytes(sections, symbols, entry, global_symbols)


def write_elf(
    path: Path,
    sections: Sequence[Section | FixedSection],
    symbols: Mapping[str, tuple[str, int]],
    entry: int,
    *,
    global_symbols: Set[str] | None = None,
) -> None:
    path.write_bytes(elf_bytes(sections, symbols, entry, global_symbols=global_symbols))


def read_only_section(blob: bytes, name: str) -> Section:
    """Verify that exactly one read-only, non-executable load carries the section bytes.

    No other load may overwrite its physical extent, including with a zero-filled tail.
    """
    return _image.ReadOnlySection(blob, name)
