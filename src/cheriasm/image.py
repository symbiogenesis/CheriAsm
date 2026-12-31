# SPDX-License-Identifier: Apache-2.0
# Adapted for CheriAsm from HoldFast and FreeHold.
"""Write and inspect fixed-address ELF64 RISC-V executables.

Each retained section has one load segment. Symbols name absolute addresses.
The physical-load readers check extents and permissions independently.
"""

import struct
from bisect import bisect_right
from collections.abc import Iterator, Mapping, Sequence, Set
from dataclasses import dataclass, field
from itertools import pairwise
from operator import itemgetter
from pathlib import Path
from typing import NamedTuple

from . import _encoding

EM_RISCV = 243
ET_EXEC = 2

PT_LOAD = 1
PF_X, PF_W, PF_R = 1, 2, 4

SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_NOBITS = 1, 2, 3, 8
SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 0x1, 0x2, 0x4

STB_LOCAL = 0
STB_GLOBAL = 1
STT_NOTYPE = 0

_ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
_PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
_SECTION_HEADER = struct.Struct("<IIQQQQIIQQ")
_REGION_ADDRESS = itemgetter(0)
EHDR_SIZE, PHDR_SIZE = _ELF_HEADER.size, _PROGRAM_HEADER.size
SHDR_SIZE, SYM_SIZE = _SECTION_HEADER.size, 24
_SHN_LORESERVE = 0xFF00
_ADDRESS_SPACE = 1 << 64
_TABLE_NAMES = (".symtab", ".strtab", ".shstrtab")


class _Header(NamedTuple):
    ident: bytes
    kind: int
    machine: int
    version: int
    entry: int
    phoff: int
    shoff: int
    flags: int
    ehsize: int
    phentsize: int
    phnum: int
    shentsize: int
    shnum: int
    shstrndx: int


class _ProgramHeader(NamedTuple):
    kind: int
    flags: int
    offset: int
    virtual: int
    physical: int
    file_size: int
    memory_size: int
    alignment: int


class _SectionHeader(NamedTuple):
    name: int
    kind: int
    flags: int
    address: int
    offset: int
    size: int
    link: int
    info: int
    alignment: int
    entry_size: int


def _read_header(raw: bytes) -> _Header:
    if len(raw) < EHDR_SIZE:
        raise ValueError("ELF header is truncated")
    header = _Header(*_ELF_HEADER.unpack_from(raw))
    if not _encoding.ExecutableHeader(
        int.from_bytes(header.ident[:7], "little"),
        header.kind,
        header.machine,
        header.version,
        header.ehsize,
    ):
        raise ValueError("image must be an ELF64 RISC-V executable")
    if not _encoding.ProgramTable(header.phentsize, header.phnum, header.phoff, len(raw)):
        raise ValueError("ELF program header table is invalid or truncated")
    return header


def _load_headers(raw: bytes, header: _Header) -> Iterator[_ProgramHeader]:
    """Check load extents without allocating copies of segment data."""
    for index in range(header.phnum):
        program = _ProgramHeader(
            *_PROGRAM_HEADER.unpack_from(raw, header.phoff + index * PHDR_SIZE)
        )
        if program.kind != PT_LOAD:
            continue
        if not _encoding.LoadExtent(
            program.offset, program.physical, program.file_size, program.memory_size, len(raw)
        ):
            raise ValueError("unexpected ELF load segment extent")
        yield program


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
        return ExecutableImage(
            tuple((seg.address, seg.data) for seg in self.segments if seg.flags == PF_R | PF_X)
        )


def read_fixed_loads(raw: bytes, *, allow_empty_loads: bool = False) -> FixedElfLoads:
    """Read disjoint, fully initialized physical loads, omitting allowed empty loads."""
    header = _read_header(raw)
    programs = list(_load_headers(raw, header))
    if not programs:
        raise ValueError("ELF executable has no load segments")
    for program in programs:
        status = _encoding.FixedLoad(
            program.physical,
            program.virtual,
            program.file_size,
            program.memory_size,
            program.flags,
            allow_empty_loads,
        )
        if status == 1:
            raise ValueError("unexpected ELF load segment extent")
        if status:
            raise ValueError("unexpected ELF load segment permissions")
    loads = [program for program in programs if program.memory_size]
    loads.sort(key=lambda seg: seg.physical)
    if any(
        not _encoding.DisjointAfter(left.physical, left.memory_size, right.physical)
        for left, right in pairwise(loads)
    ):
        raise ValueError("ELF load segments overlap")
    segments = tuple(
        LoadSegment(seg.physical, seg.flags, raw[seg.offset : seg.offset + seg.file_size])
        for seg in loads
    )
    return FixedElfLoads(header.entry, segments)


@dataclass(frozen=True)
class ExecutableImage:
    """Instruction lookup over validated executable regions in address order."""

    regions: tuple[tuple[int, bytes], ...]

    def word(self, pc: int) -> int | None:
        index = bisect_right(self.regions, pc, key=_REGION_ADDRESS)
        if not index or pc % 4:
            return None
        base, data = self.regions[index - 1]
        offset = pc - base
        if offset + 4 > len(data):
            return None
        return int.from_bytes(data[offset : offset + 4], "little")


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


def _index32(index: int) -> int:
    """Keep a string or symbol index from spilling into the next ELF field."""
    if index >= 1 << 32:
        raise struct.error("'I' format requires 0 <= number <= 4294967295")
    return index


class _Strtab:
    def __init__(self) -> None:
        self.blob = bytearray(b"\0")

    def add(self, name: str) -> int:
        if "\0" in name:
            raise ValueError(f"ELF name contains NUL: {name!r}")
        if not name:
            return 0
        offset = _index32(len(self.blob))
        self.blob += name.encode() + b"\0"
        return offset


def _check_address(address: int, label: str) -> None:
    if type(address) is not int or not 0 <= address < _ADDRESS_SPACE:
        raise ValueError(f"ELF {label} address must be an unsigned 64-bit integer")


def _check_section_extent(name: str, address: int, size: int) -> None:
    if not _encoding.ContainsExtent(address, size, _ADDRESS_SPACE):
        raise ValueError(f"ELF {name} section wraps its physical address extent")


def elf_bytes(
    sections: Sequence[Section | FixedSection],
    symbols: Mapping[str, tuple[str, int]],
    entry: int,
    *,
    global_symbols: Set[str] | None = None,
) -> bytes:
    """Encode `sections` as one ELF64 executable.

    `symbols` maps a name to the section it belongs to and its absolute address.
    A symbol in no section would load as `SHN_UNDEF` and the emulator would skip
    it, so every symbol here names one. By default every symbol is global.
    Pass an explicit set to make the remaining symbols local.
    """
    _check_address(entry, "entry")
    # Keep empty sections referenced by symbols to avoid writing SHN_UNDEF.
    named = {section for section, _ in symbols.values()}
    sections = [s for s in sections if s.data or s.name in named]
    # The null section and three metadata tables also need ordinary section indices.
    if len(sections) + 1 + len(_TABLE_NAMES) >= _SHN_LORESERVE:
        raise ValueError("too many ELF sections for ordinary section numbering")
    # Symbols identify sections by name, and the loader finds .symtab by name.
    # Ambiguous names would silently bind either lookup to the wrong section.
    section_names = set(_TABLE_NAMES)
    for section in sections:
        _check_address(section.addr, f"section {section.name}")
        _check_section_extent(section.name, section.addr, len(section.data))
        if section.name in section_names:
            raise ValueError(f"duplicate or reserved ELF section name: {section.name}")
        section_names.add(section.name)
    index_of = {s.name: i + 1 for i, s in enumerate(sections)}
    for name, (section_name, value) in symbols.items():
        _check_address(value, f"symbol {name}")
        if section_name not in index_of:
            raise ValueError(f"symbol {name} is in no emitted section")

    shstrtab, strtab = _Strtab(), _Strtab()
    # Section header names, in the order the headers are written.
    sh_names = [shstrtab.add(s.name) for s in sections]
    sym_name, str_name, shstr_name = map(shstrtab.add, _TABLE_NAMES)

    symtab = bytearray(SYM_SIZE)  # the null symbol
    locals_first: set[str] = set() if global_symbols is None else symbols.keys() - global_symbols
    first_global = _index32(1 + len(locals_first))
    for binding, names in ((STB_LOCAL, locals_first), (STB_GLOBAL, symbols.keys() - locals_first)):
        for name in sorted(names):
            section_name, value = symbols[name]
            record = _encoding.SymbolRecord(
                strtab.add(name), binding, index_of[section_name], value
            )
            symtab += record.to_bytes(SYM_SIZE, "little")

    programs: list[bytes] = []
    payloads: list[bytes | bytearray] = []
    headers = [0]  # the null section header
    cursor = EHDR_SIZE + PHDR_SIZE * len(sections)

    def place(blob: bytes | bytearray, *, loadable: bool = False) -> int:
        """Append the aligned payload and return its file offset for both headers."""
        nonlocal cursor
        offset = _encoding.AlignFile(cursor, loadable)
        payloads.extend((bytes(offset - cursor), blob))
        cursor = offset + len(blob)
        return offset

    for section, name in zip(sections, sh_names, strict=True):
        offset = place(section.data, loadable=True)
        # The file offset is sixteen-byte aligned. Advertise only the alignment
        # the section's absolute address also satisfies.
        alignment = _encoding.SectionAlignment(section.addr)
        size = len(section.data)
        program = _encoding.ProgramRecord(section.p_flags, offset, section.addr, size, alignment)
        programs.append(program.to_bytes(PHDR_SIZE, "little"))
        headers.append(
            _encoding.PayloadRecord(name, section.flags, section.addr, offset, size, alignment)
        )

    headers.append(
        _encoding.SymbolsRecord(sym_name, place(symtab), len(symtab), len(sections), first_global)
    )
    for name, blob in ((str_name, strtab.blob), (shstr_name, shstrtab.blob)):
        headers.append(_encoding.StringsRecord(name, place(blob), len(blob)))

    shoff = _encoding.AlignFile(cursor, False)
    header = _encoding.FileRecord(entry, shoff, len(sections))
    return b"".join(
        (
            header.to_bytes(EHDR_SIZE, "little"),
            *programs,
            *payloads,
            bytes(shoff - cursor),
            *(record.to_bytes(SHDR_SIZE, "little") for record in headers),
        )
    )


def write_elf(
    path: Path,
    sections: Sequence[Section | FixedSection],
    symbols: Mapping[str, tuple[str, int]],
    entry: int,
    *,
    global_symbols: Set[str] | None = None,
) -> None:
    path.write_bytes(elf_bytes(sections, symbols, entry, global_symbols=global_symbols))


def _find_section(blob: bytes, header: _Header, name: str) -> _SectionHeader:
    if not _encoding.SectionTable(
        header.shentsize, header.shstrndx, header.shnum, header.shoff, len(blob)
    ):
        raise ValueError("ELF section header table is invalid or truncated")

    def section_at(index: int) -> _SectionHeader:
        return _SectionHeader(*_SECTION_HEADER.unpack_from(blob, header.shoff + index * SHDR_SIZE))

    strings = section_at(header.shstrndx)
    if strings.kind != SHT_STRTAB or not _encoding.ContainsExtent(
        strings.offset, strings.size, len(blob)
    ):
        raise ValueError("invalid ELF section-name string table")
    names = blob[strings.offset : strings.offset + strings.size]
    if not names.startswith(b"\0") or not names.endswith(b"\0"):
        raise ValueError("ELF section-name string table must start and end with NUL")
    needle = name.encode() + b"\0"
    match = None
    for index in range(header.shnum):
        section = section_at(index)
        if section.name >= len(names):
            raise ValueError("ELF section name is outside the string table")
        if names.startswith(needle, section.name):
            if match is not None:
                raise ValueError(f"ELF must contain exactly one {name} section")
            match = section
    if match is None:
        raise ValueError(f"ELF must contain exactly one {name} section")
    return match


def read_only_section(blob: bytes, name: str) -> Section:
    """Read an allocated section and verify the bytes the physical loader sees.

    This accepts the position-fixed ELF64 RISC-V format the in-tree writer emits.
    A section header alone is no loading evidence: exactly one read-only,
    non-executable PT_LOAD must carry all its bytes, and no other load segment
    may overwrite its physical extent, including with a zero-filled tail.
    """
    if "\0" in name:
        raise ValueError("ELF section name contains NUL")
    header = _read_header(blob)
    section = _find_section(blob, header, name)
    address, size = section.address, section.size
    if not _encoding.ReadOnly(section.kind, size, section.flags):
        raise ValueError(f"ELF {name} section must be allocated, read-only and non-executable")
    _check_section_extent(name, address, size)
    if not _encoding.ContainsExtent(section.offset, size, len(blob)):
        raise ValueError("ELF extent exceeds the image bytes")
    view = memoryview(blob)
    data = view[section.offset : section.offset + size]
    loaded = False
    for program in _load_headers(blob, header):
        carrier = _encoding.Carrier(
            address,
            size,
            program.physical,
            program.memory_size,
            program.file_size,
            program.flags,
            program.offset,
            loaded,
        )
        if not carrier:
            continue
        if carrier == 1:
            raise ValueError(f"ELF load segments overlap {name}")
        if carrier == 2:
            raise ValueError(f"ELF {name} needs a complete read-only, non-executable load segment")
        start = carrier - 3
        if start != section.offset and view[start : start + size] != data:
            raise ValueError(f"ELF load segment substitutes {name} bytes")
        loaded = True
    if not loaded:
        raise ValueError(f"ELF {name} is not physically loaded")
    return Section(name, address, bytearray(data))
