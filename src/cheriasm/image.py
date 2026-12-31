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
from itertools import chain, pairwise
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

# Read whole little-endian words. The HoldFast reader decodes their fields.
_ELF_HEADER = struct.Struct("<8Q")
_PROGRAM_HEADER = struct.Struct("<6Q8x")
_SECTION_HEADER = struct.Struct("<5Q24x")
_REGION_ADDRESS = itemgetter(0)
EHDR_SIZE, PHDR_SIZE = _ELF_HEADER.size, _PROGRAM_HEADER.size
SHDR_SIZE, SYM_SIZE = _SECTION_HEADER.size, 24
_TABLE_NAMES = (".symtab", ".strtab", ".shstrtab")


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


def _read_header(raw: bytes) -> _Header:
    if len(raw) < EHDR_SIZE:
        raise ValueError("ELF header is truncated")
    ident, _, target, entry, phoff, shoff, sizes, numbers = _ELF_HEADER.unpack_from(raw)
    end = _encoding.ProgramTable(ident, target, sizes, numbers, phoff, len(raw))
    if not end:
        raise ValueError("image must be an ELF64 RISC-V executable")
    if end == 1:
        raise ValueError("ELF program header table is invalid or truncated")
    return _Header(entry, range(phoff, end, PHDR_SIZE), shoff, numbers)


def _load_headers(raw: bytes, header: _Header) -> Iterator[_ProgramHeader]:
    """Check load extents without allocating copies of segment data."""
    for at in header.programs:
        tag, offset, virtual, physical, stored, memory = _PROGRAM_HEADER.unpack_from(raw, at)
        plan = _encoding.LoadHeader(tag, offset, physical, stored, memory, len(raw))
        if plan == 1:
            raise ValueError("unexpected ELF load segment extent")
        if plan:
            yield _ProgramHeader(plan - 2, offset, virtual, physical, stored, memory)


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
        executable = _encoding.Permissions(False, True, True)
        return ExecutableImage(
            tuple((seg.address, seg.data) for seg in self.segments if seg.flags == executable)
        )


def read_fixed_loads(raw: bytes, *, allow_empty_loads: bool = False) -> FixedElfLoads:
    """Read disjoint, fully initialized physical loads, omitting allowed empty loads."""
    header = _read_header(raw)
    programs = list(_load_headers(raw, header))
    if not programs:
        raise ValueError("ELF executable has no load segments")
    loads = []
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
        if status == 2:
            raise ValueError("unexpected ELF load segment permissions")
        if not status:
            loads.append(program)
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
        if not index:
            return None
        base, data = self.regions[index - 1]
        end = _encoding.InstructionEnd(pc, base, len(data))
        return int.from_bytes(data[end - 4 : end], "little") if end else None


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
    if index < 0 or not _encoding.TableIndex(index):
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
    if type(address) is not int or address < 0 or not _encoding.PhysicalExtent(address, 1):
        raise ValueError(f"ELF {label} address must be an unsigned 64-bit integer")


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
    cursor = _encoding.FileLayout(len(sections))
    if not cursor:
        raise ValueError("too many ELF sections for ordinary section numbering")
    # Symbols identify sections by name, and the loader finds .symtab by name.
    # Ambiguous names would silently bind either lookup to the wrong section.
    section_names = set(_TABLE_NAMES)
    for section in sections:
        _check_address(section.addr, f"section {section.name}")
        if not _encoding.PhysicalExtent(section.addr, len(section.data)):
            raise ValueError(f"ELF {section.name} section wraps its physical address extent")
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
    ordered = chain(sorted(locals_first), sorted(symbols.keys() - locals_first))
    for index, name in enumerate(ordered, start=1):
        section_name, value = symbols[name]
        record = _encoding.SymbolRecord(
            strtab.add(name), index, first_global, index_of[section_name], value
        )
        symtab += record.to_bytes(SYM_SIZE, "little")

    programs: list[bytes] = []
    payloads: list[bytes | bytearray] = []
    headers = [0]  # the null section header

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
    table = _encoding.SectionTable(header.numbers, header.shoff, len(blob))
    if not table:
        raise ValueError("ELF section header table is invalid or truncated")

    def section_at(index: int) -> _SectionHeader:
        return _SectionHeader(*_SECTION_HEADER.unpack_from(blob, header.shoff + index * SHDR_SIZE))

    names, count = divmod(table, 1 << 16)
    strings = section_at(names)
    start, size = strings.offset, strings.size
    if not _encoding.NameTable(strings.tag, start, size, len(blob)):
        raise ValueError("invalid ELF section-name string table")
    end = start + size
    if not size or blob[start] or blob[end - 1]:
        raise ValueError("ELF section-name string table must start and end with NUL")
    needle = name.encode() + b"\0"
    match = None
    for index in range(count):
        section = section_at(index)
        at = _encoding.NameOffset(section.tag, start, size)
        if not at:
            raise ValueError("ELF section name is outside the string table")
        if blob.startswith(needle, at, end):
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
    status = _encoding.ReadOnly(*section, len(blob))
    if status == 1:
        raise ValueError(f"ELF {name} section must be allocated, read-only and non-executable")
    if status == 2:
        raise ValueError(f"ELF {name} section wraps its physical address extent")
    if status:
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
