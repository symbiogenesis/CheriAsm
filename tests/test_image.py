# SPDX-License-Identifier: Apache-2.0
"""Read ELF64 metadata independently and check what the physical loader sees."""

import struct
import tempfile
import unittest
from pathlib import Path
from typing import override

from cheriasm import image

HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
PROGRAM = struct.Struct("<IIQQQQQQ")
SECTION = struct.Struct("<IIQQQQIIQQ")
SYMBOL = struct.Struct("<IBBHQQ")


class ImageTests(unittest.TestCase):
    @override
    def setUp(self) -> None:
        self.text = image.FixedSection(".text", 0x1000, b"\x13\0\0\0\x67\x80\0\0", executable=True)
        self.data = image.Section(".data", 0x3008, bytearray(b"abc"), writable=True)
        self.ro = image.FixedSection(".rodata", 0x2000, b"plan")
        self.sections = [self.text, self.data, self.ro]
        self.symbols = {
            "start": (".text", 0x1004),
            "tohost": (".data", 0x3008),
            "end": (".text", 0x1008),
        }
        self.raw = image.elf_bytes(self.sections, self.symbols, 0x1004)

    def assert_readers_reject(self, raw: bytes, reason: str) -> None:
        with self.assertRaisesRegex(ValueError, reason):
            image.read_fixed_loads(raw)
        with self.assertRaisesRegex(ValueError, reason):
            image.read_only_section(raw, ".rodata")

    def test_file_layout_and_physical_loads(self) -> None:
        ident, kind, machine, version, entry, phoff, shoff, flags, *sizes = HEADER.unpack_from(
            self.raw
        )
        self.assertEqual(ident, b"\x7fELF\x02\x01\x01" + bytes(9))
        self.assertEqual((kind, machine, version, entry, phoff, flags), (2, 243, 1, 0x1004, 64, 0))
        self.assertEqual(sizes, [64, 56, 3, 64, 7, 6])
        self.assertEqual(len(self.raw), shoff + 7 * SECTION.size)
        self.assertEqual(self.raw[shoff : shoff + SECTION.size], bytes(64))
        for i, (section, prot, align) in enumerate(
            zip(self.sections, (5, 6, 4), (16, 8, 16), strict=True)
        ):
            program = PROGRAM.unpack_from(self.raw, phoff + i * PROGRAM.size)
            size, addr, offset = len(section.data), section.addr, program[2]
            self.assertEqual(program, (1, prot, offset, addr, addr, size, size, align))
            self.assertEqual(offset % 16, 0)
            self.assertEqual(self.raw[offset : offset + size], section.data)
            header = SECTION.unpack_from(self.raw, shoff + (i + 1) * SECTION.size)
            self.assertEqual(header[1:6], (1, (6, 3, 2)[i], addr, offset, size))
        loads = image.read_fixed_loads(self.raw)
        self.assertEqual(loads.entry, entry)
        self.assertEqual(
            loads.segments,
            (
                image.LoadSegment(0x1000, 5, self.text.data),
                image.LoadSegment(0x2000, 4, self.ro.data),
                image.LoadSegment(0x3008, 6, b"abc"),
            ),
        )

    def test_symbol_binding_order_and_indices(self) -> None:
        for exports, order, first_global in (
            (None, ["end", "start", "tohost"], 1),
            ({"start"}, ["end", "tohost", "start"], 3),
            (set(), ["end", "start", "tohost"], 4),
        ):
            with self.subTest(exports=exports):
                raw = image.elf_bytes(self.sections, self.symbols, 0x1004, global_symbols=exports)
                shoff = HEADER.unpack_from(raw)[6]
                symtab = SECTION.unpack_from(raw, shoff + 4 * SECTION.size)
                self.assertEqual(symtab[1], 2)
                self.assertEqual(symtab[5:], (4 * SYMBOL.size, 5, first_global, 8, SYMBOL.size))
                strings = SECTION.unpack_from(raw, shoff + symtab[6] * SECTION.size)
                self.assertEqual(strings[1], 3)
                names = raw[strings[4] : strings[4] + strings[5]]
                self.assertEqual(SYMBOL.unpack_from(raw, symtab[4]), (0, 0, 0, 0, 0, 0))
                for i, name in enumerate(order, start=1):
                    offset, info, other, index, value, size = SYMBOL.unpack_from(
                        raw, symtab[4] + i * SYMBOL.size
                    )
                    self.assertEqual(names[offset:].split(b"\0", 1)[0], name.encode())
                    self.assertEqual((info, other, size), (0x10 if i >= first_global else 0, 0, 0))
                    self.assertEqual(
                        (index, value), (2 if name == "tohost" else 1, self.symbols[name][1])
                    )
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / "out.elf"
                    reversed_symbols = dict(reversed(self.symbols.items()))
                    image.write_elf(
                        path, self.sections, reversed_symbols, 0x1004, global_symbols=exports
                    )
                    self.assertEqual(path.read_bytes(), raw)

    def test_empty_sections_survive_only_for_symbols(self) -> None:
        empty = image.FixedSection(".empty", 0x4000, b"")
        sections = [*self.sections, empty]
        self.assertEqual(image.elf_bytes(sections, self.symbols, 0x1004), self.raw)
        named = image.elf_bytes(sections, {"marker": (".empty", 0x4000)}, 0x1004)
        self.assertEqual(HEADER.unpack_from(named)[10], 4)
        with self.assertRaisesRegex(ValueError, "extent"):
            image.read_fixed_loads(named)
        self.assertEqual(
            image.read_fixed_loads(named, allow_empty_loads=True), image.read_fixed_loads(self.raw)
        )

    def test_invalid_names_and_symbol_references(self) -> None:
        for name in (".text", ".symtab", ".strtab", ".shstrtab", "a\0b"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "name"):
                image.elf_bytes([self.text, image.FixedSection(name, 0x5000, b"x")], {}, 0x1000)
        with self.assertRaisesRegex(ValueError, "no emitted section"):
            image.elf_bytes([self.text], {"absent": (".missing", 0x6000)}, 0x1000)
        with self.assertRaisesRegex(ValueError, "contains NUL"):
            image.elf_bytes([self.text], {"a\0b": (".text", 0x1000)}, 0x1000)

    def test_utf8_names_use_byte_offsets(self) -> None:
        first = image.FixedSection(".\u03b1", 0x1000, b"a")
        second = image.FixedSection(".\u03b2", 0x2000, b"b")
        symbols = {"\u03b1": (first.name, first.addr), "\u03b2": (second.name, second.addr)}
        raw = image.elf_bytes([first, second], symbols, first.addr)
        self.assertEqual(image.read_only_section(raw, second.name).data, second.data)
        shoff = HEADER.unpack_from(raw)[6]
        symtab = SECTION.unpack_from(raw, shoff + 3 * SECTION.size)
        strings = SECTION.unpack_from(raw, shoff + symtab[6] * SECTION.size)
        offset = SYMBOL.unpack_from(raw, symtab[4] + 2 * SYMBOL.size)[0]
        self.assertEqual(offset, 1 + len("\u03b1".encode()) + 1)
        self.assertTrue(raw.startswith("\u03b2\0".encode(), strings[4] + offset))

    def test_elf_index_limit(self) -> None:
        self.assertEqual(image._index32((1 << 32) - 1), (1 << 32) - 1)
        for index in (-1, 1 << 32):
            with self.subTest(index=index), self.assertRaises(struct.error):
                image._index32(index)
        # The four extra headers must still fit below SHN_LORESERVE.
        with self.assertRaisesRegex(ValueError, "too many ELF sections"):
            image.elf_bytes([self.text] * (0xFF00 - 4), {}, 0)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            image.elf_bytes([self.text] * (0xFF00 - 5), {}, 0)

    def test_elf64_address_bounds(self) -> None:
        for invalid in (-1, 1 << 64, True):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(ValueError, "entry"):
                    image.elf_bytes([self.text], {}, invalid)
                with self.assertRaisesRegex(ValueError, "symbol"):
                    image.elf_bytes([self.text], {"start": (".text", invalid)}, 0)
                with self.assertRaisesRegex(ValueError, "section"):
                    image.elf_bytes([image.FixedSection(".bad", invalid, b"x")], {}, 0)

        last = (1 << 64) - 1
        raw = image.elf_bytes([image.FixedSection(".last", last, b"x")], {}, last)
        self.assertEqual(image.read_fixed_loads(raw).segments[0].address, last)
        self.assertEqual(image.read_only_section(raw, ".last").data, b"x")
        with self.assertRaisesRegex(ValueError, "wraps"):
            image.elf_bytes([image.FixedSection(".last", last, b"xx")], {}, last)

    def test_bad_program_table_rejected_by_both_readers(self) -> None:
        for offset in (0, HEADER.size - 1, len(self.raw)):
            with self.subTest(offset=offset):
                raw = bytearray(self.raw)
                struct.pack_into("<Q", raw, 32, offset)  # e_phoff
                self.assert_readers_reject(bytes(raw), "program header table")

    def test_packed_header_fields_are_checked_only_when_needed(self) -> None:
        raw = bytearray(self.raw)
        raw[7:16] = b"\xff" * 9  # OS ABI, ABI version and padding
        struct.pack_into("<I", raw, 48, 0xFFFFFFFF)  # e_flags
        self.assertEqual(image.read_only_section(bytes(raw), ".rodata").data, self.ro.data)
        struct.pack_into("<HHH", raw, 58, 0, 0, 0)  # no section table
        self.assertEqual(image.read_fixed_loads(bytes(raw)), image.read_fixed_loads(self.raw))
        with self.assertRaisesRegex(ValueError, "section header table"):
            image.read_only_section(bytes(raw), ".rodata")
        struct.pack_into("<H", raw, 56, 0xFFFF)  # unsupported extended program count
        self.assert_readers_reject(bytes(raw), "program header table")
        struct.pack_into("<H", raw, 52, 0)  # bad e_ehsize takes priority
        self.assert_readers_reject(bytes(raw), "ELF64 RISC-V executable")

    def test_program_table_without_loads(self) -> None:
        raw = bytearray(self.raw)
        for index in range(len(self.sections)):
            struct.pack_into("<I", raw, HEADER.size + index * PROGRAM.size, 0)  # PT_NULL
        for allow_empty in (False, True):
            with (
                self.subTest(allow_empty=allow_empty),
                self.assertRaisesRegex(ValueError, "no load segments"),
            ):
                image.read_fixed_loads(bytes(raw), allow_empty_loads=allow_empty)
        marker = image.FixedSection(".marker", 0, b"")
        empty = image.elf_bytes([marker], {"label": (marker.name, 0)}, 0)
        self.assertEqual(image.read_fixed_loads(empty, allow_empty_loads=True).segments, ())

    def test_load_validation(self) -> None:
        with self.assertRaisesRegex(ValueError, "truncated"):
            image.read_fixed_loads(self.raw[:63])
        for index, field, replacement, reason in (
            (1, "flags", 7, "permissions"),
            (2, "offset", len(self.raw), "extent"),
            (3, "virtual", 0x2000, "extent"),
            (6, "memory_size", 12, "extent"),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, reason):
                raw = bytearray(self.raw)
                program = list(PROGRAM.unpack_from(raw, HEADER.size))
                program[index] = replacement
                PROGRAM.pack_into(raw, HEADER.size, *program)
                image.read_fixed_loads(bytes(raw))
        overlap = image.FixedSection(".conflict", self.ro.addr + 3, b"!")
        conflicting = image.elf_bytes([*self.sections, overlap], self.symbols, 0x1004)
        self.assert_readers_reject(conflicting, "overlap")

    def test_non_loads_and_fixed_load_diagnostic_order(self) -> None:
        raw = bytearray(self.raw)
        struct.pack_into("<I", raw, HEADER.size + 4, 7)  # bad permissions
        second = HEADER.size + PROGRAM.size
        struct.pack_into("<Q", raw, second + 8, len(raw))  # bad extent takes priority
        with self.assertRaisesRegex(ValueError, "extent"):
            image.read_fixed_loads(bytes(raw))
        struct.pack_into("<II", raw, second, 0, 0xFFFFFFFF)  # PT_NULL ignores both
        with self.assertRaisesRegex(ValueError, "permissions"):
            image.read_fixed_loads(bytes(raw))
        struct.pack_into("<QQ", raw, HEADER.size + 32, 0, 0)
        with self.assertRaisesRegex(ValueError, "permissions"):
            image.read_fixed_loads(bytes(raw), allow_empty_loads=True)
        self.assertEqual(image.read_only_section(bytes(raw), ".rodata").data, self.ro.data)

    def test_read_only_section_matches_loaded_bytes(self) -> None:
        data = image.read_only_section(self.raw, ".rodata")
        self.assertEqual((data.addr, data.data), (self.ro.addr, self.ro.data))
        for name in (".text", ".data", ".missing"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                image.read_only_section(self.raw, name)
        raw = bytearray(self.raw)
        # A different file offset is valid if the loaded bytes still agree.
        struct.pack_into("<Q", raw, HEADER.size + 2 * PROGRAM.size + 8, len(raw))
        raw.extend(self.ro.data)
        self.assertEqual(image.read_only_section(bytes(raw), ".rodata"), data)
        raw[-1] ^= 1
        with self.assertRaisesRegex(ValueError, "substitutes"):
            image.read_only_section(bytes(raw), ".rodata")

    def test_empty_load_and_zero_filled_tail(self) -> None:
        marker = image.FixedSection(".marker", self.ro.addr + 1, b"")
        raw = image.elf_bytes([self.ro, marker], {"mark": (marker.name, marker.addr)}, 0)
        self.assertEqual(image.read_only_section(raw, ".rodata").data, self.ro.data)

        # Turning the marker into a zero-filled byte now changes the loaded data.
        changed = bytearray(raw)
        struct.pack_into("<Q", changed, HEADER.size + PROGRAM.size + 40, 1)  # p_memsz
        with self.assertRaisesRegex(ValueError, "overlap"):
            image.read_only_section(bytes(changed), ".rodata")

    def test_invalid_section_names(self) -> None:
        with self.assertRaisesRegex(ValueError, "NUL"):
            image.read_only_section(self.raw, ".rodata\0.symtab")
        shoff = HEADER.unpack_from(self.raw)[6]
        strings = SECTION.unpack_from(self.raw, shoff + 6 * SECTION.size)
        raw = bytearray(self.raw)
        raw[strings[4] + strings[5] - 1] = 1
        with self.assertRaisesRegex(ValueError, "string table"):
            image.read_only_section(bytes(raw), ".rodata")

        raw = bytearray(self.raw)
        struct.pack_into("<I", raw, shoff + SECTION.size, strings[5])
        with self.assertRaisesRegex(ValueError, "outside the string table"):
            image.read_only_section(bytes(raw), ".rodata")

        duplicate = bytearray(self.raw)
        ro_name = SECTION.unpack_from(self.raw, shoff + 3 * SECTION.size)[0]
        struct.pack_into("<I", duplicate, shoff + SECTION.size, ro_name)
        with self.assertRaisesRegex(ValueError, "exactly one"):
            image.read_only_section(bytes(duplicate), ".rodata")

    def test_executable_image_reuses_only_executable_loads_in_address_order(self) -> None:
        later = image.FixedSection(".more", 0x4000, b"\x73\0\0\xff", executable=True)
        raw = image.elf_bytes([later, *self.sections], self.symbols, later.addr)
        loads = image.read_fixed_loads(raw)
        program = loads.executable_image()
        self.assertEqual(
            program.regions, ((self.text.addr, self.text.data), (later.addr, later.data))
        )
        self.assertIs(program.regions[0][1], loads.segments[0].data)
        self.assertIs(program.regions[1][1], loads.segments[-1].data)
        self.assertEqual(program.word(self.text.addr), 0x13)
        self.assertEqual(program.word(loads.entry), 0xFF000073)
        for pc in (0x1008, self.ro.addr, self.data.addr, 0x3FFC):
            with self.subTest(pc=pc):
                self.assertIsNone(program.word(pc))

    def test_instruction_lookup_respects_region_boundaries(self) -> None:
        program = image.ExecutableImage(((0x1000, self.text.data), (0x1010, b"\x73\0\0\0\xff")))
        self.assertEqual(program.word(0x1000), 0x13)
        self.assertEqual(program.word(0x1004), 0x8067)
        self.assertEqual(program.word(0x1010), 0x73)
        for pc in (0xFFC, 0x1002, 0x1008, 0x100C, 0x1014):
            with self.subTest(pc=pc):
                self.assertIsNone(program.word(pc))

        last = (1 << 64) - 4
        final = image.ExecutableImage(((last - 1, b"\0\x13\0\0\0"),))
        self.assertEqual(final.word(last), 0x13)
        self.assertIsNone(final.word(last - 1))
        self.assertIsNone(final.word(last + 4))
