# Using CheriAsm

Run the examples from the repository root with Python 3.15 or later. Use
trusted source files and a reviewed instruction table for your target.

## Installation

Choose one way to run CheriAsm.

- **With [uv](https://docs.astral.sh/uv/)**, follow the
  [quick start](../README.md#assemble-the-example). The prefix
  `uv run --locked --no-dev` skips the development tools.
- **With pip**, run `python -m pip install .` in your virtual environment.
  This installs the `cheriasm` command and the Python package. The wheel
  includes a `py.typed` marker for type checkers.
- **Offline**, set `PYTHONPATH` to the absolute path of this checkout's
  `src` directory. Use `python -m cheriasm` in place of `cheriasm`.
  You can run directly from source without installing any packages.

## Command line

```console
cheriasm examples/copy.s --table examples/dialect-table.json -o copy.elf
```

| Argument | What to supply |
| --- | --- |
| Source file | One UTF-8 assembly file, such as [copy.s](../examples/copy.s). |
| `--table` | A version 1 JSON file that defines the instruction encodings. Keep it with your project and pass it on each run. |
| `-o` or `--output` | The ELF file to write. Choose a path different from the source and table. |
| `--section-limit` | Optional maximum size in bytes for each section. The default is 16 MiB (16777216 bytes). |

The [example table](../examples/dialect-table.json) comes from
[FreeHold](consumers.md#dialect-tables). Changing the assembler version
leaves your choice of table intact.

## Assembly syntax

CheriAsm emits 32-bit instructions and writes a little-endian ELF64 file.
The entry point is `_start` if defined, or the start of `.text` otherwise.
The output has fixed addresses and supports neither relocation nor dynamic
linking. Check that the sections fit your target's memory map.

| Section | Default address | Alignment padding |
| --- | --- | --- |
| `.text` | `0x80000000` | Whole 32-bit no-op instructions |
| `.data` | `0x80008000` | Zero bytes |

Use `#` or `//` for comments. You can refer to a label before defining it.
The assembler rejects cyclic constant definitions and reports an error if
the layout fails to settle after eight passes.

| Directives | Effect |
| --- | --- |
| `.text`, `.data`, `.section` | Select one of the two sections. Assembly starts in `.text`. |
| `.globl`, `.global` | Record which symbols to export. See [symbol visibility](#symbol-visibility). |
| `.equ`, `.set` | Give a name to an expression. |
| `.byte`, `.half`, `.word`, `.dword` | Write 1, 2, 4, or 8 bytes per value, respectively. |
| `.ascii`, `.asciz`, `.string` | Write UTF-8 strings. The last two add a zero byte after each string. |
| `.zero`, `.space` | Reserve a number of zero bytes. |
| `.align`, `.p2align`, `.balign` | Align to a power of two or a byte boundary. For example, `.align 4` and `.p2align 4` both mean `.balign 16`. |
| `.type`, `.size` | Accepted and ignored. |

For examples of pseudoinstructions, see [immediate.s](../examples/immediate.s)
for `li` and `la`, and [packing.s](../examples/packing.s) for a branch,
a jump, and alignment padding.

## Python API

### Encode an instruction

```python
from pathlib import Path
from cheriasm import dialect

isa = dialect.load(Path("examples/dialect-table.json"))
assert isa.encode("cgettag", [1, 2], pc=0) == 0xFE4100DB
```

Each [dialect](../src/cheriasm/dialect.py) has its own table. You can load
several revisions in one process. The loader checks field coverage and
operand constraints and adds the built-in `fence` instruction.

For a branch or jump, pass the **absolute target address** as the operand
and the instruction address as `pc`. CheriAsm computes the displacement.
`dialect.matches_encoding(row, word)` checks fixed bits and operand
restrictions. The target machine determines which extensions are enabled.

### Map instructions to source lines

```python
from pathlib import Path
from cheriasm import asm, dialect, image

isa = dialect.load(Path("examples/dialect-table.json"))
source = ".globl _start\n_start: nop\n.align 4\nret"
unit = asm.Assembler(source, "sample.s", isa=isa, section_limit=4096)
sections, symbols, entry = unit.assemble()
for site in unit.sites:
    print(site.site_id, hex(site.address), site.opcode, site.source)
```

Each site records one instruction and its one-based source line. Several
instructions can share a line, including the no-ops inserted for `.align`.
Pass `record_sites=False` to `unit.assemble()` to skip the map, as the CLI does.

The [assembler](../src/cheriasm/asm.py) accepts `text_base` and `data_base`
to change the section addresses and `externals` to supply imported symbol
values. The Python API has no section limit by default. A positive
`section_limit` caps each section in bytes and bounds expressions to 128 bits.

### Symbol visibility

Use the values from the previous example to build an ELF image. Pass
`unit.global_symbols` to export just the names declared with `.globl` or
`.global`. If you omit `global_symbols`, the [ELF writer](../src/cheriasm/image.py)
makes every symbol global.

```python
binary = image.elf_bytes(sections, symbols, entry, global_symbols=unit.global_symbols)
loads = image.read_fixed_loads(binary)
code = loads.executable_image()
assert code.word(loads.entry) == unit.sites[0].word
```

### Inspect an ELF file

The writer uses absolute symbol addresses and one load segment per retained
section. `image.read_fixed_loads(binary)` checks that the segments are fully
initialized, have matching physical and virtual addresses, and do not overlap.

Call `loads.executable_image()` once to look up instructions across executable
segments without copying their bytes. `code.word(pc)` returns `None` unless
a complete, aligned word fits in one executable segment. Use
`image.read_only_section(binary, name)` to check that a single read-only load
contains the named section's bytes.

### Handle assembly errors

Catch `dialect.AsmError` and use `str(error)` for the formatted message.
For structured diagnostics, read `error.detail`, `error.source` (the unit
name), and `error.line` (one-based). Errors that affect the whole unit have
no line number. Direct encoder errors set both location fields to `None`.
