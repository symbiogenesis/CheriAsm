# CheriAsm

CheriAsm turns assembly for a CHERI-RISC-V pure-capability dialect into
a fixed-address ELF64 executable. It can also encode individual instructions,
report the source line behind each instruction, and inspect physical load
segments. The implementation uses the Python standard library.

## Try it

With Python 3.12 or later, activate a virtual environment and run these
commands from the repository root. The editable install picks up changes
in [`src/cheriasm/`](src/cheriasm/) as you work.

```console
python -m pip install -e .
python -m cheriasm examples/copy.s --table examples/dialect-table.json -o copy.elf
python -m unittest discover -s tests -v
```

To work offline without installing, set `PYTHONPATH` to the absolute path
of this checkout's `src/` directory and skip the first command.

The example takes the address of a string, loads its first byte and returns
through the capability link register. It illustrates the calling convention
and needs a caller to run. The CLI limits each section to 16 MiB by default.
Use `--section-limit` to choose another byte limit.

Use `python -m pip install .` to install the `cheriasm` command and Python
package. Keep the table you want to use alongside your project. The wheel
contains the engine and accepts an explicit table path on every invocation.

## Use the library

```python
from pathlib import Path
from cheriasm import asm, dialect, image

isa = dialect.load(Path("examples/dialect-table.json"))
assert isa.encode("cgettag", [1, 2], 0) == 0xFE4100DB

unit = asm.Assembler("_start: nop\n.align 4\nret", "sample.s",
                     isa=isa, section_limit=4096)
sections, symbols, entry = unit.assemble()
binary = image.elf_bytes(sections, symbols, entry, global_symbols={"_start"})
assert image.read_fixed_loads(binary).entry == entry
for site in unit.sites:
    print(site.site_id, hex(site.address), site.opcode, site.source)
```

- [Dialect](src/cheriasm/dialect.py) reads version 1 tables, checks field
  coverage and operand constraints, and adds the hand-written `fence` row.
  Each instance owns its table. You can work with multiple revisions in one
  process. For branch and jump operands, pass the absolute target and the
  instruction address. `matches_encoding` checks fixed bits and encoded
  operand restrictions. Runtime extension enablement remains a machine check.
- [Assembler](src/cheriasm/asm.py) places `.text` and `.data` at `0x80000000`
  and `0x80008000` by default. Supply `text_base`, `data_base` and
  `externals` for another placement. It resolves forward references, detects
  cyclic constants and refuses unsettled layouts after eight rounds. Text
  alignment emits whole 32-bit no-ops with source sites. Data alignment
  emits zeros. Pass `section_limit` for bounded sections and expressions.
  Invalid instructions raise `dialect.AsmError`.
- [ELF tools](src/cheriasm/image.py) write little-endian RISC-V executables
  with absolute symbols and one load segment per retained section.
  All symbols are global by default. An explicit `global_symbols` set
  makes the others local. Pass the assembler's `global_symbols` set
  to honor explicit `.globl` and `.global` declarations. `read_fixed_loads` checks disjoint, fully
  initialized segments with equal physical and virtual addresses.
  `read_only_section` checks that a single read-only load carries the named
  section's bytes. The caller owns placement and the target memory map.

The dialect uses 32-bit instruction words, two source sections and a limited
set of directives and pseudoinstructions. There is no relocation or dynamic
linking stage. The library expects reviewed tables and trusted build inputs.

## Reproducible consumers

[FreeHold](https://github.com/symbiogenesis/FreeHold) generates its own
table from Sail. [HoldFast](https://github.com/symbiogenesis/HoldFast)
selects a separate revision for its compiler evidence. Upgrading the engine
does not change either table. The [example table](examples/dialect-table.json)
is the 933-row [FreeHold snapshot](https://github.com/symbiogenesis/FreeHold/blob/de67f5ac0fcf4daa7cd99696ee892c2ac9d9134e/tools/generated/dialect-table.json)
with SHA-256 `1ee4e6d6bd072110987cfb65ad5f39b5a619a1f0c7866cf2aa84f54375387c04`.

To vendor the engine for offline builds, use a trusted clone and a full
reviewed Git commit ID. After the [checkout setup](#try-it), run these
commands from the repository root.

```console
python scripts/sync.py <consumer-tools-directory> --revision <commit>
python scripts/sync.py <consumer-tools-directory> --revision <commit> --check
```

The script supports commits from before the move to `src/`. In the consumer's
tools directory, commit `cheriasm/` and `cheriasm-pin.json` together. Run
`cheriasm.pin.verify(tools)` to check membership and SHA-256 digests offline.
The second command above also compares the pin to the Git blobs. Review the pin
and the consumer's generated table independently. Include both in build receipts.

## Origins and license

The assembler and encoder combine the
[HoldFast tools](https://github.com/symbiogenesis/HoldFast/tree/c010e0bda406c413f9c37d86075900be1d0b8254/tools/toolchain)
with [FreeHold's tools](https://github.com/symbiogenesis/FreeHold/tree/4c5ef5f6b6f593dd32ae2c3f946724e230bdb0ba/tools/vos).
The ELF module combines FreeHold's writer and readers with HoldFast's symbol
visibility support. See [LICENSE](LICENSE) and [NOTICE](NOTICE) for the
Apache-2.0 terms and attribution.
