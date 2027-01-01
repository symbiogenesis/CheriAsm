# CheriAsm

CheriAsm is an assembler for pure-capability CHERI-RISC-V. It turns one
assembly file into a fixed-address ELF64 executable. With the Python
library, you can also encode individual instructions, trace them back to
source lines, and inspect the executable's load segments.

The [HoldFast sources](src/holdfast) implement assembly, instruction
encoding and ELF handling. CheriAsm ships generated Python bindings, so
you only need **Python 3.15 or later** and its standard library at runtime.

## Assemble the example

From the repository root, use [uv](https://docs.astral.sh/uv/) to assemble
[`examples/copy.s`](examples/copy.s).

```console
uv run --locked --no-dev cheriasm examples/copy.s --table examples/dialect-table.json -o copy.elf
```

The command writes `copy.elf`. The example loads the first byte of
`"CheriAsm"` into register `a0` and returns, so it needs a caller.

## Inspect the result in Python

In the same directory, run `uv run --locked --no-dev python`. Then check
the entry point and data segment without executing the program.

```python
from pathlib import Path
from cheriasm import image

loads = image.read_fixed_loads(Path("copy.elf").read_bytes())
print(hex(loads.entry))  # 0x80000000
print(loads.segments[1].data)  # b'CheriAsm\x00'
```

## Assemble your own code

Replace `examples/copy.s` with your source file and `copy.elf` with your
output path. Each run requires a [dialect table](examples/dialect-table.json)
that tells CheriAsm how to encode instructions. Pass your target's version 1
JSON table with `--table`.

CheriAsm uses 32-bit instructions and two sections, `.text` and `.data`.
It does not support relocation or dynamic linking.

## Guides

- [Install with pip or run offline](docs/usage.md#installation)
- [Use the CLI and look up assembly directives](docs/usage.md#command-line)
- [Encode instructions and build ELF files in Python](docs/usage.md#python-api)
- [Pin CheriAsm in another project](docs/consumers.md)
- [See how the assembler works](docs/internals.md)
- [Run the HoldFast suites and regenerate the bindings](docs/holdfast.md#run-the-tests)

## GitFanout

Contributors use [GitFanout](docs/development.md#gitfanout) for every change.
Work in a separate checkout, [run the checks](docs/development.md#development-checks),
and merge into local `main`.

## License

CheriAsm is adapted from [FreeHold and HoldFast](docs/internals.md#origins-and-license)
and licensed under [Apache 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
