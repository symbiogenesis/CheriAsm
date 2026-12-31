# Developing with HoldFast

Edit the [HoldFast sources](../src/holdfast) to change how CheriAsm
assembles code. The wheel and [pinned Git snapshots](consumers.md)
include all four generated Python modules. Ordinary assembly needs only
Python. See [how the assembler works](internals.md) for the role of each
module.

Use these checks when you change the bindings or their inputs.

| Goal | Check |
| --- | --- |
| Check the generated code and the bundled table | [Compare the bindings](#regenerate-or-compare-the-bindings) |
| Try another encoder on your own file | [Assemble with the evaluator or native encoder](#assemble-with-the-evaluator-or-native-encoder) |
| Check the operand packing theorems | [Replay the proofs](#replay-the-operand-proofs) |
| Compare the C11 encoder with the Python bindings and evaluator | [Compare native packing](#compare-native-packing) |
| Test both downstream tables and produce a report | [Qualify the FreeHold and HoldFast tables](qualification.md) |

## Prerequisites

Use a **trusted local [HoldFast checkout](https://github.com/symbiogenesis/HoldFast/tree/0f9243480a2cdd1ed988f92738842f195b56ee5c)**
with its [native parser prerequisites](https://github.com/symbiogenesis/HoldFast/blob/0f9243480a2cdd1ed988f92738842f195b56ee5c/tools/README.md#native-tooling).
The scripts import Python code from that checkout. Use HoldFast's pinned
Python 3.15.3. On Windows, the generator runs the native parsers in WSL
automatically. On Linux or inside WSL, use HoldFast's locked Python
environment. Run the commands from the CheriAsm root with HoldFast in a
sibling directory.

## Which source to edit

| Task | HoldFast input | Generated Python |
| --- | --- | --- |
| Scan source, evaluate expressions, expand instructions, settle layout and emit sections | [asm.hf](../src/holdfast/asm.hf) | [_asm.py](../src/cheriasm/_asm.py) |
| Decode and validate table rows, check guards, encode and match words | [dialect.hf](../src/holdfast/dialect.hf) | [_dialect.py](../src/cheriasm/_dialect.py) |
| Write ELF files, read physical loads and verify section bytes | [image.hf](../src/holdfast/image.hf) | [_image.py](../src/cheriasm/_image.py) |
| Change a pure rule such as field insertion or alignment | Modules listed in `PURE` in the [generator](../scripts/generate_holdfast.py) | [_encoding.py](../src/cheriasm/_encoding.py) |

The first three modules use HoldFast's experimental hosted functions.
The development parser reads their syntax. `toolchain.surface_host.emit`
checks names, scope and assignment syntax and emits Python. The generator
binds `Host` to the matching [Python API module](../src/cheriasm). These
functions use Python semantics for integers, collections and method calls.
Run `uv run --locked ty check` to check the generated types alongside the
API. This syntax-only path skips HoldFast elaboration, ownership checks,
effect checks and proof generation.

For the pure modules, the generator calls HoldFast's `check_source` and
passes the checked functions to `toolchain.pure_host.emit`. They operate on
natural numbers and Booleans. The generator builds spelling tables from
functions that take no arguments and return `Nat`. For example,
`DotP2align` supplies the tag for `.p2align`, `ExpandMv` supplies the
template for `mv`, and `OpcodeAddi` identifies its destination instruction.
The `Form` prefix in `immediate.hf` identifies opcodes used by `li` and `la`.

[bounded.hf](../src/holdfast/bounded.hf) supplies the optional
[native comparison](#compare-native-packing). It compiles to C11 during
that check and contributes no code to the four Python modules.

## Regenerate or compare the bindings

The first command compares all four files byte for byte. Remove `--check`
to regenerate them. Each file records the SHA-256 of its HoldFast inputs.
Commit changed outputs with their sources so consumers can verify them
through the [package inventory](consumers.md#update-and-check-the-pin).

On Windows, run both checks with uv.

```console
uv run --locked --python 3.15.3 python -B scripts/generate_holdfast.py --holdfast-root ../HoldFast --check
uv run --locked --python 3.15.3 python -B scripts/check_holdfast.py --holdfast-root ../HoldFast
```

On Linux or inside WSL, run the same checks in HoldFast's environment.

```console
python3 -B scripts/generate_holdfast.py --holdfast-root ../HoldFast --check
python3 -B scripts/check_holdfast.py --holdfast-root ../HoldFast
```

The [comparison](../scripts/check_holdfast.py) exercises every bundled row,
checks register and immediate boundaries including refusals, and sets each
encoded branch and jump displacement bit in isolation. It reads each accepted
word back bit by bit from the original table slices to check the shared
field layout. It then compares the complete ELF bytes for
[copy.s](../examples/copy.s).
Use `--source PATH` to compare another trusted assembly file with the same
table. Missing HoldFast support or a mismatch fails the command. Both
encoders share the table and assembler, so agreement leaves the table and
machine semantics unchecked.

## Assemble with the evaluator or native encoder

Use the [checkout command](../scripts/assemble_holdfast.py) to assemble your
own source and table. It accepts the same source, table, output and
`--section-limit` arguments as `cheriasm` and requires `--holdfast-root`.

```console
uv run --locked --python 3.15.3 python -B scripts/assemble_holdfast.py examples/copy.s --table examples/dialect-table.json -o copy.elf --holdfast-root ../HoldFast
```

By default the command evaluates the pure packing and immediate modules
directly. It still uses the generated assembler, dialect and ELF modules.
On Linux or in WSL, replace `uv run --locked --python 3.15.3 python` with
`python3` in HoldFast's environment and choose at most one of these options.

- `--prove` [replays the proofs](#replay-the-operand-proofs) for the pure
  packing translation before assembly.
- `--native` selects the [compiled encoder](#compare-native-packing).
  Compiled functions scan comments and operand groups, tokenize
  expressions and decode string arguments in a private UTF-8 buffer.
  The immediate and section planners still use the generated bindings.

If the requested encoder fails to load, assembly stops. Run
`scripts/check_holdfast.py` separately to compare the encoders.

For a Python caller in a development checkout, pass the returned dialect
to the existing assembler. The wheel and offline snapshots omit the
development adapter.

```python
from pathlib import Path
from cheriasm import asm, dialect
from scripts.check_holdfast import with_holdfast

table = dialect.load(Path("examples/dialect-table.json"))
isa = with_holdfast(table, Path("../HoldFast"))
asm.assemble_file(Path("examples/copy.s"), Path("copy.elf"), isa=isa, section_limit=16 << 20)
```

## Replay the operand proofs

From CheriAsm on Linux or in WSL, use the trusted HoldFast checkout's
Python environment and native tools. The proof option runs before the
same executable comparisons.

```console
python3 -B scripts/check_holdfast.py --holdfast-root ../HoldFast --prove
```

The [HoldFast properties](../tests/proofs/encoding.hf) quantify over every
natural number and Boolean input. The runner appends them to the exact
[encoding source](../src/holdfast/encoding.hf) and checks that the original
declarations and evaluator translation are unchanged. HoldFast generates
one theorem per property and a proof script for Rocq. Replay compiles
both generated units without the proof cache, checks `Print Assumptions`
for every theorem and runs `rocqchk`. Unproved properties and unexpected
assumptions fail the command.

* `fit_spec` characterizes acceptance and refusal for sign and magnitude.
  Accepted magnitudes obey alignment and signed or unsigned bounds.
  Negative values encode as the span minus the magnitude. Refusal returns
  the span, outside the field.
* `insert_spec` gives the arithmetic result for nonzero units and radix
  with an empty destination field. Other inputs return the sentinel 2³².
* `insert_fields` proves the inserted field reads back as the selected
  source digits, with the lower and higher digits unchanged.
* `insert_bound` preserves a word bound divisible by the destination unit
  times the radix. For a 32-bit word, this covers a field ending at or
  below bit 31.

These theorems cover the mathematical translation. They assume the supplied
field geometry for each insertion. They leave the HoldFast translator and
evaluator, Python adapter, instruction table and target execution outside
the proof.

## Compare native packing

Use an LP64 Linux host or WSL with a trusted C11 compiler named `cc` on
`PATH`, HoldFast's Python environment, and its native parser. From CheriAsm,
run both checks together.

```console
python3 -B scripts/check_holdfast.py --holdfast-root ../HoldFast --native --prove
```

`--native` adds the [bounded HoldFast encoder](../src/holdfast/bounded.hf) to the
generated binding and evaluator comparisons. HoldFast lowers the bounded
functions to C11 and generates the byte-span entry points. The adapter
checks the source and output against the lowering receipt, compiles the
combined unit and loads it through `ctypes`. The temporary directory is removed
after loading. The adapter rejects arguments outside the unsigned 64-bit
range before conversion, so an oversized magnitude cannot wrap into a
legal immediate. Each slot uses a cached vector of destination shifts,
source shifts and widths. A single call fits the operand and inserts
all of its slices, including scattered branch and jump fields. The
scanner checks the start offset in a UTF-8 span and returns an absolute
byte offset or a diagnostic for the current group. The string decoder compacts a
writable span in place, returning its full input length on refusal.
The adapter discards rejected scratch bytes. The compiled lexer marks
token boundaries in a separate buffer using the same transition table
as the hosted assembler. The comparison checks refusals, words and
complete ELF bytes across all three paths.

To use the compiled encoder directly, import `with_native` from
`scripts.check_holdfast` and substitute `with_native(table, Path("../HoldFast"))`
in the assembly example above. This is a host build. The native checks
supply differential evidence only. `--prove` still covers the pure
translation, leaving the bounded specialization, lowering, C compiler and
calling convention outside the proofs.
