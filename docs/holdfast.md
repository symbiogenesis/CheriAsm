# Developing with HoldFast

Edit the [HoldFast sources](../src/holdfast) to change how CheriAsm
assembles code. The wheel and [pinned Git snapshots](consumers.md)
include the six generated runtime modules. The five generated
development modules stay in the source distribution. Ordinary assembly needs only
Python. See [how the assembler works](internals.md) for the role of each
module.

Use these checks when you change the bindings or their inputs.

| Goal | Check |
| --- | --- |
| Check the hosted API, native code and proof statements | [Run the tests](#run-the-tests) |
| Check the generated code and the bundled table | [Compare the bindings](#regenerate-or-compare-the-bindings) |
| Try another encoder on your own file | [Assemble with the evaluator or native encoder](#assemble-with-the-evaluator-or-native-encoder) |
| Check the operand packing theorems | [Replay the proofs](#replay-the-operand-proofs) |
| Compare the compiled HoldFast encoder with the Python bindings and evaluator | [Compare native packing](#compare-native-packing) |
| Test both downstream tables and produce a report | [Qualify the FreeHold and HoldFast tables](qualification.md) |

## Prerequisites

Use a **trusted local [HoldFast checkout](https://github.com/symbiogenesis/HoldFast/tree/0ae85bf39d68b81be21705a1e174f1f6dc14abd1)**
with its [native parser prerequisites](https://github.com/symbiogenesis/HoldFast/blob/0ae85bf39d68b81be21705a1e174f1f6dc14abd1/tools/README.md#native-tooling).
The scripts import Python code from that checkout. Use HoldFast's pinned
Python 3.15.3. On Windows, the generator runs the native parsers in WSL
automatically. On Linux or inside WSL, use HoldFast's locked Python
environment. Run the commands from the CheriAsm root with HoldFast in a
sibling directory.

Check out the commit in [`scripts/holdfast-revision`](../scripts/holdfast-revision)
and keep HoldFast's `tools/` and
[instruction codec](https://github.com/symbiogenesis/HoldFast/blob/0ae85bf39d68b81be21705a1e174f1f6dc14abd1/stdlib/core/uint32-codec/UInt32Codec.hf)
clean. For an unpublished revision use a local clone containing that commit.
The test launcher checks the pin before
loading the compiler. Use uv 0.14.0 for the pinned HoldFast tools.

On Linux or inside WSL, install the two locked opam switches. If running
as a non-root user, set a writable, persistent build root with
`export VOS_BUILD_ROOT="$HOME/.cache/holdfast"`. Keep that setting for
both repositories. The tools default to `/root/build`. From HoldFast,
run `python3 tools/run.py holdfast-parser support` before the first check.

## Run the tests

From CheriAsm, run the binding comparison and both suites together.

```console
uv run --locked --python 3.15.3 python -B -X dev -W error scripts/test_hosted.py --holdfast-root ../HoldFast --all
```

By default the [HoldFast runner](../src/holdfast/runner.hf) discovers and
runs the [hosted cases](../tests/hosted).
Use `--suite image` to run a single module. Write a case as a
`public Unit TestName(Host.Case t)` function. The launcher compiles
the trusted sources to temporary modules with the same surface emitter
as the assembler and gives each case a scratch directory and cleanup
stack. These checks exercise the shipped Python interfaces, CLI, offline
exports, license metadata and qualification controls. They run with
Python semantics and make no proof claims.

To run just the [span client](../tests/native/spans.hf) and its alignment
mutation, replace `--all` with `--suite spans`. The hosted HoldFast client
calls the compiled encoder and a separately compiled [branch reader](../tests/native/branch.hf)
through HoldFast's generated exports. For all 4,096 aligned branch
displacements, `Core.UInt32Codec.ReadLittleEndian32` reads the instruction
bytes before the branch reader recovers the displacement. The suite also
checks scanner and literal boundaries, every escape byte and lexer class, and malformed fields and lexer tables. The [span harness](../src/holdfast/span_test.hf)
checks the [expected trace](../tests/native/spans.toml) at `-O0` and `-O2`.
It also checks that ignoring alignment in `Pack` fails the `unaligned` observation.
This suite requires the [native compiler](#compare-native-packing) and proof
tools. On Windows the launcher runs it in WSL.

The [native manifest](../holdfast.tests.toml) covers the remaining native
checks. Run these commands from CheriAsm on Linux or in WSL to select
manifest cases. The HoldFast launcher resolves
paths relative to the caller on Linux. On Windows it forwards arguments
to WSL from the HoldFast root, so use the combined command above or
run these examples inside WSL.

```console
python3 -B ../HoldFast/tools/run.py holdfast test --list
python3 -B ../HoldFast/tools/run.py holdfast test --all
python3 -B ../HoldFast/tools/run.py holdfast verify
python3 -B ../HoldFast/tools/run.py holdfast test --case branch-range --replay '[true,4096]'
python3 -B ../HoldFast/tools/run.py holdfast test --property --seed 23 --format junit
```

- Unit cases check typed results. Properties enumerate both signs through
  magnitude 4098 and every escape byte, and sample destination register
  insertion with a fixed seed. Failures include reduced inputs for replay.
- The branch reader's specification uses `Vec<u64, 4>` and
  `Fin<4>` for four fields. A lemma proves the field permutations are
  inverses.
- The rejection fixtures require diagnostics for an out-of-range field
  selector and overlapping lexer storage. Proof cases pin statement
  digests for the reader and [bounded contracts](../src/holdfast/bounded.hf).
  They cover fitting, invalid geometry and span boundaries, and escape
  mappings. Review each statement before updating its hash.
- Targeted and automatic mutations check the signed bounds, field
  placement and escapes. Use `--mutation` to run just the manifest campaigns.
  The default run omits mutations. Use `--format json` for evidence.

For local iteration, create `out/` and run the default suite with
`--save-baseline out/tests.json`. Then use `--affected out/tests.json --list`
to preview affected cases or omit `--list` to execute them. Run the full
suite with `scripts/test_hosted.py --holdfast-root ../HoldFast --all`
for integration. The [pure proofs](#replay-the-operand-proofs)
and [downstream comparisons](qualification.md) are separate checks.

## Which source to edit

| Task | HoldFast input | Generated Python |
| --- | --- | --- |
| Scan source, evaluate expressions, expand instructions, settle layout and emit sections | [asm.hf](../src/holdfast/asm.hf) | [_asm.py](../src/cheriasm/_asm.py) |
| Decode and validate table rows, check guards, encode and match words | [dialect.hf](../src/holdfast/dialect.hf) | [_dialect.py](../src/cheriasm/_dialect.py) |
| Write ELF files, read physical loads and verify section bytes | [image.hf](../src/holdfast/image.hf) | [_image.py](../src/cheriasm/_image.py) |
| Reject duplicate JSON keys in tables and pins | [objects.hf](../src/holdfast/objects.hf) | [_objects.py](../src/cheriasm/_objects.py) |
| Verify the offline manifest and package inventory | [pin.hf](../src/holdfast/pin.hf) | [_pin.py](../src/cheriasm/_pin.py) |
| Export or check a Git snapshot | [sync.hf](../src/holdfast/sync.hf) | [_sync.py](../scripts/_sync.py) |
| Check the compiler revision, replay proofs and compare encoders | [comparison.hf](../src/holdfast/comparison.hf) | [_comparison.py](../scripts/_comparison.py) |
| Run qualification, check frozen results and build the report | [qualification.hf](../src/holdfast/qualification.hf) | [_qualification.py](../scripts/_qualification.py) |
| Select suites, run cases and dispatch the native manifest | [runner.hf](../src/holdfast/runner.hf) | [_runner.py](../scripts/_runner.py) |
| Lower the span reader and compare native observations | [span_test.hf](../src/holdfast/span_test.hf) | [_span_test.py](../scripts/_span_test.py) |
| Change a pure rule such as field insertion or alignment | Modules listed in `PURE` in the [generator](../scripts/generate_holdfast.py) | [_encoding.py](../src/cheriasm/_encoding.py) |

The first ten modules use HoldFast's experimental hosted functions.
The development parser reads their syntax. `toolchain.surface_host.emit`
checks names, scope and assignment syntax and emits Python. The generator
binds `Host` to the matching [Python API module](../src/cheriasm) or [script](../scripts). These
functions use Python semantics for integers, collections and method calls.
Run `uv run --locked ty check` to check the generated types alongside the
API. This syntax-only path skips HoldFast elaboration, ownership checks,
effect checks and proof generation.

The Python modules provide the public classes and signatures, translate
exceptions, manage resources and bind host services such as the JSON
decoder, caches and native library. The generated functions use these
services through `Host`.

The [binding driver](../scripts/bindings.hf) runs directly from source.
The [generator](../scripts/generate_holdfast.py) compiles it into a
temporary directory on each run. This lets a clean checkout regenerate
all bindings even if the generated modules are absent or stale.

For the pure modules, the driver calls HoldFast's `check_source` and
passes the checked functions to `toolchain.pure_host.emit`. They operate on
natural numbers and Booleans. The generator builds spelling tables from
functions that take no arguments and return `Nat`. For example,
`DotP2align` supplies the tag for `.p2align`, `ExpandMv` supplies the
template for `mv`, and `OpcodeAddi` identifies its destination instruction.
The `Form` prefix in `immediate.hf` identifies opcodes used by `li` and `la`.

[bounded.hf](../src/holdfast/bounded.hf) supplies the optional
[native comparison](#compare-native-packing). It compiles to C11 during
that check and in the native suite. The bindings omit it and the
standard library codec, so neither is required at runtime.

## Regenerate or compare the bindings

The first command compares all eleven generated files byte for byte.
Remove `--check` to regenerate them. Each file records the SHA-256 of its HoldFast inputs.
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
* `unsigned_width` proves the range check used for instruction sites and
  section bases for every span, including 2³² and 2⁶⁴.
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
encoder and the standard library's `Core.UInt32Codec` as separate C units
and loads the shared library through `ctypes`. In the native comparison,
the codec reads each emitted four-byte slice back as a little-endian word
and compares it with the recorded instruction. This checks the section
writer shared by all three encoders, including executable padding.
The temporary directory is removed after loading. The adapter rejects arguments outside the unsigned 64-bit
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
in the assembly example above. This is a host build. The comparison supplies
differential evidence. `--prove` covers the pure translation.
The native manifest checks selected bounded contracts
separately. Neither proof establishes correctness of lowering, the C
compiler, the calling convention or the complete assembler.
