# CheriAsm

CheriAsm turns assembly for a CHERI-RISC-V pure-capability dialect into
a fixed-address ELF64 executable. It can also encode individual instructions,
report the source line behind each instruction, and inspect physical load
segments. HoldFast defines register names, operand parsing and packing,
pseudoinstruction plans, source scanning, field validation,
expression evaluation, section placement
and ELF layout and load checks. The Python host runs the generated
bindings with the standard library.

## Try it

CheriAsm requires **Python 3.15 or later**, including when running directly
from source. From a checkout, use [uv](https://docs.astral.sh/uv/) to create
the development environment and install the package in editable mode.

```console
uv sync --locked
uv run --locked cheriasm examples/copy.s --table examples/dialect-table.json -o copy.elf
```

For offline use without installing the package, set `PYTHONPATH` to the absolute
path of this checkout's `src/` directory and use `python -m cheriasm` with the same
arguments.

The example takes the address of a string, loads its first byte and returns
through the capability link register. It illustrates the calling convention
and needs a caller to run. The CLI limits each section to 16 MiB by default.
Use `--section-limit` to choose another byte limit.

You can also use `python -m pip install .` to install the `cheriasm` command and
Python package. The wheel includes a `py.typed` marker for type checkers.
Keep the table alongside your project and pass its path on every invocation.

## Development checks

Run these commands from the repository root. The development tools are locked
in [`uv.lock`](uv.lock) and add no runtime dependencies.

```console
uv lock --check
uv run --locked ruff format --check
uv run --locked ruff check
uv run --locked ty check
uv run --locked python -X dev -W error -m unittest discover -s tests -v
```

Ruff checks annotations, imports, API usage and common correctness issues.
Run `uv run --locked ruff format` to apply formatting. All ty rules are errors.
Both tools use the minimum Python version from [`pyproject.toml`](pyproject.toml).

## HoldFast instruction planning, operand packing and ELF checks

The CLI, wheel and pinned packages use the same
[generated host bindings](src/cheriasm/_encoding.py). A cold checkout
needs only Python. The [encoder](src/holdfast/encoding.hf) checks alignment
and signed or unsigned range, converts negative operands to two's
complement and inserts disjoint fields. Reversing the source and
destination units reads back fields for guard checks.

The [register planner](src/holdfast/registers.hf) generates the integer,
capability and vector spellings, ABI aliases, named control and status
registers and special capability registers. Each record contains ASCII
spelling bytes above a 12-bit register number. A zero record ends each
bank. The host indexes these records once for constant-time lookup.

The [operand planner](src/holdfast/operands.hf) expands each source kind
into the expected sequence of encoding slots. It allows a missing
trailing vector mask, selects register lookup or expression evaluation,
checks the two mask spellings and decides how to emit memory offsets.
The host splits indexed and memory operands, normalizes case and formats
errors. A missing base register takes priority over a forbidden offset.

The [field validator](src/holdfast/layout.hf) checks the operand width and
alignment and reserves each slice against two maps of occupied bits.
One starts with the fixed instruction bits. The other starts with the
implicit zeroes below the operand alignment. Reserving a field requires
equal widths and a free run in both maps. The host caches only accepted
reservations and requires complete coverage before admitting the row.

The [operand functions](src/holdfast/expression.hf) subtract the PC before
applying a target guard. Guards compare exact signed values before field
masking. Reverse matching sign-extends a recovered pattern and refuses a
failed read even for an exclusion rule. Both consumer tables need at most
two alternatives per rule. Longer lists use a sorted index and binary
search to select the candidate for HoldFast to compare. Misalignment
takes precedence over the diagnostic for an out-of-range operand.

The [immediate planner](src/holdfast/immediate.hf) chooses the instruction
sequence. For `li` it rounds signed low fields, folds trailing zeroes
into each shift, skips zero addends and stops at a signed 32-bit base.
Three reductions suffice for any 64-bit value. For `la` it checks the
signed high and low displacement window before emitting the two parts.
The adapter unpacks each 23-bit record into an opcode and its operands.
It caches immutable `li` plans and computes slot geometry on first use.

The [fixed templates](src/holdfast/pseudo.hf) select the opcode, operand
order, literal arguments and register, CSR or expression inputs for
each single-instruction alias. The host decodes each template once
and resolves its arguments in output order. This preserves which
operand a diagnostic names when both reversed branch sources are
invalid. The ordering-set function handles repeated letters and the
bare `fence` default.

The [source scanner](src/holdfast/scanner.hf) handles quote escapes, nested
parentheses, operand delimiters and both comment forms. The host skips
ordinary runs in one transition and uses built-in splits for simple lines.
The string and character decoders share an escape mapping. An unknown
escape drops the backslash and keeps the next character. String runs
without backslashes bypass escape processing.

The [directive planner](src/holdfast/directives.hf) checks operand counts,
selects diagnostics and returns the section, symbol or payload action.
The host recognizes spellings, checks names against the lexer alphabet
and applies the action. Each data action carries its byte width.

The [section planner](src/holdfast/layout.hf) advances each section cursor,
including byte and exponent alignment, with exact arithmetic. A successful
result encodes the exclusive end, which can reach 2⁶⁴. Seven error codes
preserve the diagnostic order for budgets, alignment and address limits.

The [expression lexer](src/holdfast/lexer.hf) defines a transition table
and accepting states for numbers, names, character literals, operators
and whitespace. The host preserves each source character's position and
classifies non-ASCII characters as decimal, whitespace or other.
The bounded lexer marks the longest accepted prefix directly in a
scratch buffer. Both paths preserve the original spelling and offending
suffix. The generated binding skips long runs using self-loops from the
same table. Labels and register operands use its ASCII name alphabet.

The [expression machine](src/holdfast/expression.hf) chooses when to push
or reduce an operator, close a group or report a syntax error. Prefix
operators bind first. Binary operators of the same precedence associate
to the left. The machine checks bounded widths after a complete prefix
chain or binary operation. Its signed arithmetic rounds division toward
negative infinity and gives a nonzero remainder the sign of its divisor.
It defers arithmetic faults during provisional layout so a later pass
can resolve forward names. A bounded left shift over 128 is always an
error.

The host caches short token sequences without caching symbol values.
Single leaves need no stacks. For other expressions the host supplies
two stacks, bitwise operations and shifts. The explicit nesting budget
uses the interpreter recursion limit. Each pending operator costs one
level, each parenthesis pair costs two, and the outer level costs one.
The cutoff no longer depends on how many Python frames the caller used.

The [ELF policy](src/holdfast/elf.hf) chooses section and table alignment,
checks table and load extents and enforces the fixed-image permission
rules. The writer shares each placement between both headers. HoldFast
packs the ELF file header, program headers, section headers and symbol
entries as little-endian records. Each step prepends a 64-bit word.
The host checks string and symbol indices before packing and converts
the result to a fixed number of bytes.
For a named read-only section, the policy distinguishes disjoint,
duplicate and incomplete loads from a covering read-only load.
The latter yields the byte offset to compare. Extent ends are exact
natural numbers, so the last byte of the 64-bit address space is usable.

The host still parses tables, classifies Unicode, indexes
guard alternatives, resolves symbols, iterates layout, sorts
segments, compares the loaded bytes, decodes ELF fields and assembles
the packed records and payloads into an image.
Python also supplies package imports, the CLI, build tools and tests.
The pure compiler supports natural numbers and Booleans.
A standalone port also needs host interfaces for text, files and
processes and replacements for both consumers' Python imports.

### Regenerate or compare the bindings

Edit the corresponding HoldFast source. The [generator](scripts/generate_holdfast.py)
checks each module with HoldFast's `check_source` and passes the result
to `toolchain.pure_host.emit`. It records the source digests in the
generated module. Commit the regenerated module with the sources.
Consumers verify the module through the same inventory as the rest
of the package.

Use a **trusted local [HoldFast checkout](https://github.com/symbiogenesis/HoldFast/tree/fd4efccecb07db83b4e8f9e92944f13d99a52bdb)**
with its [native parser prerequisites](https://github.com/symbiogenesis/HoldFast/blob/fd4efccecb07db83b4e8f9e92944f13d99a52bdb/tools/README.md#native-tooling).
The adapter imports the checkout's Python code and uses its pure evaluator
internals. The linked revision was tested with Python 3.15.3 and WSL.
From a CheriAsm checkout next to HoldFast, run the first command
without `--check` to regenerate. Both commands below are read-only.

```console
uv run --locked --python 3.15.3 python -B scripts/generate_holdfast.py --holdfast-root ../HoldFast --check
uv run --locked --python 3.15.3 python -B scripts/check_holdfast.py --holdfast-root ../HoldFast
```

The [comparison](scripts/check_holdfast.py) exercises every bundled row,
checks register and immediate boundaries including refusals, and sets each
encoded branch and jump displacement bit in isolation. It then compares
the complete ELF bytes for [copy.s](examples/copy.s).
Use `--source PATH` to compare another trusted assembly file with the same
table. Missing HoldFast support or a mismatch fails the command. Both
encoders share the table and assembler, so agreement leaves the table and
machine semantics unchecked.

### Assemble an ELF with the evaluator or native encoder

Use the [checkout command](scripts/assemble_holdfast.py) to assemble your
own source and table. It accepts the same source, table, output and
`--section-limit` arguments as `cheriasm` and requires `--holdfast-root`.

```console
uv run --locked --python 3.15.3 python -B scripts/assemble_holdfast.py examples/copy.s --table examples/dialect-table.json -o copy.elf --holdfast-root ../HoldFast
```

The command evaluates the packing and immediate modules directly by default.
It uses the generated bindings for fixed templates and ELF policy. On Linux or in WSL,
add `--prove` for a [proof replay](#replay-the-operand-proofs) before
assembly, or `--native` to select the [compiled encoder](#compare-native-packing).
Select one at a time. The proofs cover only the pure packing translation.
Native mode uses a compiled scanner for comments and operand groups.
It validates and decodes string arguments in a single pass through
a private UTF-8 buffer. It keeps
the generated immediate and section planners.
Failure to load the requested encoder stops assembly. Use
`scripts/check_holdfast.py` separately for comparisons with the generated bindings.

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

### Replay the operand proofs

From CheriAsm on Linux or in WSL, use the trusted HoldFast checkout's
Python environment and native tools. The proof option runs before the
same executable comparisons.

```console
python3 -B scripts/check_holdfast.py --holdfast-root ../HoldFast --prove
```

The [HoldFast properties](tests/proofs/encoding.hf) quantify over every
natural number and Boolean input. The runner appends them to the exact
[encoding source](src/holdfast/encoding.hf) and checks that the original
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

### Compare native packing

Use an LP64 Linux host or WSL with a trusted C11 compiler named `cc` on
`PATH`, HoldFast's Python environment and its native parser. From CheriAsm,
run both checks together with

```console
python3 -B scripts/check_holdfast.py --holdfast-root ../HoldFast --native --prove
```

`--native` adds the [bounded HoldFast encoder](src/holdfast/bounded.hf) to the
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
The adapter discards rejected scratch bytes. The comparison checks refusals, words
and complete ELF bytes across all three paths.

To use the compiled encoder directly, import `with_native` from
`scripts.check_holdfast` and substitute `with_native(table, Path("../HoldFast"))`
in the assembly example above. This is a host build. The native checks
supply differential evidence only. `--prove` still covers the pure
translation, leaving the bounded specialization, lowering, C compiler and
calling convention outside the proofs.

### Qualify operand packing against both consumer tables

Use trusted local [FreeHold](https://github.com/symbiogenesis/FreeHold/tree/f9c3bc128c582def379ec8912f04f56a49ece950)
and HoldFast checkouts with the Linux or WSL prerequisites above. From CheriAsm run

```console
python3 -B scripts/check_holdfast.py --qualify --holdfast-root ../HoldFast --freehold-root ../FreeHold
```

Qualification requires Git and the checkout root at the exact
[HoldFast revision](scripts/holdfast-revision). Before loading the
compiler and again at completion, it checks the commit and rejects
staged, modified or untracked files under `tools/`. Ignored build
caches are allowed. The report records the commit and pin digest.

To update HoldFast, review the compiler and tool changes, replace the
pin with the full lowercase Git commit ID and one LF, and update both
checkout links above. Regenerate the bindings and run the tests and
`--qualify` using a clean checkout of that commit. Review any change
to the consumer tables separately.

[Qualification](scripts/qualify_holdfast.py) requires both consumers'
`tools/generated/dialect-table.json` files. It checks the SHA-256 of each
snapshot against its own reviewed digest. After a table changes, review
the changed rows, guard constraints and generated cases before updating
the corresponding `TABLES` entry. The ordinary comparison still uses the
bundled example table.

The command performs the fresh [proof replay](#replay-the-operand-proofs)
and [native build](#compare-native-packing). On each table it compares
the generated bindings, direct evaluator and compiled packing functions.
It checks the generated module byte for byte. It exercises every row
and varies one slot at a time, covering individual encoded bits, bounds,
misalignment and explicit guard values. Refusal diagnostics must match.
It reads back each accepted word bit by bit against the table and compares
complete ELF bytes and executable entries for [copy.s](examples/copy.s), [packing.s](examples/packing.s)
and [immediate.s](examples/immediate.s).

The native vector checks include a full 32-bit field, a 32-slice bit
reversal and malformed shifts, widths, lengths and destination conflicts.
The host validates table coverage before calling this interface.

A separate check replays `li` register arithmetic, reconstructs `la`
displacements and compares the plans with the direct evaluator. The
`li` sequence digest and the three complete ELF digests were captured
with [the previous encoder](https://github.com/symbiogenesis/CheriAsm/tree/a7f56bf21582e847b714aa0778b107a7f7bd40a9).
These fixed comparisons detect shared changes in instruction choice,
layout or output bytes. Review intended changes before refreshing them.

The register checks compare every spelling and number with direct
evaluation, including the end marker of each bank. They freeze the
order of aliases as well as the mapping. The operand checks compare
values and first diagnostics with the [previous
assembler](https://github.com/symbiogenesis/CheriAsm/tree/5427338b131c40f69b217bd289992c40daf3404b).
The [operand properties](tests/proofs/operands.hf) cover arbitrary
argument counts, slot shapes, register fallback, masks and displacement
rules. They assume correct token classification and register lookup.

The template checks compare each generated plan with its direct
evaluation. They check instruction operands and first diagnostics
against results from [the previous assembler](https://github.com/symbiogenesis/CheriAsm/tree/35fc5ab5a83227835b190a42025d93deef872ec7)
and exercise every named fence mask.

The directive comparison freezes section changes, global and constant
definitions, emitted item sizes and string payloads, and first errors from
the [previous parser](https://github.com/symbiogenesis/CheriAsm/tree/f84660a1bfaff7b4c289959ff39c5eac8afe8159).
It compares distinct actions with direct evaluation. The
[directive properties](tests/proofs/directives.hf) check recognized
tags, data widths, string termination actions, accepted operand counts
and name checks over arbitrary input counts.

The layout and scanner comparisons use [the previous
assembler](https://github.com/symbiogenesis/CheriAsm/tree/53686483c3a77c04cb54fd34e4c65c72003443d1)
as the source of frozen result digests. They compare distinct binding
calls with pure evaluation and replay the scanner cases through the
native adapter, including quoted Unicode, embedded NUL and long escapes.
The [layout proofs](tests/proofs/layout.hf) characterize successful
advances, prove that positive alignments reach a multiple and show that
the chosen padding is minimal. They cover the translated arithmetic.
The parser, layout iteration and native scanner remain outside the proofs.

The string checks replay both implementations against the [previous
decoder](https://github.com/symbiogenesis/CheriAsm/tree/0737610bd6263d295eadbb7c746c013e5c64ef2e).
They exercise every escaped ASCII character, UTF-8, malformed quotes,
embedded NUL, long backslash runs and surrogate diagnostics. The
generated escape mapping is also checked by direct evaluation.

Field validation checks use the [previous table
loader](https://github.com/symbiogenesis/CheriAsm/tree/0f7d61b92bc315ad27abfb22edad18fac5e30b38)
to freeze acceptance and first diagnostics. They cover every width and
permitted alignment, overlapping source or destination fields, gaps and
invalid indices. Each distinct call is checked against the evaluator.
The layout arithmetic proofs above cover only section placement.

The lexer checks compare every transition and acceptance tag with the
direct evaluator. They compare the complete token streams and invalid
suffixes of both paths against the [previous lexer](https://github.com/symbiogenesis/CheriAsm/tree/2996a86ee3d07fa1f472005aa9a9b279db58392e).
Both lexers feed the expression checks.

The expression checks compare values and first errors with [the
previous parser](https://github.com/symbiogenesis/CheriAsm/tree/8755a07a444cf47ff80516cb4fa3cf097083acf9).
They exercise every binary pair, prefix chains, signed operands, malformed
input, forward names and width boundaries in provisional and strict
modes. They compare each distinct transition and arithmetic call with
the direct evaluator. The [expression proofs](tests/proofs/expression.hf)
cover binary reduction versus push at the declared precedences, signed
encoding, addition, prefix operations and floor division with remainder.
Signed equations use pairs of natural numbers whose difference denotes
the value. `decode_spec` proves that the biased code recovers that
difference with the correct sign, including a unique zero.
The complete stack machine, lexer and host primitives remain outside
these proofs.

The guard checks compare both decision directions with the [previous
assembler](https://github.com/symbiogenesis/CheriAsm/tree/4e35d6a7654195c275b2127ba7c211089feb74e3).
They vary PC, displacement, sign, alignment, rule polarity, duplicates
and large alternatives. Every four-bit pattern is checked. The proofs
cover exact displacement subtraction, signed pattern recovery and the
two-candidate rule decision. The host index and supplied slot geometry
remain outside these proofs.

The ELF writer checks compare complete images against the [previous
writer](https://github.com/symbiogenesis/CheriAsm/tree/0737610bd6263d295eadbb7c746c013e5c64ef2e).
They exercise all sixteen address residues, each permission pair,
reordered sections, empty sections, Unicode names and symbol visibility.
Each distinct record is also checked against direct evaluation.

The ELF reader checks vary each byte of a fixed image, try every truncated
prefix and vary the location, size and permissions of a read-only load.
They compare each distinct call to the policy with its pure evaluation
and check the accepted results and first diagnostics against the previous
readers. [Five ELF proofs](tests/proofs/elf.hf) replay on the freshly
translated ELF module. `load_extent` characterizes file and address
bounds. `carrier_spec` characterizes a complete, unique read-only
mapping given the prior-load flag. `carrier_bounds` puts the resulting
slice inside the stored bytes of the segment. `word_fields` recovers a
prepended word and its full suffix. `program_fields` recovers all seven
program-header words, including both address and length copies.
These theorems cover the pure decisions and arithmetic. The byte parser, iteration and external inputs remain
outside the proofs.

Two mandatory controls change source snapshots in memory. A stricter
negative bound must reject the legal minimum and fail the existing Rocq
proof. A changed field multiplier must compile, produce the expected
wrong word and fail the same ELF comparison. A missing tool or failure
to build either changed source stops qualification.

A successful run writes `cheriasm-packing/9` JSON with the input,
translation, generated proof, native artifact and ELF digests, proof names, coverage
and control results. Capture stdout
and require exit status zero. The result covers these snapshots and host
tools. The field sweep samples combinations of operands. All three paths
share table parsing, the generated guard and PC bindings, the assembler
and ELF writer.
The host emitter, pseudoinstruction plans, native equivalence and
execution under Sail remain outside the proofs.

## GitFanout

Run [GitFanout](https://github.com/symbiogenesis/GitFanout) with Git 2.53 or
newer and Python 3.15 or newer. The commands below install only the locked
`fanout` group in a temporary environment, leaving the project's `.venv`
untouched. Run `worktree list` once per pin and platform to populate uv's
cache. After that, add `--offline` after `uv run` for offline worktree commands.

If the pinned commit exists only in a trusted local GitFanout clone, use
that clone for the first run. In PowerShell or Bash, replace
`file:///absolute/path/to/GitFanout` with the clone's absolute file URI
(such as `file:///C:/source/GitFanout`). Run from the CheriAsm checkout root.

```console
git -c 'url.file:///absolute/path/to/GitFanout.insteadOf=https://github.com/symbiogenesis/GitFanout.git' -c 'alias.uv=!uv' uv run --locked --isolated --python 3.15 --only-group fanout gitfanout worktree list --json
```

The alias and URL rewrite apply to this invocation only. The lock keeps the
GitHub URL and full commit. uv may still need network access for build tools.

From clean local `main`, preview the worker path, branch and base.

```console
uv run --locked --isolated --python 3.15 --only-group fanout gitfanout worktree list --json
uv run --locked --isolated --python 3.15 --only-group fanout gitfanout worktree create docs --base HEAD --dry-run --json
```

The preview reserves nothing. Use its full `base` commit for `<base>` and
the absolute `path` from creation for `<worker-path>`. Verify the assignment
before editing.

```console
uv run --locked --isolated --python 3.15 --only-group fanout gitfanout worktree create docs --base <base> --json
uv run --locked --isolated --python 3.15 --only-group fanout gitfanout worktree verify "<worker-path>" --base <base> --exact --json
```

Commit in the worker and stop using it. Back on `main`, choose a fresh batch
name. `complete` merges the commits, runs the project tests in a separate
environment and retires the worker and branch on success. Use
`--host-worktree` for a locked checkout or one its owner will keep.

```console
uv run --locked --isolated --python 3.15 --only-group fanout gitfanout complete docs-update --worktree "<worker-path>" --check uv run --locked --isolated --python 3.15 python -X dev -W error -m unittest discover -s tests
uv run --locked --isolated --python 3.15 --only-group fanout gitfanout status docs-update --json
uv run --locked --isolated --python 3.15 --only-group fanout gitfanout worktree list --json
```

If completion stops, inspect the journal, resolve conflicts or failed checks
and commit repairs on `main`. With Git 2.56 or newer, you can use
`git add --resolved -- <paths>` to stage reviewed conflict resolutions.
On earlier supported versions, use `git add -- <paths>`. Resume with the
same batch name and check.

```console
uv run --locked --isolated --python 3.15 --only-group fanout gitfanout finish docs-update --check uv run --locked --isolated --python 3.15 python -X dev -W error -m unittest discover -s tests
```

To update GitFanout, replace the full commit ID in the `fanout` group in
[pyproject.toml](pyproject.toml), run `uv lock` and review [uv.lock](uv.lock).
For an unpublished commit, use the same `git -c` options shown above before
`uv lock`. Run `uv lock --check` and the worktree preview, then commit both
files together.

## License checks

[REUSE.toml](REUSE.toml) assigns copyright and the Apache license.
[licensing.toml](licensing.toml) defines the opening comment for each
source format, the reasons for exceptions and the expected digest of
[the license text](LICENSES/Apache-2.0.txt). Keep [LICENSE](LICENSE)
identical to that text.

[MarkGuard](https://github.com/symbiogenesis/MarkGuard) is a development
dependency pinned to a full Git commit in [pyproject.toml](pyproject.toml)
and [uv.lock](uv.lock). `uv sync --locked` fetches that commit from GitHub.
To update it, change the commit in the `dev` group, run `uv lock`, review
both files and rerun the checks.

The test suite runs the first check below in a Git checkout. For the optional
audit, put FSFE `reuse` 6.3.0 with `charset-normalizer` on `PATH`.

```console
uv run --locked markguard check
uv run --locked markguard audit
```

After `uv build --no-sources`, run
`uv run --locked markguard verify-distribution <wheel> <sdist>` with
the paths under `dist/`. Both archives must preserve LICENSE and NOTICE
and omit the development tool.

## Use the library

```python
from pathlib import Path
from cheriasm import asm, dialect, image

isa = dialect.load(Path("examples/dialect-table.json"))
assert isa.encode("cgettag", [1, 2], 0) == 0xFE4100DB

unit = asm.Assembler("_start: nop\n.align 4\nret", "sample.s", isa=isa, section_limit=4096)
sections, symbols, entry = unit.assemble()
binary = image.elf_bytes(sections, symbols, entry, global_symbols={"_start"})
loads = image.read_fixed_loads(binary)
assert loads.executable_image().word(loads.entry) == unit.sites[0].word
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
  alignment emits whole 32-bit no-ops with source sites. To omit the source
  map, use `unit.assemble(record_sites=False)`. The CLI skips this map.
  Data alignment emits zeros. Pass a positive `section_limit` to cap each section in bytes
  and bound expressions to 128 bits. The assembler rejects missing operands,
  malformed literals and out-of-range PC-relative targets with line numbers.
  Catch `dialect.AsmError` to read the diagnostic in `error.detail`, the unit
  name in `error.source` and the one-based line in `error.line`. The line is
  `None` for unit-wide errors. Direct encoder errors set both location fields
  to `None`. Use `str(error)` for the formatted diagnostic.
- [ELF tools](src/cheriasm/image.py) write little-endian RISC-V executables
  with absolute symbols and one load segment per retained section.
  All symbols are global by default. An explicit `global_symbols` set
  makes the others local. Pass the assembler's `global_symbols` set
  to honor explicit `.globl` and `.global` declarations. `read_fixed_loads` checks disjoint, fully
  initialized segments with equal physical and virtual addresses. Call
  `loads.executable_image()` once to look up instructions across all executable
  segments without copying their bytes. Its `word(pc)` method returns `None`
  unless a complete, aligned word lies in one executable segment.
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

HoldFast and FreeHold track only `tools/cheriasm-pin.json` for the engine.
The pin records the repository, a full Git commit ID and the SHA-256 of each
package file. To update or check it, run these commands from a trusted
CheriAsm checkout with Python 3.15 or later and Git. No package installation
is required.

```console
python scripts/sync.py <consumer-tools-directory> --revision <commit> --pin-only
python scripts/sync.py <consumer-tools-directory> --revision <commit> --pin-only --check
```

The consumer runners prepare an ignored `tools/cheriasm/` cache from the
commit's Git objects. They check a sibling CheriAsm clone first and fetch the
pinned commit from GitHub if necessary. Set `CHERIASM_REPO` to select a local
clone explicitly or `CHERIASM_OFFLINE=1` to prevent a remote fetch. A warm
cache is verified offline. When updating the pin, use a fresh worktree or
clear the old cache after reviewing any local changes.

Omit `--pin-only` to export or check a complete offline directory, including
the package. Both modes support commits from before the move to `src/`.
`cheriasm.pin.verify(tools)` checks membership and SHA-256 digests offline
and returns the revision.

For offline bundles and build receipts, `cheriasm.pin.verified_paths(tools)`
performs the same offline checks and returns the pin path followed by every
package path in filename order, including `py.typed` when present. Review and
include the consumer's generated table separately.

## Origins and license

The assembler and encoder combine the
[HoldFast tools](https://github.com/symbiogenesis/HoldFast/tree/c010e0bda406c413f9c37d86075900be1d0b8254/tools/toolchain)
with [FreeHold's tools](https://github.com/symbiogenesis/FreeHold/tree/4c5ef5f6b6f593dd32ae2c3f946724e230bdb0ba/tools/vos).
The ELF module combines FreeHold's writer and readers with HoldFast's symbol
visibility support. See [LICENSE](LICENSE) and [NOTICE](NOTICE) for the
Apache-2.0 terms and attribution.
