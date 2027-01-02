# Check CheriAsm against FreeHold and HoldFast

Run `--qualify` to compare the generated Python bindings, HoldFast evaluator,
and compiled encoder against both projects' instruction tables. The
[ordinary comparison](holdfast.md#regenerate-or-compare-the-bindings)
uses the bundled example table.

## Run the checks

Use Git and trusted local checkouts of
[FreeHold](https://github.com/symbiogenesis/FreeHold/tree/f9c3bc128c582def379ec8912f04f56a49ece950)
and [HoldFast](holdfast.md#prerequisites). Set up the
[proof tools](holdfast.md#replay-the-operand-proofs) and
[native compiler](holdfast.md#compare-native-packing) on Linux or in WSL.
Use HoldFast's locked Python environment from the CheriAsm root.

```console
python3 -B scripts/check_holdfast.py --qualify --holdfast-root ../HoldFast --freehold-root ../FreeHold
```

Qualification requires Git and the checkout root at the exact
[HoldFast revision](../scripts/holdfast-revision). Before loading the
compiler and again at completion, it checks the commit and rejects
staged, modified or untracked files under `tools/` or changes to the
[standard library instruction codec](holdfast.md#prerequisites). Ignored build
caches are allowed. The report records the commit and pin digest.

Capture standard output and require exit status zero. A successful run
writes a `cheriasm-packing/11` JSON report. The input digests include
the pure, hosted and bounded sources, the [binding driver](../scripts/bindings.hf),
the standard library word codec, both Python emitters and all eleven
generated modules. The report also records translation, proof, native
artifact and ELF digests, proof names, coverage and control results.

## Update a pin or table

Review compiler and tool changes before updating
[`scripts/holdfast-revision`](../scripts/holdfast-revision). Write the
full lowercase Git commit ID with one trailing LF and update all revision
links in the [prerequisites](holdfast.md#prerequisites).
[Regenerate the bindings](holdfast.md#regenerate-or-compare-the-bindings)
and run the [tests](development.md#development-checks) and `--qualify`
using a clean checkout of that commit. Review table changes separately.

[Qualification](../scripts/qualify_holdfast.py) requires both consumers'
`tools/generated/dialect-table.json` files. It checks the SHA-256 of each
snapshot against its own reviewed digest. After a table changes, review
the changed rows, guard constraints and generated cases before updating
the corresponding `TABLES` entry.

## Checks and limits

The [HoldFast qualification cases](../src/holdfast/qualification.hf) drive
the corpora and comparisons through the Python adapters. Qualification
regenerates the [eleven Python modules](holdfast.md#which-source-to-edit)
and checks them byte for byte. All three encoding paths share the hosted
assembler, dialect loader and ELF writer. Frozen result digests check
their behavior. Direct evaluator comparisons cover calls to pure rules.
Run [the development checks](development.md#development-checks) separately
to type-check the generated Python with its host API.

The field tests sample combinations of operands. The proofs cover
selected pure translations. They leave hosted functions, both Python emitters,
pseudoinstruction plans, native equivalence and execution under Sail
outside their scope.

### Instruction encodings

The command performs the fresh [proof replay](holdfast.md#replay-the-operand-proofs)
and [native build](holdfast.md#compare-native-packing). On each table it compares
the generated bindings, direct evaluator and compiled packing functions.
It exercises every row and varies one slot at a time, covering individual
encoded bits, bounds, misalignment and explicit guard values. Refusal
diagnostics must match.
It reads back each accepted word bit by bit against the table and compares
complete ELF bytes and executable entries for [copy.s](../examples/copy.s), [packing.s](../examples/packing.s)
and [immediate.s](../examples/immediate.s).

The compiled `Core.UInt32Codec` reads back each native instruction from
the emitted section bytes. Its little-endian result must equal the word
recorded at that site. The checkout supplies the codec source. Qualification
records the lowering and export digests separately from the encoder's.

The native vector checks include a full 32-bit field, a 32-slice bit
reversal and malformed shifts, widths, lengths and destination conflicts.
The hosted dialect validates table coverage before calling this interface.

### Registers and operands

The register checks compare every name and number with direct evaluation,
including the end marker for each bank. They also check the order of aliases.
The operand checks compare values and first errors with the
[previous assembler](https://github.com/symbiogenesis/CheriAsm/tree/5427338b131c40f69b217bd289992c40daf3404b).
The [operand properties](../tests/proofs/operands.hf) cover arbitrary
argument counts, slot shapes, register fallback, masks, and displacement
rules. They assume correct token classification and register lookup.

### Immediates and instruction templates

A separate check replays `li` register arithmetic, reconstructs `la`
displacements and compares the plans with the direct evaluator. The
`li` sequence digest and the three complete ELF digests were captured
with [the previous encoder](https://github.com/symbiogenesis/CheriAsm/tree/a7f56bf21582e847b714aa0778b107a7f7bd40a9).
These fixed comparisons detect shared changes in instruction choice,
layout or output bytes. Review intended changes before refreshing them.

The checks compare each immediate form, provisional and strict address
plan, fixed template and template arity with direct evaluation.
They check instruction operands and first diagnostics
against results from [the previous assembler](https://github.com/symbiogenesis/CheriAsm/tree/35fc5ab5a83227835b190a42025d93deef872ec7)
and exercise every named fence mask.

### Directives, layout, and scanning

The directive comparison freezes section changes, global and constant
definitions, emitted item sizes and string payloads, and first errors from
the [previous parser](https://github.com/symbiogenesis/CheriAsm/tree/f84660a1bfaff7b4c289959ff39c5eac8afe8159).
It compares distinct actions with direct evaluation. The
[directive properties](../tests/proofs/directives.hf) check recognized
tags, data widths, string termination actions, accepted operand counts
and name checks over arbitrary input counts.

The assembly comparison covers 816 programs with forward references,
reassignments, duplicate names, imports, data truncation and padding.
It compares symbols, bytes and first diagnostics with the
[previous assembler](https://github.com/symbiogenesis/CheriAsm/tree/e10e166596b6064c31cc49506ac0f98e81c33f81).
The [assembly proofs](../tests/proofs/assembly.hf) check conflicts between
definitions, assignment indices, the transition between layout passes
and the number of whole instructions needed for padding. For any
positive span, `truncation_spec` proves that the data bits fit and
represent the signed value modulo that span. The proofs assume
that the assembler reports the preceding definitions and address changes
correctly.

The layout and scanner comparisons use [the previous
assembler](https://github.com/symbiogenesis/CheriAsm/tree/53686483c3a77c04cb54fd34e4c65c72003443d1)
as the source of frozen result digests. The expression, operand, directive,
layout, assembly and literal checks also compare `FitsUnsigned` with the
direct evaluator, including the Boolean result type. The checks compare distinct binding
calls with pure evaluation and replay the scanner cases through the
native adapter, including quoted Unicode, embedded NUL and long escapes.
The [layout proofs](../tests/proofs/layout.hf) characterize successful
advances, prove that positive alignments reach a multiple and show that
the chosen padding is minimal. They cover the translated arithmetic.
The parser, layout iteration and native scanner remain outside the proofs.

The string checks replay both implementations against the [previous
decoder](https://github.com/symbiogenesis/CheriAsm/tree/0737610bd6263d295eadbb7c746c013e5c64ef2e).
They exercise every escaped ASCII character, UTF-8, malformed quotes,
embedded NUL, long backslash runs and surrogate diagnostics. The
generated scanner alphabet, string boundaries and escape decisions are
also checked by direct evaluation.

### Fields, expressions, and guards

Field validation checks use the [previous table
loader](https://github.com/symbiogenesis/CheriAsm/tree/0f7d61b92bc315ad27abfb22edad18fac5e30b38)
to freeze acceptance and first diagnostics. They cover every width and
permitted alignment, overlapping source or destination fields, gaps and
invalid indices. Each distinct call is checked against the evaluator.
Two further [layout proofs](../tests/proofs/layout.hf) check header
diagnostic precedence and initialization of the operand bit map.

The lexer checks compare every transition and acceptance tag with the
direct evaluator. They compare the complete token streams and invalid
suffixes of the hosted and native lexers against the [previous lexer](https://github.com/symbiogenesis/CheriAsm/tree/2996a86ee3d07fa1f472005aa9a9b279db58392e).
Both lexers feed the expression checks.

The expression checks compare values and first errors with [the
previous parser](https://github.com/symbiogenesis/CheriAsm/tree/8755a07a444cf47ff80516cb4fa3cf097083acf9).
They exercise every binary pair, prefix chains, signed operands, malformed
input, forward names and width boundaries in provisional and strict
modes. They compare each distinct transition and arithmetic call with
the direct evaluator. The [expression proofs](../tests/proofs/expression.hf)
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
two-candidate rule decision. The hosted binary search and supplied slot geometry
remain outside these proofs.

### ELF files

The ELF writer checks compare complete images against the [previous
writer](https://github.com/symbiogenesis/CheriAsm/tree/0737610bd6263d295eadbb7c746c013e5c64ef2e).
They exercise all sixteen address residues, each permission pair,
reordered sections, empty sections, Unicode names and symbol visibility.
Each distinct record is also checked against direct evaluation.

The ELF reader checks vary each byte of a fixed image, try every truncated
prefix and vary the location, size and permissions of a read-only load.
They compare each distinct call to the policy with its pure evaluation
and check the accepted results and first diagnostics against the previous
readers. [Six ELF proofs](../tests/proofs/elf.hf) replay on the freshly
translated ELF module. `load_extent` characterizes file and address
bounds. `carrier_spec` characterizes a complete, unique read-only
mapping given the prior-load flag. `carrier_bounds` puts the resulting
slice inside the stored bytes of the segment. `word_fields` recovers a
prepended word and its full suffix. `program_fields` recovers all seven
program-header words, including both address and length copies.
`instruction_end` checks alignment and four-byte lookup bounds within
the selected region.
These theorems cover the pure decisions and arithmetic. The byte parser,
iteration, and external inputs remain outside the proofs.

### Negative controls

Two mandatory controls change source snapshots in memory. A stricter
negative bound must reject the legal minimum and fail the existing Rocq
proof. A changed field multiplier must compile, produce the expected
wrong word and fail the same ELF comparison. A missing tool or failure
to build either changed source stops qualification.
