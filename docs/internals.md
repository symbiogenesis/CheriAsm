# How CheriAsm assembles a file

CheriAsm implements the assembly rules in [HoldFast](../src/holdfast).
Python reads the input, runs the [generated bindings](../src/cheriasm/_encoding.py),
and writes the output. The CLI, wheel, and pinned packages use the same
bindings. You only need a HoldFast checkout to
[regenerate or test them against the compiler](holdfast.md).

## Read the source

The [source scanner](../src/holdfast/scanner.hf) handles quote escapes, nested
parentheses, operand delimiters and both comment forms. The host skips
ordinary runs in one transition and uses built-in splits for simple lines.
The string and character decoders share an escape mapping. An unknown
escape drops the backslash and keeps the next character. String runs
without backslashes bypass escape processing.

The [directive planner](../src/holdfast/directives.hf) checks operand counts,
selects diagnostics and returns the section, symbol or payload action.
The host recognizes spellings, checks names against the lexer alphabet
and applies the action. Each data action carries its byte width.

## Evaluate expressions

The [expression lexer](../src/holdfast/lexer.hf) defines a transition table
and accepting states for numbers, names, character literals, operators
and whitespace. The host preserves each source character's position and
classifies non-ASCII characters as decimal, whitespace or other.
The bounded lexer marks the longest accepted prefix directly in a
scratch buffer. Both paths preserve the original spelling and offending
suffix. The generated binding skips long runs using self-loops from the
same table. Labels and register operands use its ASCII name alphabet.

The [expression machine](../src/holdfast/expression.hf) chooses when to push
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

## Plan instructions and place sections

The [immediate planner](../src/holdfast/immediate.hf) chooses the instruction
sequence. For `li` it rounds signed low fields, folds trailing zeroes
into each shift, skips zero addends and stops at a signed 32-bit base.
Three reductions suffice for any 64-bit value. For `la` it checks the
signed high and low displacement window before emitting the two parts.
The adapter unpacks each 23-bit record into an opcode and its operands.
It caches immutable `li` plans and computes slot geometry on first use.

The [fixed templates](../src/holdfast/pseudo.hf) select the opcode, operand
order, literal arguments and register, CSR or expression inputs for
each single-instruction alias. The host decodes each template once
and resolves its arguments in output order. This preserves which
operand a diagnostic names when both reversed branch sources are
invalid. The ordering-set function handles repeated letters and the
bare `fence` default.

The [section planner](../src/holdfast/layout.hf) advances each section cursor,
including byte and exponent alignment, with exact arithmetic. A successful
result encodes the exclusive end, which can reach 2⁶⁴. Seven error codes
preserve the diagnostic order for budgets, alignment and address limits.

## Look up registers and parse operands

The [register planner](../src/holdfast/registers.hf) generates integer,
capability, and vector register names, ABI aliases, named control and
status registers, and special capability registers. Each record stores
the ASCII name above a 12-bit register number. A zero record ends each
bank. Python indexes these records once for constant-time lookup.

The [operand planner](../src/holdfast/operands.hf) maps each kind of source
operand to the slots needed for encoding. It allows an omitted trailing
vector mask, chooses between register lookup and expression evaluation,
checks the two mask spellings, and decides how to emit memory offsets.
Python splits indexed and memory operands, normalizes case, and formats
errors. A missing base register takes priority over a forbidden offset.

## Check fields and encode operands

The [field validator](../src/holdfast/layout.hf) checks the operand width and
alignment and reserves each slice against two maps of occupied bits.
One starts with the fixed instruction bits. The other starts with the
implicit zeroes below the operand alignment. Reserving a field requires
equal widths and a free run in both maps. The host caches only accepted
reservations and requires complete coverage before admitting the row.

The [encoder](../src/holdfast/encoding.hf) checks alignment and signed
or unsigned range, converts negative operands to two's complement, and
inserts disjoint fields. Reversing the source and destination units reads
back fields for guard checks.

The [operand functions](../src/holdfast/expression.hf) subtract the PC before
applying a target guard. Guards compare exact signed values before field
masking. Reverse matching sign-extends a recovered pattern and refuses a
failed read even for an exclusion rule. Both consumer tables need at most
two alternatives per rule. Longer lists use a sorted index and binary
search to select the candidate for HoldFast to compare. Misalignment
takes precedence over the diagnostic for an out-of-range operand.

## Write and check the ELF image

The [ELF policy](../src/holdfast/elf.hf) chooses section and table alignment,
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

## What Python handles

The host still parses tables, classifies Unicode, indexes
guard alternatives, resolves symbols, iterates layout, sorts
segments, compares the loaded bytes, decodes ELF fields and assembles
the packed records and payloads into an image.
Python also supplies package imports, the CLI, build tools and tests.
The pure compiler supports natural numbers and Booleans.
A standalone port also needs host interfaces for text, files and
processes and replacements for both consumers' Python imports.

## Origins and license

The assembler and encoder combine the
[HoldFast tools](https://github.com/symbiogenesis/HoldFast/tree/c010e0bda406c413f9c37d86075900be1d0b8254/tools/toolchain)
with [FreeHold's tools](https://github.com/symbiogenesis/FreeHold/tree/4c5ef5f6b6f593dd32ae2c3f946724e230bdb0ba/tools/vos).
The ELF module combines FreeHold's writer and readers with HoldFast's symbol
visibility support. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE) for the
Apache-2.0 terms and attribution.
