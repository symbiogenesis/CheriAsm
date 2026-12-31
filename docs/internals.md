# How CheriAsm assembles a file

Three hosted HoldFast modules drive assembly. [asm.hf](../src/holdfast/asm.hf)
parses lines, resolves symbols and emits sections. It uses
[dialect.hf](../src/holdfast/dialect.hf) to encode instructions.
[image.hf](../src/holdfast/image.hf) writes and reads ELF images.
All three call pure HoldFast functions for individual decisions. The CLI,
wheel and pinned packages run the same
[generated Python bindings](holdfast.md#which-source-to-edit).

## Read the source

The [source scanner](../src/holdfast/scanner.hf) handles quote escapes, nested
parentheses, operand delimiters and both comment forms. The hosted parser
skips ordinary runs in one transition and uses built-in splits for simple
lines. The pure scanner classifies punctuation, checks string
boundaries and validates each escape. Strings and characters share an
escape mapping. An unknown escape drops the backslash and keeps the next
character. The host caches individual decoded escapes without retaining
the source string.

The [directive planner](../src/holdfast/directives.hf) checks operand counts,
selects diagnostics and returns the section, symbol or payload action.
It supplies the spellings and the number of names to check against the
lexer alphabet. Each numeric data action carries its byte width.

## Evaluate expressions

The [expression lexer](../src/holdfast/lexer.hf) defines a transition table
and accepting states for numbers, names, character literals, operators
and whitespace. In `asm.hf`, `LexCodes` assigns one byte to each source
character, grouping non-ASCII characters as decimal, whitespace or other.
`Lex` follows the transitions and saves the last accepting position.
For example, `0x` without a hex digit starts with the decimal token `0`.
The [bounded lexer](../src/holdfast/bounded.hf) marks the longest accepted
prefix directly in a scratch buffer. Both paths preserve the original
spelling and offending suffix. Labels and register operands use the same
ASCII name alphabet.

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
Single leaves need no stacks. For other expressions, `Expression` in
`asm.hf` maintains stacks of operators and values, calling the host for
bitwise operations and shifts. HoldFast tracks nesting cost in each
operator frame against the interpreter recursion limit.
Each pending operator costs one level, each parenthesis pair costs two,
and the outer level costs one.

## Plan instructions and place sections

The [immediate planner](../src/holdfast/immediate.hf) chooses the instruction
sequence. For `li` it rounds signed low fields, folds trailing zeroes
into each shift, skips zero addends and stops at a signed 32-bit base.
Three reductions suffice for any 64-bit value. For `la` it checks the
signed high and low displacement window before emitting the two parts.
During provisional layout, a target outside that window gets a zero
displacement so the planner can reserve both instructions. The strict
pass rejects any remaining overflow. The planner specifies the opcode
and register inputs for each 23-bit record.
Python caches immutable `li` plans and the field geometry that `dialect.hf`
computes on first use.

The [fixed templates](../src/holdfast/pseudo.hf) select the opcode, operand
order, literal arguments and register, CSR or expression inputs for
each single-instruction alias. HoldFast counts uses of each source
operand and rejects gaps and duplicates. The assembler decodes each
template once and resolves its arguments in output order. This determines
which operand a diagnostic names when both reversed branch sources are
invalid. The ordering-set functions handle repeated letters, the bare
`fence` default and the switch to expression evaluation.

The [assembly rules](../src/holdfast/assembly.hf) protect imported names,
reject duplicate labels and select the assignment visible at a use site.
An assignment can refer to an earlier value of the same name. Without a
preceding assignment, the first definition supplies the forward reference.
The assembler indexes assignments by line, orders them by dependency
and reports cycles. HoldFast selects the source of a value and allows
a missing symbol to stand for zero only during provisional layout.

The [section planner](../src/holdfast/layout.hf) advances each section cursor,
including byte and exponent alignment, with exact arithmetic. A successful
result encodes the exclusive end, which can reach 2⁶⁴. Seven error codes
preserve the diagnostic order for budgets, alignment and address limits.
After each provisional pass, HoldFast checks whether both labels and
assignment addresses have stabilized. An eighth unsettled pass fails.
During emission it counts whole instructions for executable padding and
truncates signed data to the directive's width.

## Look up registers and parse operands

The [register planner](../src/holdfast/registers.hf) generates integer,
capability, and vector register names, ABI aliases, named control and
status registers, and special capability registers. It also provides
the canonical ABI name for each integer register. Each record stores
the ASCII name above a 12-bit register number. A zero record ends each
bank. `Bank` in `dialect.hf` indexes these records once for constant-time
lookup.

The [operand planner](../src/holdfast/operands.hf) maps each kind of source
operand to the slots needed for encoding. It allows an omitted trailing
vector mask, chooses between register lookup and expression evaluation,
checks the two mask spellings, and decides how to emit memory offsets.
The hosted assembler uses Python regular expressions to split indexed
and memory operands. It normalizes case and reports a missing base
register before a forbidden offset.

## Check fields and encode operands

The [table and field validator](../src/holdfast/layout.hf) checks the version,
row count and reserved `fence` name. It supplies the authored fence fields
and checks fixed patterns, slot names and guard declarations. After
checking operand width and alignment, it reserves each slice against
two maps of occupied bits.
One starts with the fixed instruction bits. The other starts with the
implicit zeroes below the operand alignment. Reserving a field requires
equal widths and a free run in both maps. Python caches successful slot
and slice checks across rows. `Validate` in `dialect.hf` requires complete
coverage before admitting the row.

The [encoder](../src/holdfast/encoding.hf) checks alignment and signed
or unsigned range, converts negative operands to two's complement, and
inserts disjoint fields. Reversing the source and destination units reads
back fields for guard checks.

The [operand functions](../src/holdfast/expression.hf) subtract the PC before
applying a target guard. Guards compare exact signed values before field
masking. Reverse matching sign-extends a recovered pattern and refuses a
failed read even for an exclusion rule. Both consumer tables need at most
two alternatives per rule. For longer lists, `Permits` in `dialect.hf`
uses binary search to select a candidate for the pure comparison.
Misalignment takes precedence over the diagnostic for an out-of-range operand.

## Write and check the ELF image

The [hosted writer](../src/holdfast/image.hf) retains nonempty sections
and those named by symbols. It places local symbols before globals, sorts
each group by name and uses byte offsets into UTF-8 string tables.
The [ELF policy](../src/holdfast/elf.hf) chooses section and table alignment,
checks table and load extents and enforces the fixed-image permission
rules. The writer shares each placement between both headers. HoldFast
packs the ELF file header, program headers, section headers and symbol
entries as little-endian records. Each step prepends a 64-bit word.
HoldFast checks index bounds, selects symbol binding and decodes the
fields in the 64-bit words supplied by Python. It validates the extent
and alignment of an instruction lookup within the selected region.
The hosted reader sorts physical loads and checks for overlaps before
copying segment bytes. For a named read-only section, it ignores disjoint
loads and rejects duplicate or incomplete coverage. The single covering
read-only load yields the byte offset to compare. Extent ends are exact
natural numbers, so the last byte of the 64-bit address space is usable.

## What Python handles

The Python modules [asm](../src/cheriasm/asm.py),
[dialect](../src/cheriasm/dialect.py) and [image](../src/cheriasm/image.py)
expose the public API and supply records, exceptions, caches, JSON input,
regular expressions, byte operations and file access.
Python also runs the CLI, generator, qualification tools and tests.

The hosted functions use Python types, collections and execution semantics.
The [development guide](holdfast.md#which-source-to-edit) explains how
their syntax and generated types are checked. The
[proofs](qualification.md#checks-and-limits) cover selected pure functions
operating on natural numbers and Booleans.

## Origins and license

The assembler and encoder combine the
[HoldFast tools](https://github.com/symbiogenesis/HoldFast/tree/c010e0bda406c413f9c37d86075900be1d0b8254/tools/toolchain)
with [FreeHold's tools](https://github.com/symbiogenesis/FreeHold/tree/4c5ef5f6b6f593dd32ae2c3f946724e230bdb0ba/tools/vos).
The ELF module combines FreeHold's writer and readers with HoldFast's symbol
visibility support. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE) for the
Apache-2.0 terms and attribution.
