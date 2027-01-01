# SPDX-License-Identifier: Apache-2.0
"""Assemble one CHERI-RISC-V source unit into a fixed-address ELF64 image."""

import argparse
from collections.abc import Callable, Sequence
from pathlib import Path

lazy from .asm import _command
lazy from .dialect import AsmError, Dialect

DEFAULT_SECTION_LIMIT = 16 * 1024 * 1024


class AssemblyArgs(argparse.Namespace):
    source: Path
    table: Path
    output: Path
    section_limit: int


def assembly_parser(description: str | None) -> argparse.ArgumentParser:
    """Share the source, table, output and resource options across assembly commands."""
    parser = argparse.ArgumentParser(description=description, allow_abbrev=False)
    parser.add_argument("source", type=Path, help="UTF-8 assembly file")
    parser.add_argument(
        "--table", type=Path, required=True, help="generated dialect table (version 1)"
    )
    parser.add_argument("-o", "--output", type=Path, required=True, help="output ELF file")
    parser.add_argument(
        "--section-limit",
        type=int,
        default=DEFAULT_SECTION_LIMIT,
        help="maximum bytes per section (default %(default)s)",
    )
    return parser


def assemble(args: AssemblyArgs, *, select: Callable[[Dialect], Dialect] | None = None) -> None:
    """Check the request before choosing an encoder for its validated dialect table."""
    _command(args.source, args.table, args.output, args.section_limit, select)


def main(argv: Sequence[str] | None = None) -> None:
    """Parse one assembly request and report invalid inputs as command-line errors."""
    parser = assembly_parser(__doc__)
    args = parser.parse_args(argv, namespace=AssemblyArgs())
    try:
        assemble(args)
    except (OSError, ValueError, AsmError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
