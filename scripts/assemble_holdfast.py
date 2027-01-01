# SPDX-License-Identifier: Apache-2.0
"""Assemble a fixed-address ELF with a trusted HoldFast checkout's operand encoder."""

import sys
from collections.abc import Sequence
from pathlib import Path

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root / "src"), str(root)]

from cheriasm import dialect
from cheriasm.__main__ import AssemblyArgs, assemble, assembly_parser
from scripts import _comparison
from scripts.check_holdfast import COMMAND_ERRORS, check_proof_support, with_holdfast, with_native
from scripts.generate_holdfast import add_holdfast_root


class _Args(AssemblyArgs):
    holdfast_root: Path
    native: bool
    prove: bool


def main(argv: Sequence[str] | None = None) -> None:
    parser = assembly_parser(__doc__)
    add_holdfast_root(parser)
    _comparison.AddModes(parser)
    args = parser.parse_args(argv, namespace=_Args())
    check_proof_support(parser, prove=args.prove)

    def select(isa: dialect.Dialect) -> dialect.Dialect:
        if args.native:
            return with_native(isa, args.holdfast_root)
        return with_holdfast(isa, args.holdfast_root, prove=args.prove)

    try:
        assemble(args, select=select)
    except COMMAND_ERRORS as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
