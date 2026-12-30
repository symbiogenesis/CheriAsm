# SPDX-License-Identifier: Apache-2.0
"""Assemble a fixed-address ELF with a trusted HoldFast checkout's operand encoder."""

import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root / "src"), str(root)]

from cheriasm import dialect
from cheriasm.__main__ import AssemblyArgs, assemble, assembly_parser
from scripts.check_holdfast import with_holdfast, with_native


class _Args(AssemblyArgs):
    holdfast_root: Path
    native: bool
    prove: bool


def main(argv: Sequence[str] | None = None) -> None:
    parser = assembly_parser(__doc__)
    parser.add_argument(
        "--holdfast-root", required=True, type=Path, help="trusted HoldFast checkout"
    )
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--native", action="store_true", help="use the compiled u64 encoder")
    modes.add_argument(
        "--prove", action="store_true", help="check the pure encoder with Rocq first"
    )
    args = parser.parse_args(argv, namespace=_Args())
    if args.prove and sys.platform == "win32":
        parser.error("run --prove in WSL with HoldFast's Linux toolchain")

    def select(isa: dialect.Dialect) -> dialect.Dialect:
        if args.native:
            return with_native(isa, args.holdfast_root)
        return with_holdfast(isa, args.holdfast_root, prove=args.prove)

    try:
        assemble(args, select=select)
    except (
        OSError,
        RuntimeError,
        ValueError,
        dialect.AsmError,
        subprocess.SubprocessError,
    ) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
