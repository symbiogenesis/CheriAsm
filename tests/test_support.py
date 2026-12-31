# SPDX-License-Identifier: Apache-2.0
"""Fixtures shared by the assembler and its development commands."""

import json
import unittest
from collections.abc import Callable
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from typing import ClassVar, override

from cheriasm import dialect

ROOT = Path(__file__).resolve().parents[1]
TABLE = ROOT / "examples" / "dialect-table.json"


class ExampleDialectTestCase(unittest.TestCase):
    """Load the example once per class. Tests that alter rows build their own table."""

    isa: ClassVar[dialect.Dialect]

    @classmethod
    @override
    def setUpClass(cls) -> None:
        cls.isa = dialect.load(TABLE)


def load_single_row(path: Path, name: str, row: dict[str, object]) -> dialect.Dialect:
    table = {"header": {"version": 1, "admitted": 1}, "rows": {name: row}}
    path.write_text(json.dumps(table), encoding="utf-8")
    return dialect.load(path)


def check_invalid_requests(
    case: unittest.TestCase,
    command: Callable[[list[str]], None],
    directory: Path,
    *options: str,
    extra: tuple[tuple[list[str], str], ...] = (),
) -> None:
    """Reject malformed requests without creating or overwriting files."""
    source, table, output = directory / "input.s", directory / "table.json", directory / "out.elf"
    source.write_bytes(b"ret")
    contents = TABLE.read_bytes()
    table.write_bytes(contents)
    args = [str(source), "--table", str(table), *options]
    for existing in (False, True):
        if existing:
            output.write_bytes(b"keep")
        for target, flags, reason in (
            (source, [], "output must differ"),
            (table, [], "output must differ"),
            (output, ["--section-limit", "0"], "must be positive"),
            (output, ["--sec", "16"], "unrecognized arguments"),
            *((output, flags, reason) for flags, reason in extra),
        ):
            with case.subTest(target=target, flags=flags, existing=existing):
                errors = StringIO()
                with redirect_stderr(errors), case.assertRaises(SystemExit) as failure:
                    command([*args, "-o", str(target), *flags])
                case.assertEqual(failure.exception.code, 2)
                case.assertIn(reason, errors.getvalue())
                case.assertEqual(source.read_bytes(), b"ret")
                case.assertEqual(table.read_bytes(), contents)
                if existing:
                    case.assertEqual(output.read_bytes(), b"keep")
                else:
                    case.assertFalse(output.exists())
