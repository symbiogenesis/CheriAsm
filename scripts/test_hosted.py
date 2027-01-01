# SPDX-License-Identifier: Apache-2.0
"""Run the hosted cases, optionally checking generated bindings and the native suite."""

import argparse
import hashlib
import json
import operator
import re
import struct
import subprocess
import sys
import tomllib
from collections.abc import Callable
from contextlib import ExitStack, redirect_stderr
from dataclasses import replace
from functools import cached_property
from importlib.machinery import SourceFileLoader
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import ModuleType, SimpleNamespace
from typing import Any, Never
from unittest.mock import Mock, PropertyMock, patch

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root / "src"), str(root)]

from cheriasm import __main__ as cli
from cheriasm import _encoding as encoding
from cheriasm import asm, dialect, image, pin
from scripts import assemble_holdfast, sync, test_spans
from scripts import check_holdfast as hf
from scripts import generate_holdfast as generate
from scripts import qualify_holdfast as qualification

ROOT = generate.SCRIPTS.parent
TABLE = ROOT / "examples/dialect-table.json"
SUITES = ROOT / "tests/hosted"


class Skip(Exception):
    """A case requires a Git checkout."""


class Case:
    """Give each hosted function its own scratch directory and cleanup stack."""

    def __init__(self, stack: ExitStack) -> None:
        self.enter = stack.enter_context
        self.cleanup = stack.callback
        self.root = Path(self.enter(TemporaryDirectory()))

    @cached_property
    def isa(self) -> dialect.Dialect:
        return dialect.load(TABLE)

    @staticmethod
    def skip(reason: str) -> Never:
        raise Skip(reason)

    @staticmethod
    def check(condition: bool, message: str = "condition failed") -> None:
        if not condition:
            raise AssertionError(message)

    @staticmethod
    def equal(actual: object, expected: object, message: str = "") -> None:
        if actual != expected:
            raise AssertionError(f"{actual!r} != {expected!r} {message}".rstrip())

    @staticmethod
    def raises(
        error: type[BaseException] | tuple[type[BaseException], ...],
        pattern: str,
        function: Callable[..., object],
        args: tuple[object, ...] = (),
        kwargs: dict[str, object] | None = None,
    ) -> BaseException:
        try:
            function(*args, **(kwargs or {}))
        except error as exc:
            if not re.search(pattern, str(exc)):
                raise AssertionError(f"{pattern!r} did not match {exc!r}") from exc
            return exc
        raise AssertionError(f"{function} did not raise {error}")


def _packed(function: Callable[[tuple[object, ...]], object]) -> Callable[..., object]:
    return lambda *args: function(args)


# Operations without a spelling in the hosted surface language.
HOST = SimpleNamespace(
    Case=Case,
    Any=Any,
    ROOT=ROOT,
    TABLE=TABLE,
    Path=Path,
    ValueError=ValueError,
    RuntimeError=RuntimeError,
    SystemExit=SystemExit,
    Mock=Mock,
    PropertyMock=PropertyMock,
    patch=patch,
    replace=replace,
    ExitStack=ExitStack,
    StringIO=StringIO,
    redirect_stderr=redirect_stderr,
    packed=_packed,
    slice=slice,
    shl=operator.lshift,
    shr=operator.rshift,
    contains=operator.contains,
    is_=operator.is_,
    getattr=getattr,
    single=lambda value: (value,),
    merge=operator.or_,
)
IMPORTS = {
    "Host": HOST,
    "asm": asm,
    "dialect": dialect,
    "image": image,
    "encoding": encoding,
    "cli": cli,
    "pin": pin,
    "hf": hf,
    "assemble_holdfast": assemble_holdfast,
    "generate": generate,
    "qualification": qualification,
    "sync": sync,
    "sys": sys,
    "json": json,
    "tomllib": tomllib,
    "re": re,
    "hashlib": hashlib,
    "subprocess": subprocess,
    "binary": struct,
}


def _load(path: Path, root: Path, output: Path, support: ModuleType | None) -> ModuleType:
    # Keep the emitted code available to tracebacks only for the duration of the run.
    try:
        source = generate.emit_hosted(root, path.read_bytes())
    except (ValueError, subprocess.CalledProcessError) as error:
        error.add_note(f"While compiling {path}")
        raise
    target = output / f"{path.stem}.py"
    target.write_text(source, encoding="utf-8")
    module = ModuleType(path.stem)
    vars(module).update(IMPORTS, support=support)
    SourceFileLoader(path.stem, str(target)).exec_module(module)
    return module


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    generate.add_holdfast_root(parser)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--suite", action="append", help="only run this module (repeatable)")
    selection.add_argument(
        "--all", action="store_true", help="also check regeneration and all native cases"
    )
    args = parser.parse_args()
    root = args.holdfast_root.resolve()
    hf._checked_revision(root, (ROOT / "scripts/holdfast-revision").read_bytes())
    if args.all:
        generate.check_checkout(root)
    modules = {p.stem: p for p in sorted(SUITES.glob("*.hf"))}
    helpers = modules.pop("support", None)
    selected = args.suite or list(modules)
    if args.all:
        selected.append("spans")
    available = {*modules, "spans"}
    if not selected or set(selected) - available:
        parser.error(f"available suites are {sorted(available)}")
    passed = skipped = 0
    with TemporaryDirectory() as folder:
        output = Path(folder)
        support = _load(helpers, root, output, None) if helpers and selected != ["spans"] else None
        for name in selected:
            if name == "spans":
                sys.stdout.flush()
                test_spans.run(root)
                passed += 1
                continue
            module = _load(modules[name], root, output, support)
            tests = [fn for key, fn in vars(module).items() if key.startswith("Test")]
            if not tests:
                raise ValueError(f"no hosted tests in {name}")
            for test in tests:
                try:
                    with ExitStack() as stack:
                        if test(Case(stack)) is not None:
                            raise AssertionError("hosted cases must return Unit")
                except Skip as exc:
                    skipped += 1
                    sys.stdout.write(f"SKIP {name}.{test.__name__} {exc}\n")
                except Exception as error:
                    error.add_note(f"Hosted case {name}.{test.__name__}")
                    raise
                else:
                    passed += 1
            sys.stdout.write(f"{name} ran {len(tests)} cases\n")
    sys.stdout.write(f"{passed} passed, {skipped} skipped\n")
    if args.all:
        # tools/run.py forwards Windows arguments unchanged to WSL from the HoldFast root.
        manifest = (ROOT / "holdfast.tests.toml").relative_to(root, walk_up=True).as_posix()
        sys.stdout.flush()
        subprocess.run(
            [sys.executable, "-B", "tools/run.py", "holdfast", "test", manifest, "--all"],
            cwd=root,
            check=True,
        )


if __name__ == "__main__":
    main()
