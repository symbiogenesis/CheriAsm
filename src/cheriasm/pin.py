# SPDX-License-Identifier: Apache-2.0
"""Verify an offline package against a reviewed Git revision and file inventory."""

import hashlib
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Never

from . import _json, _pin

_load = _json.load

REPOSITORY = "https://github.com/symbiogenesis/CheriAsm"
REVISION = re.compile(r"[0-9a-f]{40}")
PACKAGE_FILE = re.compile(r"[a-z_][a-z_0-9]*\.py|py\.typed")
REQUIRED_MODULES = frozenset({"__init__.py", "asm.py", "dialect.py", "image.py", "pin.py"})


type _Expected = Mapping[str, object]
type _Paths = tuple[Path, ...]


def _invalid(message: str) -> Never:
    raise ValueError(message)


def _digest(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def _snapshot_paths(
    tools: Path, *, redirect_error: str = "CheriAsm source paths must not redirect"
) -> tuple[Path, Path]:
    """Locate the package and pin without following redirects, even before export."""
    return _pin.SnapshotPaths(tools, redirect_error)


def verify(tools: Path, *, expected: Mapping[str, object] | None = None) -> str:
    """Verify the package and optionally its pin against a Git snapshot, returning its revision."""
    revision, _ = _pin.Verify(tools, expected)
    return revision


def verified_paths(tools: Path) -> tuple[Path, ...]:
    """Verify the offline snapshot and return its pin followed by package files in name order."""
    _, paths = _pin.Verify(tools, None)
    return paths
