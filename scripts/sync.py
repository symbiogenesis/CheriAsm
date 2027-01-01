# SPDX-License-Identifier: Apache-2.0
"""Pin a reviewed CheriAsm commit, optionally exporting the package for offline use."""

import argparse
import hashlib
import json
import operator
import subprocess
import sys
from pathlib import Path
from shutil import which
from tempfile import NamedTemporaryFile

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root / "src"), str(root)]

from cheriasm import pin
from scripts import _sync

type Snapshot = dict[str, object]
_exists = Path.exists
_contains = operator.contains
_sha256 = hashlib.sha256
_dumps = json.dumps
_invalid = pin._invalid

ROOT = Path(__file__).resolve().parents[1]


def git(*args: str) -> bytes:
    executable = which("git")
    if executable is None:
        raise FileNotFoundError("Git is required to export or check CheriAsm snapshots")
    return subprocess.check_output([executable, "--no-replace-objects", *args], cwd=ROOT)


def _replace(path: Path, data: bytes) -> None:
    with NamedTemporaryFile(dir=path.parent, delete_on_close=False) as output:
        output.write(data)
        output.close()
        Path(output.name).replace(path)


def sync(tools: Path, revision: str, *, check: bool = False, pin_only: bool = False) -> None:
    _sync.Sync(tools, revision, check, pin_only)


class _Args(argparse.Namespace):
    tools: Path
    revision: str
    check: bool
    pin_only: bool


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("tools", type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--check", action="store_true", help="compare without writing")
    parser.add_argument(
        "--pin-only", action="store_true", help="write or check only cheriasm-pin.json"
    )
    args = parser.parse_args(namespace=_Args())
    try:
        sync(args.tools.resolve(), args.revision, check=args.check, pin_only=args.pin_only)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
