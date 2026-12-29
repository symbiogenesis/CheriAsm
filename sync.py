# SPDX-License-Identifier: Apache-2.0
"""Export or compare the Python package at a reviewed CheriAsm commit."""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path
from tempfile import NamedTemporaryFile

from cheriasm.pin import REPOSITORY, verify


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", "--no-replace-objects", *args],
                                   cwd=Path(__file__).resolve().parent)


def _replace(path: Path, data: bytes) -> None:
    with NamedTemporaryFile(dir=path.parent, delete_on_close=False) as output:
        output.write(data)
        output.close()
        Path(output.name).replace(path)


def sync(tools: Path, revision: str, *, check: bool = False) -> None:
    if not re.fullmatch(r"[0-9a-f]{40}", revision) or git("cat-file", "-t", revision).strip() != b"commit":
        raise ValueError("supply a full Git commit ID")
    package = tools / "cheriasm"
    manifest = tools / "cheriasm-pin.json"
    if not tools.is_dir() or any(p.is_symlink() or p.is_junction() for p in (package, manifest)):
        raise ValueError("expected a tools directory and plain package and pin paths")
    # Older revisions kept the package at the repository root.
    source = "src/cheriasm"
    if not git("ls-tree", "--name-only", revision, "--", source):
        source = "cheriasm"
    blobs: dict[str, bytes] = {}
    for entry in git("ls-tree", "-z", f"{revision}:{source}").decode().split("\0")[:-1]:
        info, name = entry.split("\t", 1)
        if not info.startswith("100644 blob ") or not re.fullmatch(r"[a-z_][a-z_0-9]*\.py", name):
            raise ValueError(f"unexpected package entry: {name}")
        blobs[name] = git("cat-file", "blob", f"{revision}:{source}/{name}")
    if not {"__init__.py", "asm.py", "dialect.py", "image.py", "pin.py"} <= blobs.keys():
        raise ValueError("incomplete package")
    pin = {"repository": REPOSITORY, "revision": revision,
           "files": {k: hashlib.sha256(v).hexdigest() for k, v in blobs.items()}}
    if check:
        if verify(tools) != revision or json.loads(manifest.read_text(encoding="utf-8")) != pin:
            raise ValueError("snapshot does not match the selected Git blobs")
        return
    if manifest.exists():
        verify(tools)
    elif package.exists() and any(package.iterdir()):
        raise ValueError("refusing to overwrite an unmanaged package")
    package.mkdir(exist_ok=True)
    for path in package.iterdir():
        if path.name not in {*blobs, "__pycache__"}:
            raise ValueError(f"review obsolete module before updating: {path}")
    for name, data in blobs.items():
        _replace(package / name, data)
    _replace(manifest, (json.dumps(pin, indent=2) + "\n").encode())
    verify(tools)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tools", type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    sync(args.tools.resolve(), args.revision, check=args.check)
