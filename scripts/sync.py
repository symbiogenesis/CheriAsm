# SPDX-License-Identifier: Apache-2.0
"""Pin a reviewed CheriAsm commit, optionally exporting the package for offline use."""

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from shutil import which
from tempfile import NamedTemporaryFile

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cheriasm import pin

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


def _check_pin(manifest: Path, encoded: bytes) -> None:
    if manifest.read_bytes() != encoded:
        raise ValueError("pin does not match the selected Git blobs")


def sync(tools: Path, revision: str, *, check: bool = False, pin_only: bool = False) -> None:
    if not pin.REVISION.fullmatch(revision) or git("cat-file", "-t", revision).strip() != b"commit":
        raise ValueError("supply a full Git commit ID")
    path_error = "expected a tools directory and plain package and pin paths"
    if not tools.is_dir():
        raise ValueError(path_error)
    package, manifest = pin._snapshot_paths(tools, redirect_error=path_error)
    # Older revisions kept the package at the repository root.
    source = "src/cheriasm"
    if not git("ls-tree", "--name-only", revision, "--", source):
        source = "cheriasm"
    blobs: dict[str, bytes] = {}
    for entry in git("ls-tree", "-z", f"{revision}:{source}").decode().split("\0")[:-1]:
        info, name = entry.split("\t", 1)
        if not info.startswith("100644 blob ") or not pin.PACKAGE_FILE.fullmatch(name):
            raise ValueError(f"unexpected package entry: {name}")
        blobs[name] = git("cat-file", "blob", f"{revision}:{source}/{name}")
    if not pin.REQUIRED_MODULES.issubset(blobs):
        raise ValueError("incomplete package")
    snapshot = {
        "repository": pin.REPOSITORY,
        "revision": revision,
        "files": {k: hashlib.sha256(v).hexdigest() for k, v in blobs.items()},
    }
    encoded = (json.dumps(snapshot, indent=2) + "\n").encode()
    if pin_only:
        if check:
            _check_pin(manifest, encoded)
        else:
            _replace(manifest, encoded)
        return
    if check:
        pin.verify(tools, expected=snapshot)
        return
    if manifest.exists():
        if package.exists():
            pin.verify(tools)
        else:
            _check_pin(manifest, encoded)
    elif package.exists() and any(package.iterdir()):
        raise ValueError("refusing to overwrite an unmanaged package")
    package.mkdir(exist_ok=True)
    for path in package.iterdir():
        if path.name != "__pycache__" and path.name not in blobs:
            raise ValueError(f"review obsolete module before updating: {path}")
    for name, data in blobs.items():
        _replace(package / name, data)
    _replace(manifest, encoded)
    pin.verify(tools, expected=snapshot)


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
