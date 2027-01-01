# SPDX-License-Identifier: Apache-2.0
"""Run the hosted HoldFast client against separately lowered encoder and reader modules."""

import ctypes
import json
import runpy
import subprocess
import sys
import tomllib
from collections.abc import Iterable
from importlib import import_module
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import Any, Never, Protocol

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root / "src"), str(root)]

from scripts import _span_test
from scripts import check_holdfast as hf
from scripts import generate_holdfast as generate

ROOT = generate.SCRIPTS.parent
NATIVE = ROOT / "tests/native"


class LoweredModule(Protocol):
    c_source: str


class CheckedCase(Protocol):
    def lower(self) -> LoweredModule: ...


class Trace:
    def __init__(self) -> None:
        self.events: list[tuple[str, bool]] = []

    def expect(self, label: str, passed: bool) -> None:
        self.events.append((label, passed))


def _execute(client: str, library: str) -> None:
    """Keep native faults and timeouts separate from failed expectations."""
    native = ctypes.CDLL(library)
    hf._bind_spans(native)
    word = ctypes.c_ulong
    data = ctypes.POINTER(ctypes.c_char)
    native.hf_ReadBranch.argtypes = [word]
    native.hf_ReadBranch.restype = word
    native.hf_CheckEscapedByte.argtypes = [data, word, ctypes.c_ubyte]
    native.hf_CheckEscapedByte.restype = ctypes.c_int
    native.hf_CheckTokenByte.argtypes = [data, word, word, ctypes.c_ubyte]
    native.hf_CheckTokenByte.restype = ctypes.c_int

    trace = Trace()
    imports = {"Host": SimpleNamespace(Case=Trace, Any=Any), "ctypes": ctypes}
    runpy.run_path(client, init_globals=imports)["TestSpans"](trace, native)
    sys.stderr.write(json.dumps(trace.events))


_CLIENT = Path(__file__).resolve()
_invalid = generate._invalid


def _single[T](item: T) -> tuple[T]:
    return (item,)


def _one[T](items: Iterable[T]) -> T:
    (item,) = items
    return item


def _runtime(message: str) -> Never:
    raise RuntimeError(message)


def _failed(message: str) -> Never:
    raise AssertionError(message)


def run(root: Path) -> None:
    generate.toolchain(root)
    if sys.platform == "win32":
        env = import_module("toolchain.toolenv")
        command = env.wsl_python_command(
            "from pathlib import Path\n"
            "sys.path[:0] = [sys.argv[1], sys.argv[1] + '/src']\n"
            "from scripts import test_spans\n"
            "test_spans.run(Path.cwd())\n",
            ROOT.relative_to(root, walk_up=True).as_posix(),
        )
        subprocess.run(command, cwd=root, check=True)
        return

    parser = import_module("toolchain.parser")
    cases = import_module("toolchain.package_cases")
    mutations = import_module("toolchain.suite_mutation")
    config = tomllib.loads((NATIVE / "spans.toml").read_text(encoding="utf-8"))
    with TemporaryDirectory() as tmp, parser.cached_build(root) as compiled:
        output = Path(tmp)
        exports = _span_test.Prepare(root, output, compiled)

        def observe(candidate: CheckedCase) -> str | None:
            return _span_test.Observe(output, candidate, exports, config["expected_trace"])

        # HoldFast replays both proofs and requires a passing baseline before mutation.
        bounded = cases.CheckedCase.from_source(compiled, (hf.HOLDFAST / "bounded.hf").read_bytes())
        spec = mutations.parse(config["mutation"])
        report = mutations.run(spec, root, compiled, bounded, observe)
        _span_test.CheckMutation(report)


if __name__ == "__main__":
    _execute(*sys.argv[1:])
