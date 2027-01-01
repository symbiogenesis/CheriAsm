# SPDX-License-Identifier: Apache-2.0
"""Run the hosted HoldFast client against separately lowered encoder and reader modules."""

import ctypes
import json
import runpy
import subprocess
import sys
import tomllib
from importlib import import_module
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import Any, Protocol

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root / "src"), str(root)]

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


def _observe(client: Path, encoder: Path, reader: Path, expected: list[str]) -> str | None:
    results: list[list[str]] = []
    library = client.with_suffix(".so")
    flags = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared"]
    cc = hf._native_compiler()
    for opt in ("-O0", "-O2"):
        subprocess.run(
            [cc, *flags, opt, encoder, reader, "-o", library],
            check=True,
            timeout=60,
        )
        run = subprocess.run(
            [sys.executable, "-B", __file__, client, library],
            capture_output=True,
            timeout=10,
            check=False,
        )
        if run.returncode:
            raise RuntimeError(
                f"span client failed at {opt} ({run.returncode}): {run.stderr.decode()}"
            )
        events = json.loads(run.stderr)
        if run.stdout or [name for name, _ in events] != expected:
            raise ValueError(f"unexpected span output at {opt}: {run.stdout!r}, {events!r}")
        results.append([name for name, passed in events if not passed])
    if results[0] != results[1]:
        raise ValueError(f"span failures differ between -O0 and -O2: {results}")
    return ", ".join(results[0]) or None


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
    hosted = import_module("toolchain.hosted")
    cases = import_module("toolchain.package_cases")
    ledger = import_module("toolchain.solver_ledger")
    mutations = import_module("toolchain.suite_mutation")
    config = tomllib.loads((NATIVE / "spans.toml").read_text(encoding="utf-8"))
    with TemporaryDirectory() as tmp, parser.cached_build(root) as compiled:
        client = Path(tmp) / "spans.py"
        client.write_text(
            generate.emit_hosted(root, (NATIVE / "spans.hf").read_bytes()), encoding="utf-8"
        )
        reader = Path(tmp) / "branch.c"
        branch = cases.CheckedCase.from_source(compiled, (NATIVE / "branch.hf").read_bytes())
        (checked,) = branch.outputs.values()
        if ledger.ledger(checked.gallina):
            raise ValueError("branch reader has unresolved solver obligations")
        reader.write_text(
            branch.lower().c_source
            + hosted.span_export("ReadBranch", ("u64",), spans=0, result="u64"),
            encoding="utf-8",
        )
        exports = (
            hf._span_exports()
            + hosted.span_export("CheckEscapedByte", ("u8",), writable=True, result="bool")
            + hosted.span_export("CheckTokenByte", ("u8",), writable=True, spans=2, result="bool")
        )

        def observe(candidate: CheckedCase) -> str | None:
            encoder = Path(tmp) / "bounded.c"
            encoder.write_text(candidate.lower().c_source + exports, encoding="utf-8")
            return _observe(client, encoder, reader, config["expected_trace"])

        # HoldFast replays the original and changed proofs and requires a passing baseline.
        bounded = cases.CheckedCase.from_source(compiled, (hf.HOLDFAST / "bounded.hf").read_bytes())
        spec = mutations.parse(config["mutation"])
        report = mutations.run(spec, root, compiled, bounded, observe)
        (mutant,) = report["mutants"]
        if (
            not report["passed"]
            or mutant.get("detection") != "runtime"
            or mutant["detail"] != "unaligned"
        ):
            raise AssertionError(
                f"misaligned-displacement: {report['detail']} ({mutant['detail']})"
            )
        sys.stdout.write("native-spans passed at -O0 and -O2, detected misaligned-displacement\n")


if __name__ == "__main__":
    _execute(*sys.argv[1:])
