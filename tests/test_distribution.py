# SPDX-License-Identifier: Apache-2.0
"""Table selection, CLI and offline snapshot checks."""

import hashlib
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import override

from cheriasm import asm, dialect, image, pin
from cheriasm.__main__ import main
from scripts import sync

ROOT = Path(__file__).resolve().parents[1]
TABLE = ROOT / "examples" / "dialect-table.json"


class DistributionTests(unittest.TestCase):
    @override
    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)

    def test_dialects_are_independent(self) -> None:
        raw = json.loads(TABLE.read_bytes())
        small = {"header": {"version": 1, "admitted": 1}, "rows": {"add": raw["rows"]["add"]}}
        path = self.directory / "small.json"
        path.write_text(json.dumps(small), encoding="utf-8")
        first = dialect.load(TABLE)
        second = dialect.load(path)
        self.assertEqual(set(second.table), {"add", "fence"})
        self.assertEqual(len(first.table), 934)
        with self.assertRaisesRegex(dialect.AsmError, "no instruction"):
            asm.Assembler("ret", isa=second).assemble()
        self.assertEqual(asm.Assembler("ret", isa=first).assemble()[0][0].data, b"\x67\x80\x00\x00")

    def test_bad_tables(self) -> None:
        path = self.directory / "bad.json"
        row = json.loads(TABLE.read_bytes())["rows"]["add"]
        for field, value in (
            ("word", 1 << 32),
            ("mask", 0),
            ("mask", 0xFFFFFFFF),
            ("signature", ["reg"]),
            ("requires", [["ne", "missing", [0]]]),
            ("requires", [["unknown", "rd", [0]]]),
            ("slots", [dict(row["slots"][0], align=3), *row["slots"][1:]]),
        ):
            with self.subTest(field=field, value=value):
                raw = {
                    "header": {"version": 1, "admitted": 1},
                    "rows": {"add": {**row, field: value}},
                }
                path.write_text(json.dumps(raw), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "invalid instruction add"):
                    dialect.load(path)
        for invalid in (
            '{"header":{"version":1,"version":2}}',
            '{"header":{"version":2},"rows":{}}',
            '{"header":{"version":1,"admitted":1},"rows":{"fence":{}}}',
            '{"header":{"version":1,"admitted":1},"rows":{}}',
        ):
            path.write_text(invalid, encoding="utf-8")
            with self.assertRaises(ValueError):
                dialect.load(path)

    def test_source_exports_and_quoted_comments(self) -> None:
        unit = asm.Assembler(
            '.globl a, b # c\n.global\td // e\n.data\na: .asciz "a,#//b" # c',
            isa=dialect.load(TABLE),
        )
        self.assertEqual(unit.global_symbols, {"a", "b", "d"})
        self.assertEqual(unit.assemble()[0][1].data, b"a,#//b\0")

    def test_cli_writes_only_on_success(self) -> None:
        output = self.directory / "test.elf"
        command = [
            sys.executable,
            "-B",
            "-m",
            "cheriasm",
            "examples/copy.s",
            "--table",
            str(TABLE),
            "-o",
            str(output),
        ]
        subprocess.run(command, cwd=ROOT, check=True)
        contents = output.read_bytes()
        loads = image.read_fixed_loads(contents)
        self.assertEqual(loads.segments[1].data, b"CheriAsm\0")
        failed = subprocess.run(
            [*command, "--section-limit", "4"],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(failed.returncode, 2)
        self.assertIn("bounded section size", failed.stderr)
        self.assertEqual(output.read_bytes(), contents)

    def test_cli_rejects_ambiguous_options_and_protects_inputs(self) -> None:
        source = self.directory / "input.s"
        table = self.directory / "table.json"
        output = self.directory / "output.elf"
        source.write_bytes(b"ret")
        table.write_bytes(TABLE.read_bytes())
        command = [str(source), "--table", str(table)]
        for args, reason in (
            (["-o", str(source)], "output must differ"),
            (["-o", str(table)], "output must differ"),
            (["-o", str(output), "--section-limit", "0"], "must be positive"),
            (["-o", str(output), "--sec", "16"], "unrecognized arguments"),
        ):
            with self.subTest(args=args):
                errors = StringIO()
                with redirect_stderr(errors), self.assertRaises(SystemExit) as failure:
                    main([*command, *args])
                self.assertEqual(failure.exception.code, 2)
                self.assertIn(reason, errors.getvalue())
        self.assertEqual(source.read_bytes(), b"ret")
        self.assertEqual(table.read_bytes(), TABLE.read_bytes())
        self.assertFalse(output.exists())

    def test_sync_cli_rejects_short_revision_before_writing(self) -> None:
        failed = subprocess.run(
            [sys.executable, "scripts/sync.py", str(self.directory), "--revision", "abc1234"],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(failed.returncode, 2)
        self.assertIn("full Git commit ID", failed.stderr)
        self.assertNotIn("Traceback", failed.stderr)
        self.assertFalse(any(self.directory.iterdir()))

    def test_offline_pin_requires_complete_unambiguous_inventory(self) -> None:
        package = self.directory / "cheriasm"
        package.mkdir()
        manifest = self.directory / "cheriasm-pin.json"
        revision = "a" * 40
        files: dict[str, str] = {}
        for name in ("__init__.py", "asm.py", "dialect.py", "image.py", "pin.py", "py.typed"):
            (package / name).touch()
            files[name] = hashlib.sha256(b"").hexdigest()
        data = {"repository": pin.REPOSITORY, "revision": revision, "files": files}
        text = json.dumps(data)
        manifest.write_text(text, encoding="utf-8")
        self.assertEqual(pin.verify(self.directory), revision)

        (package / "py.typed").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "package differs"):
            pin.verify(self.directory)
        (package / "py.typed").write_bytes(b"")
        for key in ("revision", "asm.py"):
            with self.subTest(key=key):
                duplicate = text.replace(f'"{key}":', f'"{key}": "other", "{key}":')
                manifest.write_text(duplicate, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "duplicate key"):
                    pin.verify(self.directory)

        (package / "asm.py").unlink()
        del files["asm.py"]
        manifest.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "package differs"):
            pin.verify(self.directory)

    def test_verified_paths_copy_complete_snapshots(self) -> None:
        revision = "a" * 40
        modules = ("pin.py", "image.py", "dialect.py", "asm.py", "__main__.py", "__init__.py")
        for version, names in (("old", modules), ("typed", ("py.typed", *modules))):
            with self.subTest(version=version):
                tools = self.directory / version
                package = tools / "cheriasm"
                (package / "__pycache__").mkdir(parents=True)
                manifest = tools / "cheriasm-pin.json"
                files: dict[str, str] = {}
                for name in names:
                    content = name.encode()
                    (package / name).write_bytes(content)
                    files[name] = hashlib.sha256(content).hexdigest()
                data = {"repository": pin.REPOSITORY, "revision": revision, "files": files}
                manifest.write_text(json.dumps(data), encoding="utf-8")

                paths = pin.verified_paths(tools)
                self.assertEqual(paths, (manifest, *(package / name for name in sorted(names))))
                copy = tools / "copy"
                for path in paths:
                    target = copy / path.relative_to(tools)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(path.read_bytes())
                self.assertEqual(pin.verify(copy), revision)
                (copy / "cheriasm" / names[0]).write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError, "package differs"):
                    pin.verified_paths(copy)

    @unittest.skipUnless((ROOT / ".git").exists(), "requires a Git checkout")
    def test_pin_only_works_without_an_install_or_a_cached_package(self) -> None:
        revision = sync.git("rev-parse", "HEAD").decode().strip()
        command = [
            sys.executable,
            "-I",
            str(ROOT / "scripts/sync.py"),
            str(self.directory),
            "--revision",
            revision,
            "--pin-only",
        ]
        subprocess.run(command, cwd=self.directory, check=True)
        manifest = self.directory / "cheriasm-pin.json"
        self.assertEqual(list(self.directory.iterdir()), [manifest])
        original = manifest.read_bytes()
        data = json.loads(original)
        self.assertEqual(data["revision"], revision)
        self.assertIn("py.typed", data["files"])
        sync.sync(self.directory, revision, check=True, pin_only=True)

        manifest.write_bytes(b"{}\n")
        with self.assertRaisesRegex(ValueError, "Git blobs"):
            sync.sync(self.directory, revision, check=True, pin_only=True)
        self.assertEqual(manifest.read_bytes(), b"{}\n")
        sync.sync(self.directory, revision, pin_only=True)
        sync.sync(self.directory, revision)
        self.assertEqual(manifest.read_bytes(), original)
        self.assertEqual(pin.verify(self.directory), revision)
        module = self.directory / "cheriasm/asm.py"
        module.write_bytes(b"local change")
        sync.sync(self.directory, revision, pin_only=True)
        self.assertEqual(module.read_bytes(), b"local change")

    @unittest.skipUnless((ROOT / ".git").exists(), "requires a Git checkout")
    def test_snapshot_checks_membership_and_git_blobs(self) -> None:
        revision = sync.git("rev-parse", "HEAD").decode().strip()
        sync.sync(self.directory, revision)
        sync.sync(self.directory, revision, check=True)
        self.assertEqual(pin.verify(self.directory), revision)
        package = self.directory / "cheriasm"
        extra = package / "extra.py"
        extra.write_bytes(b"")
        with self.assertRaises(ValueError):
            pin.verify(self.directory)
        extra.unlink()
        module = package / "asm.py"
        module.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            sync.sync(self.directory, revision)
        self.assertEqual(module.read_bytes(), b"changed")
        manifest = self.directory / "cheriasm-pin.json"
        data = json.loads(manifest.read_bytes())
        data["files"]["asm.py"] = hashlib.sha256(module.read_bytes()).hexdigest()
        manifest.write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(pin.verify(self.directory), revision)
        with self.assertRaisesRegex(ValueError, "Git blobs"):
            sync.sync(self.directory, revision, check=True)
