import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from shim_owners import inspect


class Installed(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "node_modules"
        self.bin = self.root / ".bin"
        self.bin.mkdir(parents=True)

    def add(self, folder, bins, name=None):
        path = self.root / folder
        path.mkdir(parents=True)
        (path / "package.json").write_text(json.dumps(
            {"name": name or folder, "bin": bins}), encoding="utf8")
        (path / "cli.js").write_text("throw Error()", encoding="ascii")

    def wrappers(self, target):
        for ext, prefix in [("", "$basedir/../"), (".cmd", "%dp0%\\..\\"),
                            (".ps1", "$basedir/../")]:
            value = target.replace("/", "\\") if ext == ".cmd" else target
            (self.bin / ("go" + ext)).write_text(
                'call "' + prefix + value + '"\n', encoding="utf8")

    def cli(self, name, code):
        proc = subprocess.run([sys.executable, str(Path(__file__).with_name("shim_owners.py")),
                               "-C", str(self.root.parent), "--json",
                               "--platform", "windows", name], capture_output=True)
        self.assertEqual(proc.returncode, code, proc.stderr)
        return proc.stdout

    def test_scoped_alias(self):
        self.add("@scope/alias", "./cli.js", "@real/go")
        self.wrappers("@scope/alias/cli.js")
        rows = json.loads(self.cli("go", 0))
        self.assertEqual([r["matches"][0]["package"] for r in rows], ["@scope/alias"] * 3)

    def test_suffix_collision(self):
        self.add("one", {"go": "./cli.js"})
        self.add("two", {"GO.CMD": "cli.js"})
        self.wrappers("one/cli.js")
        rows = json.loads(self.cli("go", 1))
        self.assertEqual([r["issues"] for r in rows], [[], ["collision"], []])
        self.assertEqual(rows[1]["matches"][0]["package"], "one")

    def test_competitors(self):
        self.add("one", {"go": "cli.js"})
        self.add("two", {"go": "cli.js"})
        self.wrappers("two/cli.js")
        rows = inspect(self.root, "go", True)
        for row in rows:
            self.assertEqual(row["issues"], ["collision"])
            self.assertEqual(row["matches"][0]["package"], "two")

    def test_split_launchers(self):
        self.add("one", {"go": "cli.js"})
        self.add("two", {"go": "cli.js"})
        self.wrappers("one/cli.js")
        (self.bin / "go.ps1").write_text('"$basedir/../two/cli.js"')
        rows = json.loads(self.cli("go", 1))
        self.assertEqual([r["matches"][0]["package"] for r in rows],
                         ["one", "one", "two"])

    def test_missing(self):
        self.add("one", {"go": "gone.js"})
        self.assertEqual(inspect(self.root, "go", False)[0]["issues"],
                         ["missing-launcher", "missing-target"])

    def test_unknown(self):
        self.add("one", {"go": "cli.js"})
        self.wrappers("other/cli.js")
        self.assertEqual(inspect(self.root, "go", True)[0]["issues"], ["unresolved"])

    def test_ambiguous(self):
        self.add("one", {"go": "cli.js"})
        self.wrappers("one/cli.js")
        with (self.bin / "go").open("a") as f:
            f.write('"$basedir/../other/cli.js"')
        self.assertEqual(inspect(self.root, "go", True)[0]["issues"], ["unresolved"])

    def test_undeclared(self):
        self.assertEqual(inspect(self.root, "go", False)[0]["issues"],
                         ["undeclared", "missing-launcher"])

    def test_nested_not_root(self):
        self.add("one", {})
        self.add("one/node_modules/two", {"go": "cli.js"})
        self.assertFalse(inspect(self.root, "go", False)[0]["claims"])

    def test_posix_relative(self):
        self.add("one", {"go": "cli.js"})
        self.add("two", {"Go": "cli.js"})
        with patch.object(Path, "is_symlink", return_value=True), \
                patch("os.readlink", return_value="../one/cli.js"):
            self.assertEqual(inspect(self.root, "go", False)[0]["issues"], [])

    def test_all_suffix_union(self):
        self.add("one", {"go": "cli.js"})
        self.add("two", {"go.cmd": "cli.js"})
        self.wrappers("one/cli.js")
        rows = json.loads(self.cli("--all", 1))
        self.assertEqual([r["launcher"] for r in rows],
                         ["go", "go.cmd", "go.cmd.cmd", "go.cmd.ps1", "go.ps1"])
        self.assertEqual(rows[1]["issues"], ["collision"])
        self.assertEqual(rows[2]["issues"], ["missing-launcher"])

    def test_all_orphan(self):
        (self.bin / "stale").write_text("unknown")
        rows = json.loads(self.cli("--all", 1))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["issues"], ["undeclared"])

    def test_all_empty(self):
        self.bin.rmdir()
        self.assertEqual(json.loads(self.cli("--all", 0)), [])

    def test_all_no_launchers(self):
        self.add("one", {"go": "cli.js"})
        self.bin.rmdir()
        rows = json.loads(self.cli("--all", 1))
        self.assertEqual([r["issues"] for r in rows], [["missing-launcher"]] * 3)

    def test_all_clean(self):
        self.add("one", {"go": "cli.js"})
        self.wrappers("one/cli.js")
        self.assertEqual(len(json.loads(self.cli("--all", 0))), 3)

    def directory_bin(self, bins, linked=False):
        self.add("one", {})
        folder = self.root / "one"
        (folder / "tools").mkdir()
        (folder / "tools" / "go").write_bytes(b"")
        (folder / "package.json").write_text('{"directories":{"bin":"./tools"}}')
        record = {"bin": bins}
        entries = {"node_modules/one": record}
        if linked:
            entries = {"node_modules/one": {"link": True, "resolved": "../src"},
                       "../src": record}
        (self.root / ".package-lock.json").write_text(json.dumps({"packages": entries}))
        self.wrappers("one/tools/go")

    def test_directory_bin(self):
        self.directory_bin({"go": "tools/go"})
        self.assertEqual(len(json.loads(self.cli("--all", 0))), 3)

    def test_directory_bin_link(self):
        self.directory_bin({"go": "tools/go"}, linked=True)
        self.assertEqual(len(json.loads(self.cli("go", 0))), 3)

    def test_directory_target(self):
        self.directory_bin({"go": "tools/sub"})
        (self.root / "one/tools/sub").mkdir()
        self.wrappers("one/tools/sub")
        row = json.loads(self.cli("go", 1))[0]
        self.assertEqual(row["issues"], ["directory-target"])
        self.assertEqual(row["directories"], row["claims"])
        self.assertEqual(row["missing"], [])

    def test_directory_stale(self):
        self.directory_bin({"go": "tools-old/go"})
        self.assertEqual(self.cli("go", 2), b"")

    def test_directory_no_lock(self):
        self.directory_bin({"go": "tools/go"})
        (self.root / ".package-lock.json").unlink()
        self.assertEqual(self.cli("go", 2), b"")

    def test_regular_bins_ignore_lock(self):
        self.add("one", {"go": "cli.js"})
        (self.root / ".package-lock.json").write_text("{")
        self.wrappers("one/cli.js")
        self.assertEqual(len(json.loads(self.cli("--all", 0))), 3)

    def test_invalid_command(self):
        self.assertEqual(self.cli("../go", 2), b"")

    def test_unsupported_target(self):
        self.add("one", {"go": "../cli.js"})
        self.assertEqual(self.cli("go", 2), b"")

    def test_invalid_json(self):
        self.add("one", {})
        (self.root / "one/package.json").write_text("{")
        self.assertEqual(self.cli("go", 2), b"")
