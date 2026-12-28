import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from shim_owners import inspect, predict


class Lockfile(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.lock = Path(temp.name) / "package-lock.json"

    def write(self, entries, version=3):
        self.lock.write_text(json.dumps(dict(lockfileVersion=version, packages=entries)), encoding="utf8")

    def test_windows_suffix(self):
        self.write({"node_modules/@scope/pkg": {"bin": {"Pilot": "cli.js"}},
                    "node_modules/b": {"bin": {"pilot.cmd": "b.js"}}}, 2)
        rows = predict(self.lock, True)
        self.assertEqual([row["launcher"] for row in rows], ["Pilot.cmd"])
        self.assertEqual(rows[0]["claims"][0]["target"], "@scope/pkg/cli.js")
        self.assertEqual(predict(self.lock, False), [])

    def test_nested(self):
        entry = {"bin": {"x": "cli.js"}}
        self.write({"": entry, "node_modules/a": entry, "node_modules/a/node_modules/b": entry,
                    "packages/c": entry})
        self.assertFalse(predict(self.lock, True))

    def test_link(self):
        self.write({"node_modules/a": {"link": True, "resolved": "packages/local"},
                    "packages/local": {"bin": {"x": "app.js"}},
                    "node_modules/b": {"bin": {"x": "cli.js"}}})
        proc = subprocess.run([sys.executable, str(Path(__file__).with_name("shim_owners.py")),
                               "-C", self.lock.parent, "--lockfile", "--platform", "windows", "--json"],
                              capture_output=True)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        rows = json.loads(proc.stdout)
        self.assertEqual([row["launcher"] for row in rows], ["x", "x.cmd", "x.ps1"])
        self.assertEqual(rows[0]["claims"][0]["package"], "a")
        self.assertNotIn("matches", rows[0])

    def test_malformed(self):
        for record in (None, {"link": True, "resolved": "absent"}, {"bin": "cli.js"},
                       {"bin": {"a": "../invalid.js"}}):
            self.write({"node_modules/a": record})
            with self.assertRaises(ValueError):
                predict(self.lock, True)

    def test_omit(self):
        bins = {"x": "cli.js"}
        self.write({"node_modules/a": {"bin": bins, "dev": True},
                    "node_modules/b": {"bin": bins, "optional": True},
                    "node_modules/c": {"bin": bins, "devOptional": True},
                    "node_modules/d": {"bin": bins}})
        for omitted, expected in [((), "abcd"), (("dev",), "bcd"), (("optional",), "acd")]:
            row, = predict(self.lock, False, omitted)
            self.assertEqual([c["package"] for c in row["claims"]], list(expected))
        self.assertFalse(predict(self.lock, False, ["dev", "optional"]))

    def test_omit_cli(self):
        bins = {"x": "cli.js"}
        self.write({"node_modules/a": {"bin": bins, "dev": True},
                    "node_modules/b": {"bin": bins, "optional": True},
                    "node_modules/c": {"bin": bins}})
        cli = [sys.executable, str(Path(__file__).with_name("shim_owners.py")),
               "-C", self.lock.parent, "--omit=dev", "--omit=optional", "--json"]
        proc = subprocess.run(cli + ["--lockfile"], capture_output=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), [])
        proc = subprocess.run(cli + ["--all"], capture_output=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b"--omit requires", proc.stderr)

    def test_legacy(self):
        self.write({}, 1)
        with self.assertRaises(ValueError):
            predict(self.lock, False)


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

    def cli(self, name, code, *extra):
        proc = subprocess.run([sys.executable, str(Path(__file__).with_name("shim_owners.py")),
                               "-C", str(self.root.parent), "--json",
                               "--platform", "windows", name, *extra], capture_output=True)
        self.assertEqual(proc.returncode, code, proc.stderr)
        return proc.stdout

    def levels(self):
        self.add("alpha", {"go": "cli.js"})
        self.wrappers("alpha/cli.js")
        local = self.root.parent / "apps/b/node_modules"
        (local / ".bin").mkdir(parents=True)
        (local / "beta").mkdir()
        (local / "beta/package.json").write_text('{"bin":{"go":"cli.js"}}')
        (local / "beta/cli.js").touch()
        for ext in ("", ".cmd", ".ps1"):
            (local / (".bin/go" + ext)).write_text('"$basedir/../beta/cli.js"')
        return local

    def test_workspace_nearest(self):
        self.levels()
        rows = json.loads(self.cli("go", 0, "--from-workspace", "apps/b",
                                   "--expect-provider", "beta"))
        for row in rows:
            self.assertEqual(row["selected_level"], "apps/b/node_modules")
            self.assertEqual(row["shadowed_levels"], ["node_modules"])
            self.assertEqual(row["matches"][0]["package"], "beta")

    def test_workspace_parent(self):
        self.levels()
        rows = json.loads(self.cli("go", 0, "--from-workspace", "apps"))
        self.assertTrue(all(r["selected_level"] == "node_modules" for r in rows))

    def test_workspace_split(self):
        local = self.levels()
        (local / ".bin/go.cmd").unlink()
        rows = json.loads(self.cli("go", 1, "--from-workspace", "apps/b"))
        self.assertTrue(all("split-level" in r["issues"] for r in rows))
        self.assertEqual(rows[1]["matches"][0]["package"], "alpha")

    def test_workspace_unresolved(self):
        local = self.levels()
        (local / ".bin/go.cmd").write_text("unknown")
        rows = json.loads(self.cli("go", 1, "--from-workspace", "apps/b"))
        self.assertEqual(rows[1]["issues"], ["unresolved"])
        self.assertEqual(rows[1]["selected_level"], "apps/b/node_modules")

    def test_workspace_absent(self):
        self.levels()
        rows = json.loads(self.cli("missing", 1, "--from-workspace", "apps/b"))
        self.assertTrue(all(r["selected_level"] is None for r in rows))

    def test_workspace_args(self):
        self.cli("go", 2, "--from-workspace", "..")
        self.cli("go", 2, "--from-workspace", str(self.root))
        self.cli("--all", 2, "--from-workspace", ".")
        self.cli("--lockfile", 2, "--from-workspace", ".")


    def test_expect_alias(self):
        self.add("@scope/alias", "./cli.js", "@real/go")
        self.wrappers("@scope/alias/cli.js")
        rows = json.loads(self.cli("go", 0, "--expect-provider", "@scope/alias"))
        self.assertEqual([r["expected_provider"] for r in rows], ["@scope/alias"] * 3)
        rows = json.loads(self.cli("go", 1, "--expect-provider", "@real/go"))
        self.assertTrue(all(r["issues"] == ["provider-mismatch"] for r in rows))

    def test_expected_split(self):
        for name in ("one", "two"):
            self.add(name, {"go": "cli.js"})
        self.wrappers("one/cli.js")
        (self.bin / "go.ps1").write_text('"$basedir/../two/cli.js"')
        rows = inspect(self.root, "go", True, "ONE")
        self.assertEqual([r["issues"] for r in rows],
                         [["collision"], ["collision"], ["collision", "provider-mismatch"]])

    def test_expected_missing(self):
        self.add("one", {"go": "cli.js"})
        row, = inspect(self.root, "go", False, "one")
        self.assertEqual(row["issues"], ["missing-launcher", "provider-unverified"])

    def test_expected_invalid(self):
        for mode in ("--all", "--lockfile", "go"):
            self.cli(mode, 2, "--expect-provider", "../one")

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
