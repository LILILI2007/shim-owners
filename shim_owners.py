"""Identify competing npm bin declarations and inspect installed launchers."""
import argparse
import json
import os
from pathlib import Path
import re
import sys


def packages(root):
    for path in sorted(root.iterdir()):
        if path.name.startswith(".") or not path.is_dir():
            continue
        if path.name.startswith("@"):
            for entry in sorted(path.iterdir()):
                if entry.is_dir() and not entry.name.startswith("."):
                    yield entry
        else:
            yield path


def validate(command):
    if (not isinstance(command, str) or command in ("", ".", "..")
            or re.search(r'[/\\:\x00-\x1f]', command)):
        raise ValueError("Expected a single command name")


def declarations(root):
    for folder in packages(root):
        manifest = folder / "package.json"
        if not manifest.is_file():
            continue
        package = folder.relative_to(root).as_posix()
        data = json.loads(manifest.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            raise ValueError("Expected an object in " + package)
        bins = data.get("bin", {})
        if bins is None:
            continue
        if isinstance(bins, str):
            name = data.get("name", package)
            if not isinstance(name, str):
                raise ValueError("Invalid name in " + package)
            bins = {name.split("/")[-1]: bins}
        if not isinstance(bins, dict):
            raise ValueError("Invalid bin in " + package)
        for command, target in sorted(bins.items()):
            validate(command)
            if not isinstance(target, str) or not target:
                raise ValueError("Invalid bin target in " + package)
            target = target.replace("\\", "/")
            if (target.startswith("/") or ":" in target or "\0" in target
                    or ".." in target.split("/")):
                raise ValueError("Expected a package-relative bin in " + package)
            yield dict(package=package, command=command,
                       target=(folder / target).relative_to(root).as_posix())


def observed(path, windows):
    if path.is_symlink():
        link = os.readlink(path)
        full = Path(os.path.abspath(path.parent / link))
        try:
            return {full.relative_to(path.parent.parent).as_posix()}
        except ValueError:
            return set()
    if not path.exists():
        return None
    if not windows or not path.is_file() or path.stat().st_size > 65536:
        return set()
    text = path.read_bytes().decode("utf-8", "replace").replace("\\", "/")
    return set(re.findall(r'"(?:%dp0%|\$basedir)/\.\./([^"\r\n]+)"', text))


def inspect(root, command, windows):
    if command is not None:
        validate(command)
    root = Path(root).absolute()
    suffixes = ("", ".cmd", ".ps1") if windows else ("",)
    key = str.casefold if windows else str
    names = {} if command is None else {
        key(command + suffix): command + suffix for suffix in suffixes}
    slots = {}
    for claim in declarations(root):
        for suffix in suffixes:
            name = claim["command"] + suffix
            slot = key(name)
            if command is None:
                names.setdefault(slot, name)
            if slot in names:
                slots.setdefault(slot, []).append(claim)
    if command is None:
        directory = root / ".bin"
        if directory.exists():
            for entry in sorted(directory.iterdir()):
                slot = key(entry.name)
                names[slot] = entry.name
        names = dict(sorted(names.items()))
    rows = []
    for slot, name in names.items():
        claims = slots.get(slot, [])
        if not claims and command is None:
            rows.append(dict(launcher=name, claims=[], matches=[], missing=[],
                             issues=["undeclared"]))
            continue
        refs = observed(root / ".bin" / name, windows)
        issues = []
        if len(claims) > 1:
            issues.append("collision")
        if command is not None and not any(key(c["command"]) == key(command) for c in claims):
            issues.append("undeclared")
        matches = []
        if refs is None:
            issues.append("missing-launcher")
        else:
            if len(refs) == 1:
                ref = key(next(iter(refs)))
                matches = [c for c in claims if key(c["target"]) == ref]
            if len(matches) != 1:
                issues.append("unresolved")
        missing = [c for c in claims if not (root / c["target"]).is_file()]
        if missing:
            issues.append("missing-target")
        rows.append(dict(launcher=name, claims=claims, matches=matches,
                         missing=missing, issues=issues))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("command", nargs="?")
    mode.add_argument("--all", action="store_true", help="audit all declared and installed launchers")
    parser.add_argument("-C", default=".", help="project containing node_modules")
    parser.add_argument("--platform", choices=["windows", "posix"],
                        default="windows" if os.name == "nt" else "posix")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        rows = inspect(Path(args.C) / "node_modules", args.command, args.platform == "windows")
    except (OSError, ValueError, RecursionError) as exc:
        print(ascii(str(exc)), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        for row in rows:
            print(ascii(row["launcher"]), ", ".join(row["issues"]) or "ok")
            for claim in row["claims"]:
                state = "matches" if claim in row["matches"] else "claims"
                invalid = " (missing)" if claim in row["missing"] else ""
                print(" ", state, ascii(claim["command"]), "->", ascii(claim["target"]) + invalid)
    return int(any(row["issues"] for row in rows))


if __name__ == "__main__":
    sys.exit(main())
