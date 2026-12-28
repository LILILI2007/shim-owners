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


def relative(value, package):
    if not isinstance(value, str) or not value:
        raise ValueError("Invalid bin path in " + package)
    value = value.replace("\\", "/")
    if (value.startswith("/") or ":" in value or "\0" in value
            or ".." in value.split("/")):
        raise ValueError("Expected a package-relative bin in " + package)
    return Path(value)


def installed_bins(lock, package):
    entries = lock.get("packages") if isinstance(lock, dict) else None
    record = entries.get("node_modules/" + package) if isinstance(entries, dict) else None
    if isinstance(record, dict) and record.get("link") is True:
        resolved = record.get("resolved")
        record = entries.get(resolved) if isinstance(resolved, str) else None
    if not isinstance(record, dict) or not isinstance(record.get("bin"), dict):
        raise ValueError("Missing npm bin mapping for " + package)
    return record["bin"]


def declarations(root):
    lock = None
    for folder in packages(root):
        manifest = folder / "package.json"
        if not manifest.is_file():
            continue
        package = folder.relative_to(root).as_posix()
        data = json.loads(manifest.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            raise ValueError("Expected an object in " + package)
        bins = data.get("bin", {})
        directories = data.get("directories")
        directory = None
        if ("bin" not in data and isinstance(directories, dict)
                and "bin" in directories):
            directory = relative(directories["bin"], package)
            if lock is None:
                lock = json.loads((root / ".package-lock.json").read_text(encoding="utf-8-sig"))
            bins = installed_bins(lock, package)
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
            target = relative(target, package)
            if directory is not None and directory not in target.parents:
                raise ValueError("Stale npm bin mapping for " + package)
            yield dict(package=package, command=command,
                       target=(folder / target).relative_to(root).as_posix())


def predict(filename, windows, omit=()):
    """Group root launcher claims using the packages map only."""
    lock = json.loads(Path(filename).read_text(encoding="utf-8-sig"))
    if (not isinstance(lock, dict) or lock.get("lockfileVersion") not in (2, 3)
            or not isinstance(lock.get("packages"), dict)):
        raise ValueError("Expected npm lockfile version 2 or 3 with packages")
    entries = lock["packages"]
    slots = {}
    for path, entry in sorted(entries.items()):
        if not re.fullmatch(r"node_modules/(?:@[^/]+/)?[^/@][^/]*", path):
            continue
        package = path[len("node_modules/"):]
        if not isinstance(entry, dict):
            raise ValueError("Invalid record for " + package)
        if (any(entry.get(flag) is True for flag in omit)
                or (entry.get("devOptional") is True and "dev" in omit and "optional" in omit)):
            continue
        if entry.get("link") is True:
            dest = entry.get("resolved")
            entry = entries.get(dest) if isinstance(dest, str) else None
            if not isinstance(entry, dict) or entry.get("link") is True:
                raise ValueError("Unresolved package link for " + package)
        bins = entry.get("bin", {})
        if not isinstance(bins, dict):
            raise ValueError("Expected normalized bin map in " + package)
        for command, target in sorted(bins.items()):
            validate(command)
            target = relative(target, package)
            claim = dict(package=package, command=command, target=(Path(package) / target).as_posix())
            for suffix in (("", ".cmd", ".ps1") if windows else ("",)):
                name = command + suffix
                key = name.casefold() if windows else name
                row = slots.setdefault(key, dict(launcher=name, claims=[], issues=["collision"]))
                row["claims"].append(claim)
    return [row for _, row in sorted(slots.items()) if len(row["claims"]) > 1]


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


def inspect(root, command, windows, expected=None):
    if expected is not None:
        if command is None or not re.fullmatch(r"(?:@[\w~-][\w.~-]*/)?[\w~-][\w.~-]*", expected):
            raise ValueError("Expected a command and a package directory like tool or @scope/tool")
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
        directories = [c for c in claims if (root / c["target"]).is_dir()]
        if directories:
            issues.append("directory-target")
        missing = [c for c in claims if c not in directories and not (root / c["target"]).is_file()]
        if missing:
            issues.append("missing-target")
        row = dict(launcher=name, claims=claims, matches=matches, missing=missing, issues=issues)
        if expected is not None:
            row["expected_provider"] = expected
            if len(matches) != 1:
                issues.append("provider-unverified")
            elif (key(matches[0]["package"]) != key(expected)
                  or key(matches[0]["command"]) != key(command)):
                issues.append("provider-mismatch")
        if directories:
            row["directories"] = directories
        rows.append(row)
    return rows


def workspace_launchers(project, workspace, command, windows, expected=None):
    base = Path(project).resolve(strict=True)
    relative_path = Path(workspace)
    if not workspace or relative_path.anchor or ".." in relative_path.parts:
        raise ValueError("Expected a workspace path relative to the project")
    here = (base / relative_path).resolve(strict=True)
    if not here.is_relative_to(base) or not here.is_dir():
        raise ValueError("Expected a workspace inside the project")
    levels = []
    while True:
        root = here / "node_modules"
        if root.is_dir():
            levels.append((root.relative_to(base).as_posix(),
                           inspect(root, command, windows, expected)))
        if here == base:
            break
        here = here.parent
    if not levels:
        raise ValueError("No node_modules between workspace and project root")
    result = []
    for i in range(len(levels[0][1])):
        present = [(location, rows[i]) for location, rows in levels
                   if "missing-launcher" not in rows[i]["issues"]]
        if present:
            location, row = present[0]
        else:
            location = None
            row = next((rows[i] for _, rows in levels if rows[i]["claims"]),
                       levels[0][1][i])
        row["selected_level"] = location
        row["shadowed_levels"] = [name for name, _ in present[1:]]
        result.append(row)
    if len({row["selected_level"] for row in result} - {None}) > 1:
        for row in result:
            row["issues"].append("split-level")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("command", nargs="?")
    mode.add_argument("--all", action="store_true", help="audit all declared and installed launchers")
    mode.add_argument("--lockfile", action="store_true", help="predict root collisions from package-lock.json")
    parser.add_argument("--omit", choices=("dev", "optional"), action="append", default=[],
                        help="exclude flagged packages from --lockfile predictions (repeatable)")
    parser.add_argument("-C", default=".", help="npm project directory")
    parser.add_argument("--from-workspace", metavar="DIR",
                        help="look for the nearest launcher per suffix up to -C")
    parser.add_argument("--expect-provider", metavar="PACKAGE",
                        help="check installed launchers against a package directory or alias")
    parser.add_argument("--platform", choices=["windows", "posix"],
                        default="windows" if os.name == "nt" else "posix")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if args.expect_provider is not None and args.command is None:
        parser.error("--expect-provider requires a single command")
    if args.from_workspace is not None and args.command is None:
        parser.error("--from-workspace requires a single command")
    if args.omit and not args.lockfile:
        parser.error("--omit requires --lockfile")
    try:
        if args.lockfile:
            rows = predict(Path(args.C) / "package-lock.json", args.platform == "windows", args.omit)
        elif args.from_workspace is not None:
            rows = workspace_launchers(args.C, args.from_workspace, args.command,
                                       args.platform == "windows", args.expect_provider)
        else:
            rows = inspect(Path(args.C) / "node_modules", args.command, args.platform == "windows",
                           args.expect_provider)
    except (OSError, ValueError, RecursionError) as exc:
        print(ascii(str(exc)), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        for row in rows:
            print(ascii(row["launcher"]), ", ".join(row["issues"]) or "ok")
            if "selected_level" in row:
                print("  selected", ascii(row["selected_level"]))
                for location in row["shadowed_levels"]:
                    print("  shadowed", ascii(location))
            if "expected_provider" in row:
                print("  expected", ascii(row["expected_provider"]))
            for claim in row["claims"]:
                state = "matches" if claim in row.get("matches", []) else "claims"
                invalid = " (missing)" if claim in row.get("missing", []) else ""
                if claim in row.get("directories", []):
                    invalid = " (directory)"
                print(" ", state, ascii(claim["command"]), "->", ascii(claim["target"]) + invalid)
    return int(any(row["issues"] for row in rows))


if __name__ == "__main__":
    sys.exit(main())
