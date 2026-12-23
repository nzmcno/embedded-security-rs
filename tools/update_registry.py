#!/usr/bin/env python3
"""Refresh the derived parts of the package registry.

- `test_functions` and `files` in registry/packages.json, counted in the crate directories.
- The package tables in README.md between the two GENERATED PACKAGES markers.

Reads and writes files of this repository only. Compiles and runs nothing: a counted test
is an authored test, not a passed one. Needs Python 3.9 and no packages.

Usage: python3 -I tools/update_registry.py [--check]
With --check nothing is written; the exit status is 1 if something is out of date.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGES = ROOT / "registry" / "packages.json"
CAPABILITIES = ROOT / "registry" / "capabilities.json"
README = ROOT / "README.md"
BEGIN = "<!-- BEGIN GENERATED PACKAGES -->"
END = "<!-- END GENERATED PACKAGES -->"
TEST = re.compile(r"^\s*#\[test\]", re.MULTILINE)


def count_tests(directory):
    """Number of #[test] functions, including those inside proptest! blocks."""
    return sum(len(TEST.findall(path.read_text("utf-8"))) for path in directory.rglob("*.rs"))


def count_files(directory):
    """Number of files, without build output and macOS folder settings."""
    paths = (path.relative_to(directory) for path in directory.rglob("*") if path.is_file())
    return sum(1 for path in paths if "target" not in path.parts and path.name != ".DS_Store")


def refresh(package):
    directory = ROOT / package["path"]
    package["files"] = count_files(directory)
    package["test_functions"] = {
        "src": count_tests(directory / "src"),
        "tests": count_tests(directory / "tests"),
    }


def table(header, rows):
    lines = [header, ["---"] * len(header), *rows]
    return ["| " + " | ".join(str(cell) for cell in line) + " |" for line in lines]


def generated_section(packages, capabilities):
    priority = {entry["id"]: entry["priority"] for entry in capabilities}
    tests = sum(sum(package["test_functions"].values()) for package in packages)
    lines = [
        f"{len(packages)} packages authored with {tests} test functions; validation NOT_RUN for all.",
        "",
    ]
    lines += table(
        ["Package", "Priority", "Decision", "Target", "Status", "Independent review"],
        [
            [
                f"[`{package['name']}`]({package['path']}/)",
                priority[package["capability"]],
                package["decision"],
                package["target"],
                package["status"],
                (package.get("independent_review") or {}).get("reviewer", "pending"),
            ]
            for package in sorted(packages, key=lambda p: (priority[p["capability"]], p["name"]))
        ],
    )
    packaged = {package["capability"] for package in packages}
    others = [entry for entry in capabilities if entry["id"] not in packaged]
    if others:
        lines += ["", "### Capabilities without a package (yet)", ""]
        lines += table(
            ["Capability", "Priority", "Decision", "Status", "Note"],
            [
                [
                    entry["id"],
                    entry["priority"],
                    entry["decision"],
                    entry["status"],
                    (entry.get("gap") or "")[:110],
                ]
                for entry in sorted(others, key=lambda e: (e["priority"], e["id"]))
            ],
        )
    return "\n".join(lines)


def replace_section(readme, section):
    before, rest = readme.split(BEGIN)
    _, after = rest.split(END)
    return f"{before}{BEGIN}\n{section}\n{END}{after}"


def main(arguments):
    if arguments not in ([], ["--check"]):
        sys.exit(__doc__)
    registry = json.loads(PACKAGES.read_text("utf-8"))
    capabilities = json.loads(CAPABILITIES.read_text("utf-8"))["capabilities"]
    for package in registry["packages"]:
        refresh(package)
    section = generated_section(registry["packages"], capabilities)
    results = {
        PACKAGES: json.dumps(registry, indent=2, ensure_ascii=False) + "\n",
        README: replace_section(README.read_text("utf-8"), section),
    }
    stale = [path for path, text in results.items() if path.read_text("utf-8") != text]
    for path in stale:
        if not arguments:
            path.write_text(results[path], "utf-8")
        print(("updated " if not arguments else "out of date: ") + str(path.relative_to(ROOT)))
    if arguments and stale:
        sys.exit(1)


if __name__ == "__main__":
    main(sys.argv[1:])
