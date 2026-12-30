#!/usr/bin/env python3
"""Fail-closed pull-request check for suspicious test removal or weakening.

Uses only the Python standard library and git. This is a conservative signal,
not a replacement for running the project's test suite or human review.
"""
from __future__ import annotations
import argparse
import re
import subprocess
import sys

TEST_PATH = re.compile(r"(^|/)(tests?/|__tests__/|test_[^/]*\.py$|[^/]*[._](?:test|spec)\.[jt]sx?$)", re.I)
SKIP = re.compile(
    r"(?:@pytest\.mark\.(?:skip|skipif)|@unittest\.skip|"
    r"\b(?:describe|it|test)\.skip\s*\(|\bx(?:describe|it)\s*\(|"
    r"\bpytest\.skip\s*\(|\b(?:test|describe)\.todo\s*\()",
    re.I,
)
TRIVIAL = re.compile(
    r"\bassert\s+(?:True|1\s*==\s*1)\s*(?:#.*)?$|"
    r"\bexpect\s*\(\s*true\s*\)\.toBe\s*\(\s*true\s*\)",
    re.I,
)
ASSERTION = re.compile(
    r"\bassert\b|\bexpect\s*\(|\b(?:self\.)?assert[A-Z]\w*\s*\(|"
    r"\b(?:pytest\.raises|raises)\s*\(",
)

def git(*args: str) -> str:
    p = subprocess.run(["git", *args], text=True, capture_output=True, check=False)
    if p.returncode:
        raise RuntimeError(f"git {' '.join(args)} failed: {p.stderr.strip()}")
    return p.stdout

def is_test(path: str) -> bool:
    return bool(TEST_PATH.search(path))

def inspect(base: str) -> list[str]:
    errors: list[str] = []
    changes = git("diff", "--name-status", "--find-renames", f"{base}...HEAD").splitlines()
    for change in changes:
        fields = change.split("\t")
        kind = fields[0]
        if kind.startswith(("D", "R")) and any(is_test(p) for p in fields[1:]):
            errors.append(f"Test file deleted/renamed: {change}")
    patch = git("diff", "--unified=0", "--no-ext-diff", f"{base}...HEAD", "--")
    path = ""
    removed_assertions = 0
    added_assertions = 0
    for line in patch.splitlines() + ["diff --git a/__END__ b/__END__"]:
        if line.startswith("diff --git "):
            if is_test(path) and removed_assertions > added_assertions:
                errors.append(f"Assertions removed without replacements: {path} (-{removed_assertions}/+{added_assertions})")
            path = ""
            removed_assertions = added_assertions = 0
            continue
        if line.startswith("+++ b/"):
            path = line[6:]
            continue
        if not is_test(path) or not line or line[:3] in ("+++", "---"):
            continue
        if line.startswith("+"):
            added = line[1:]
            if SKIP.search(added):
                errors.append(f"New skip/todo marker in {path}: {added[:110]}")
            if TRIVIAL.search(added):
                errors.append(f"Trivial always-pass assertion in {path}: {added[:110]}")
            if ASSERTION.search(added):
                added_assertions += 1
        if line.startswith("-") and ASSERTION.search(line[1:]):
            removed_assertions += 1
    return errors

def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--base", required=True, help="Trusted base commit SHA (PR event base.sha)")
    args = p.parse_args()
    try:
        problems = inspect(args.base)
    except RuntimeError as exc:
        print(f"INTEGRITY GATE ERROR: {exc}", file=sys.stderr)
        return 2
    if problems:
        print("TEST INTEGRITY FAILED; independent review required:")
        for problem in problems:
            print(" - " + problem)
        return 1
    print("Test integrity: no deleted/renamed tests, newly skipped tests, or obvious assertion weakening detected.")
    print("This does not prove that tests are sufficient or that the code is secure.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
