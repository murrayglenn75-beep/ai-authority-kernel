#!/usr/bin/env python3
"""PR-only test-integrity gate. Flags test deletion, new skips and reduced checks."""
import argparse
import re
import subprocess
import sys

TEST_PATH = re.compile(r"(^|/)(tests?/|test_[^/]*\.py$|[^/]*\.(test|spec)\.[cm]?[jt]sx?$|[^/]*_test\.py$)", re.I)
CHECK = re.compile(r"\b(assert\b|assert[A-Z]\w*\s*\(|pytest\.raises\s*\(|self\.fail\s*\(|expect\s*\(|(it|test|describe)\s*\()")
SKIP = re.compile(r"(?:\b(?:it|test|describe)\.(?:skip|only)\s*\(|\b(?:xdescribe|xit|xtest|fdescribe|fit|ftest)\s*\(|@pytest\.mark\.(?:skip|xfail)\b|\bunittest\.skip\s*\(|\bpytest\.(?:skip|xfail)\s*\()")

def inspect_diff(diff):
    errors, path, removed, added = [], "", 0, 0
    def flush():
        if path and removed > added:
            errors.append(f"{path}: {removed} test checks removed vs {added} added; review required")
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            flush()
            path = line.split(" b/", 1)[-1]
            removed = added = 0
        elif line.startswith("deleted file mode ") and TEST_PATH.search(path):
            errors.append(f"{path}: test file deleted")
        elif TEST_PATH.search(path) and line.startswith("+") and not line.startswith("+++"):
            if SKIP.search(line[1:]) and path != ".github/integrity/test_test_integrity.py":
                errors.append(f"{path}: new skip/only/xfail: {line[1:].strip()[:100]}")
            if CHECK.search(line[1:]):
                added += 1
        elif TEST_PATH.search(path) and line.startswith("-") and not line.startswith("---"):
            if CHECK.search(line[1:]):
                removed += 1
    flush()
    return errors

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", required=True)
    args = parser.parse_args()
    process = subprocess.run(["git", "diff", "--no-ext-diff", "--find-renames", "--unified=0", f"{args.base}...HEAD", "--"], capture_output=True, text=True)
    if process.returncode:
        print(process.stderr, file=sys.stderr)
        return 2
    errors = inspect_diff(process.stdout)
    if errors:
        print("TEST INTEGRITY BLOCKED:\n" + "\n".join(" - " + x for x in errors))
        return 1
    print("Test integrity gate passed. Execute tests separately; a pass is not proof of quality.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
