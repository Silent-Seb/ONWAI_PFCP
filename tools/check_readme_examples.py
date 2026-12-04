#!/usr/bin/env python3
"""Check that the code in README.md is the code of the examples.

    python3 -I tools/check_readme_examples.py

A fenced block that follows a line `<!-- from: PATH -->` is an excerpt of the file PATH (relative to the repository root): every line
of the block must be found in the file, in order and without other code between two consecutive lines, ignoring indentation and blank
lines. A line that is just `// ...` in the block marks a gap (anything may be skipped there). The script fails if a file is missing,
a block is not an excerpt, or the README has no such block at all. Standard library only.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GAP = "// ..."


def lines(text):
    return [l.strip() for l in text.splitlines() if l.strip()]


def check_chunk(chunk, source):
    """True if `chunk` (a list of stripped lines) occurs in `source` as consecutive lines."""
    n = len(chunk)
    return n == 0 or any(source[i : i + n] == chunk for i in range(len(source) - n + 1))


def main():
    readme = (ROOT / "README.md").read_text()
    blocks = re.findall(r"<!-- from: (\S+) -->\n```\w*\n(.*?)```", readme, re.S)
    if not blocks:
        print("README.md has no <!-- from: --> blocks", file=sys.stderr)
        return 1
    bad = 0
    for path, body in blocks:
        f = ROOT / path
        if not f.is_file():
            print(f"{path}: no such file")
            bad += 1
            continue
        source = lines(f.read_text())
        chunks, cur = [], []
        for l in lines(body):
            if l == GAP:
                chunks.append(cur)
                cur = []
            else:
                cur.append(l)
        chunks.append(cur)
        for chunk in chunks:
            if not check_chunk(chunk, source):
                print(f"{path}: not an excerpt, starting at: {chunk[0]!r}")
                bad += 1
                break
    print(f"{len(blocks)} README code blocks checked, {bad} problems")
    return 1 if bad else 0


sys.exit(main())
