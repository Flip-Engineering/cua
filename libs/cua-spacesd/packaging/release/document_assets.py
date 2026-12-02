# SPDX-License-Identifier: FSL-1.1-MIT
# Copyright (c) 2026 Cua AI, Inc.
"""Regenerate the release payload reference from the archive assembler."""
from __future__ import annotations

import argparse
import difflib
import sys
from pathlib import Path

from assemble import required_assets


REFERENCE = Path(__file__).resolve().with_name("ASSETS.md")


def render() -> str:
    standard = required_assets(flip=False)
    flip = required_assets(flip=True)
    lines = [
        "# Required release payloads",
        "",
        "The release assembler requires these files when it builds the checksum manifest.",
        "Use the Flip column for packages assembled with `--flip`.",
        "See the [packaging guide](../../README.md) for the build and installation procedure.",
        "",
        "| Payload | Standard release | Flip release |",
        "| --- | --- | --- |",
    ]
    for name in sorted(standard | flip):
        standard_state = "Required" if name in standard else "—"
        flip_state = "Required" if name in flip else "—"
        lines.append(f"| `{name}` | {standard_state} | {flip_state} |")
    lines.extend((
        "",
        "Regenerate from the checkout with `python3 libs/cua-spacesd/packaging/release/document_assets.py`.",
        "Add `--check` to inspect the difference.",
    ))
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="print a diff when the reference is stale")
    args = parser.parse_args()
    expected = render()
    if args.check:
        exists = REFERENCE.exists()
        actual = REFERENCE.read_text(encoding="utf-8") if exists else ""
        path = REFERENCE.relative_to(Path(__file__).resolve().parents[4]).as_posix()
        sys.stdout.writelines(difflib.unified_diff(
            actual.splitlines(keepends=True), expected.splitlines(keepends=True),
            fromfile=f"a/{path}" if exists else "/dev/null", tofile=f"b/{path}",
        ))
        return int(actual != expected)
    REFERENCE.write_text(expected, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
