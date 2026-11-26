#!/usr/bin/env python3
"""Crosscheck x64_stack return slots against the independent Node byte oracle."""

import argparse
from pathlib import Path
import re


def check(oracle_text: str, walk_text: str) -> tuple[int, int]:
    if "exception-site context" in walk_text:
        # The MoonBit text report also walks the dump-writing context and
        # other threads; this oracle's first SLOTS row is the crash context.
        walk_text = walk_text.split("exception-site context", 1)[1].split("\n  #", 1)[0]
    slots = {}
    for line in oracle_text.splitlines():
        if line.startswith("SLOTS "):
            for slot, value in re.findall(r"\b(0x[0-9a-f]+)=(0x[0-9a-f]+)", line):
                slots[int(slot, 16)] = int(value, 16)
            break
    checked = bad = 0
    for line in walk_text.splitlines():
        match = re.match(r"^\s*#\d+\s+(0x[0-9a-f]+)\s+\S+\s+slot(?:=|\s+)(0x[0-9a-f]+)", line)
        if match:
            checked += 1
            if slots.get(int(match[2], 16)) != int(match[1], 16):
                bad += 1
    return checked, bad


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("oracle", type=Path)
    parser.add_argument("walk", type=Path)
    args = parser.parse_args()
    checked, bad = check(
        args.oracle.read_text(encoding="utf-8"),
        args.walk.read_text(encoding="utf-8"),
    )
    print(f"checked={checked} bad={bad}")
    return 0 if checked > 0 and bad == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
