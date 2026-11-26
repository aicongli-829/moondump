#!/usr/bin/env python3
"""Add narrow CFI probes from independent MSVC dumpbin /UNWINDINFO text.

This is a verification aid, not a general PE-to-CFI converter: each selected
RVA gets a one-byte rule, and only a single ALLOC_SMALL prolog is accepted.
The rule is checked against the matching PE metadata before it is written.
"""

import argparse
from pathlib import Path
import re
import sys

from pdb_to_sym import FormatError
from x64_unwind import X64Image


HEADER = re.compile(r"^  [0-9A-Fa-f]{8} ([0-9A-Fa-f]{8}) ([0-9A-Fa-f]{8}) ([0-9A-Fa-f]{8})(?:\s|$)")
PROLOG = re.compile(r"Size of prologue:\s*0x([0-9A-Fa-f]+)")
COUNT = re.compile(r"Count of codes:\s*(\d+)")
ALLOC = re.compile(r"^\s*[0-9A-Fa-f]{2}: ALLOC_SMALL, size=0x([0-9A-Fa-f]+)\s*$")


def records(text: str):
    current = None
    for line in text.splitlines():
        match = HEADER.match(line)
        if match:
            if current is not None:
                yield current
            current = {
                "begin": int(match[1], 16),
                "end": int(match[2], 16),
                "unwind": int(match[3], 16),
                "prolog": None,
                "count": None,
                "alloc": None,
            }
            continue
        if current is None:
            continue
        if match := PROLOG.search(line):
            current["prolog"] = int(match[1], 16)
        elif match := COUNT.search(line):
            current["count"] = int(match[1])
        elif match := ALLOC.match(line):
            current["alloc"] = int(match[1], 16)
    if current is not None:
        yield current


def cfi_probe(image: X64Image, rows: list[dict], rva: int) -> str:
    hits = [row for row in rows if row["begin"] <= rva < row["end"]]
    if len(hits) != 1:
        raise FormatError(f"dumpbin has {len(hits)} function entries for RVA {rva:#x}")
    row = hits[0]
    if (row["prolog"] is None or row["count"] != 1 or
            row["alloc"] is None or rva < row["begin"] + row["prolog"]):
        raise FormatError(f"RVA {rva:#x} is not in a verified simple body")
    entry = image.runtime_function(rva)
    if entry != (row["begin"], row["end"], row["unwind"]):
        raise FormatError(f"dumpbin and PE disagree at RVA {rva:#x}")
    prolog, frame_reg, _, codes, chained = image.unwind_record(row["unwind"])
    if (prolog != row["prolog"] or frame_reg != 0 or chained is not None or
            len(codes) != 1 or codes[0][1] != 2 or
            codes[0][2] * 8 + 8 != row["alloc"]):
        raise FormatError(f"PE unwind code is not a matching ALLOC_SMALL at {rva:#x}")
    # A recovered return address is looked up at PC-1, often inside a CALL
    # immediate. Inspecting that byte as an opcode would be meaningless. The
    # caller must select observed body PCs; these are narrow verification rules.
    return (
        f"STACK CFI INIT {rva:x} 1 .cfa: $rsp {row['alloc'] + 8} + "
        f".ra: .cfa 8 - ^"
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--dumpbin", type=Path, required=True)
    parser.add_argument("--sym", type=Path, required=True)
    parser.add_argument("--rva", action="append", required=True,
                        help="one observed instruction RVA, e.g. 0x7290")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        image = X64Image(args.image.read_bytes())
        rows = list(records(args.dumpbin.read_text(encoding="utf-8", errors="replace")))
        sym = args.sym.read_text(encoding="utf-8")
        module = sym.splitlines()[0].split(" ", 4)
        if (len(module) < 5 or module[0] != "MODULE" or
                module[3].upper() != image.debug_id):
            raise FormatError(".sym MODULE debug ID does not match the PE")
        if "\nSTACK CFI" in sym or "\nSTACK WIN" in sym:
            raise FormatError("input .sym already contains unwind rules")
        probes = [cfi_probe(image, rows, int(value, 0)) for value in args.rva]
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(sym.rstrip("\n") + "\n" + "\n".join(probes) + "\n",
                               encoding="utf-8")
        print(f"wrote {len(probes)} narrow CFI probes to {args.output}")
        return 0
    except (OSError, ValueError, FormatError) as exc:
        print(f"dumpbin_cfi_probe: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
