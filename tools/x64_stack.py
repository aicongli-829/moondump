#!/usr/bin/env python3
"""Walk an AMD64 minidump with exact matching PE x64 UNWIND_INFO.

Supply the PE images of modules to unwind. Optional matching PDBs or an HTTP
symbol server add public names. Frames outside supplied images stop with a
reason; stack scanning is never substituted for a failed binary rule.
"""

from __future__ import annotations

import argparse
from bisect import bisect_right
from pathlib import Path
import sys

from pdb_to_sym import FormatError, cache_pdb, fetch_pdb, pdb_publics, unpack
from x64_unwind import REGS, X64Image, unwind_one


class MiniDump:
    """Only the SDK fields needed by this auxiliary x64 stack walker.

    Offsets follow Windows SDK 10.0.26100.0/um/minidumpapiset.h:
    MINIDUMP_HEADER lines 74-86, DIRECTORY lines 94-97, THREAD lines
    295-303, EXCEPTION_STREAM lines 355-360, MODULE lines 369-380.
    AMD64 CONTEXT fields are in SDK um/winnt.h:4304-4421 and also verified
    in the MoonBit parser's read_context_amd64.
    """

    def __init__(self, data: bytes):
        self.data = data
        if data[:4] != b"MDMP":
            raise FormatError("not a minidump")
        count, directory = unpack("<II", data, 8)
        if count > 100_000 or directory + count * 12 > len(data):
            raise FormatError("invalid minidump stream directory")
        self.streams = {}
        for i in range(count):
            kind, size, rva = unpack("<III", data, directory + i * 12)
            if rva + size > len(data):
                raise FormatError(f"truncated minidump stream {kind}")
            self.streams.setdefault(kind, (rva, size))

    def modules(self):
        if 4 not in self.streams:
            raise FormatError("minidump has no ModuleListStream")
        start, size = self.streams[4]
        count = unpack("<I", self.data, start)[0]
        if count > 100_000 or 4 + count * 108 > size:
            raise FormatError("malformed ModuleListStream")
        result = []
        for i in range(count):
            base = start + 4 + i * 108
            image_base, image_size = unpack("<QI", self.data, base)
            cv_size, cv_rva = unpack("<II", self.data, base + 76)
            debug_id = None
            if cv_size >= 24 and cv_rva + cv_size <= len(self.data):
                cv = self.data[cv_rva:cv_rva + cv_size]
                if cv[:4] == b"RSDS":
                    from pdb_to_sym import guid_age
                    debug_id = guid_age(cv[4:20], unpack("<I", cv, 20)[0])
            result.append((image_base, image_base + image_size, debug_id))
        return result

    def selected_thread(self):
        if 3 not in self.streams:
            raise FormatError("minidump has no ThreadListStream")
        start, size = self.streams[3]
        count = unpack("<I", self.data, start)[0]
        if count == 0 or count > 100_000 or 4 + count * 48 > size:
            raise FormatError("malformed ThreadListStream")
        crash_id = None
        exception_context = None
        if 6 in self.streams:
            exc, exc_size = self.streams[6]
            if exc_size >= 168:
                crash_id = unpack("<I", self.data, exc)[0]
                exception_context = unpack("<II", self.data, exc + 160)
        chosen = start + 4
        if crash_id is not None:
            for i in range(count):
                at = start + 4 + i * 48
                if unpack("<I", self.data, at)[0] == crash_id:
                    chosen = at
                    break
        thread_id = unpack("<I", self.data, chosen)[0]
        stack_start, stack_size, stack_rva = unpack("<QII", self.data, chosen + 24)
        context_size, context_rva = unpack("<II", self.data, chosen + 40)
        if crash_id == thread_id and exception_context:
            context_size, context_rva = exception_context
        if stack_rva + stack_size > len(self.data):
            raise FormatError("captured stack runs past the file")
        if context_size < 1232 or context_rva + context_size > len(self.data):
            raise FormatError("AMD64 CONTEXT is truncated")
        flags = unpack("<I", self.data, context_rva + 48)[0]
        if flags & 0x00FF0000 != 0x00100000:
            raise FormatError("selected thread does not have an AMD64 CONTEXT")
        registers = {
            name: unpack("<Q", self.data, context_rva + 120 + i * 8)[0]
            for i, name in enumerate(REGS)
        }
        registers["rip"] = unpack("<Q", self.data, context_rva + 248)[0]
        return thread_id, stack_start, stack_size, stack_rva, registers

    def stack_reader(self, start: int, size: int, rva: int):
        def read(address: int):
            if address < start or address + 8 > start + size:
                return None
            return unpack("<Q", self.data, rva + address - start)[0]
        return read


def walk(
    dump: MiniDump, images: list[X64Image], max_frames: int = 64,
):
    modules = dump.modules()
    located = []
    for image in images:
        matches = [(low, high) for low, high, identity in modules
                   if identity is not None and identity == image.debug_id]
        if len(matches) != 1:
            raise FormatError(
                f"image {image.pdb_name or '<no RSDS>'} matches "
                f"{len(matches)} dump modules by debug ID; need exactly one"
            )
        low, high = matches[0]
        located.append((low, high, image))
    thread_id, stack_start, stack_size, stack_rva, registers = dump.selected_thread()
    read = dump.stack_reader(stack_start, stack_size, stack_rva)
    frames = [(registers["rip"], "context", None)]
    reason = "frame limit reached"
    for index in range(max_frames):
        pc = registers["rip"]
        lookup_pc = pc if index == 0 else pc - 1
        match = [(base, image) for base, end, image in located
                 if base <= lookup_pc < end]
        if len(match) != 1:
            reason = f"no exact matching supplied PE image for {pc:#x}"
            break
        base, image = match[0]
        try:
            step = unwind_one(image, lookup_pc - base, registers, read)
        except FormatError as exc:
            reason = f"binary x64 unwind stopped at {pc:#x}: {exc}"
            break
        if step.rip < 0x1000 or step.rsp <= registers["rsp"]:
            reason = "recovered RIP/RSP is invalid"
            break
        frames.append((step.rip, step.source, step.return_slot))
        registers = dict(step.registers)
        registers["rip"] = step.rip
    return thread_id, frames, reason, located


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dump", type=Path, required=True)
    parser.add_argument("--image", type=Path, action="append", required=True)
    parser.add_argument("--pdb", type=Path, action="append", default=[])
    parser.add_argument("--server", help="HTTP(S) PDB symbol server root")
    parser.add_argument("--cache", type=Path, default=Path("_scratch/symbol-cache"))
    parser.add_argument("--max-frames", type=int, default=64)
    args = parser.parse_args(argv)
    try:
        if args.max_frames < 0 or args.max_frames > 1024:
            raise FormatError("max frames must be between 0 and 1024")
        dump = MiniDump(args.dump.read_bytes())
        images = [X64Image(path.read_bytes()) for path in args.image]
        thread_id, frames, reason, located = walk(dump, images, args.max_frames)
        public_by_base = {}
        for base, _, image in located:
            if not image.debug_id or not image.pdb_name:
                continue
            candidate = next((p for p in args.pdb if p.name.lower() == image.pdb_name.lower()), None)
            downloaded = False
            if candidate:
                pdb = candidate.read_bytes()
            elif args.server:
                pdb = fetch_pdb(args.server, args.cache, image.pdb_name, image.debug_id)
                downloaded = True
            else:
                continue
            public_by_base[base] = pdb_publics(pdb, image.debug_id, image)
            if downloaded:
                cache_pdb(args.cache, image.pdb_name, image.debug_id, pdb)
        print(f"thread {thread_id:#x}")
        for i, (pc, kind, slot) in enumerate(frames):
            symbol = ""
            for base, end, _ in located:
                if base <= pc < end and base in public_by_base:
                    publics = public_by_base[base]
                    positions = [rva for rva, _ in publics]
                    index = bisect_right(positions, pc - base) - 1
                    if index >= 0:
                        symbol = (
                            f" public-nearest={publics[index][1]}"
                            f"+{pc - base - positions[index]:#x}"
                        )
                    break
            source = f" slot={slot:#x}" if slot is not None else ""
            print(f"#{i} {pc:#x} {kind}{source}{symbol}")
        print(f"note: {reason}")
        return 0
    except (OSError, FormatError) as exc:
        print(f"x64_stack: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
