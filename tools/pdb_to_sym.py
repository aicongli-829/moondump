#!/usr/bin/env python3
"""Fetch a matching PDB and convert its public symbols to Breakpad .sym.

The MoonBit CLI consumes the resulting file with --symbols. This intentionally
does not claim source lines or private function records: only S_PUB32 records
from the PDB global symbol stream are emitted.

Format sources: LLVM PDB/MSF documentation (MsfFile, PdbStream, DbiStream,
CodeViewSymbols), Microsoft pdb-rs globals documentation, and Microsoft PE/COFF
specification. All offsets below follow those definitions.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import struct
import sys
import tempfile
from urllib.parse import quote
from urllib.request import urlopen
import uuid


class FormatError(ValueError):
    pass


def unpack(fmt: str, data: bytes, offset: int):
    size = struct.calcsize(fmt)
    if offset < 0 or offset + size > len(data):
        raise FormatError(f"truncated field at offset {offset:#x}")
    return struct.unpack_from(fmt, data, offset)


def guid_age(raw_guid: bytes, age: int) -> str:
    return uuid.UUID(bytes_le=raw_guid).hex.upper() + f"{age:X}"


def safe_pdb_name(raw: bytes) -> str:
    name = Path(raw.decode("utf-8", "replace").replace("\\", "/")).name
    if (name in ("", ".", "..") or not name.lower().endswith(".pdb") or
            any(ord(ch) < 32 or ord(ch) == 127 for ch in name)):
        raise FormatError("unsafe or invalid RSDS PDB name")
    return name


class PE:
    """Read only the PE section table and RSDS CodeView record."""

    def __init__(self, data: bytes, require_rsds: bool = True):
        self.data = data
        if data[:2] != b"MZ":
            raise FormatError("not a PE image: missing MZ")
        pe = unpack("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            raise FormatError("not a PE image: missing PE signature")
        self.machine, count = unpack("<HH", data, pe + 4)
        opt_size = unpack("<H", data, pe + 20)[0]
        optional = pe + 24
        magic = unpack("<H", data, optional)[0]
        if magic == 0x20B:
            directory = optional + 112
        elif magic == 0x10B:
            directory = optional + 96
        else:
            raise FormatError("unsupported PE optional header")
        if directory + 8 * 7 > optional + opt_size:
            raise FormatError("PE has no debug data directory")
        self.sections = []
        for i in range(count):
            s = optional + opt_size + i * 40
            virtual_size, rva, raw_size, raw_ptr = unpack("<IIII", data, s + 8)
            self.sections.append((rva, max(virtual_size, raw_size), raw_ptr, raw_size))
        debug_rva, debug_size = unpack("<II", data, directory + 6 * 8)
        if debug_size == 0 or debug_size % 28:
            raise FormatError("PE debug directory is absent or malformed")
        debug_offset = self.file_offset(debug_rva, debug_size)
        self.pdb_name = None
        self.debug_id = None
        for i in range(debug_size // 28):
            entry = debug_offset + i * 28
            kind, length = unpack("<II", data, entry + 12)
            raw_ptr = unpack("<I", data, entry + 24)[0]
            if kind != 2 or length < 25:
                continue
            if raw_ptr + length > len(data) or data[raw_ptr:raw_ptr + 4] != b"RSDS":
                continue
            age = unpack("<I", data, raw_ptr + 20)[0]
            name = data[raw_ptr + 24:raw_ptr + length].split(b"\0", 1)[0]
            self.pdb_name = safe_pdb_name(name)
            self.debug_id = guid_age(data[raw_ptr + 4:raw_ptr + 20], age)
            break
        if require_rsds and (not self.pdb_name or not self.debug_id):
            raise FormatError("PE has no usable RSDS CodeView record")

    def file_offset(self, rva: int, size: int) -> int:
        for base, span, raw, raw_size in self.sections:
            if base <= rva and size <= raw_size and rva - base <= raw_size - size:
                offset = raw + rva - base
                if offset + size <= len(self.data):
                    return offset
        raise FormatError(f"RVA {rva:#x} is not backed by PE file bytes")

    def symbol_rva(self, segment: int, offset: int) -> int:
        if segment < 1 or segment > len(self.sections):
            raise FormatError(f"public symbol section {segment} is invalid")
        base, span, _, _ = self.sections[segment - 1]
        if offset >= span:
            raise FormatError(f"public symbol offset {offset:#x} exceeds section")
        return base + offset


class MSF:
    """Read MSF 7 streams, including discontiguous block lists."""

    def __init__(self, data: bytes):
        self.data = data
        if not data.startswith(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"):
            raise FormatError("not an MSF 7 PDB")
        self.block_size, _, block_count, dir_size, _, block_map = unpack(
            "<IIIIII", data, 32
        )
        if self.block_size not in (512, 1024, 2048, 4096):
            raise FormatError("unsupported MSF block size")
        if block_count * self.block_size != len(data):
            raise FormatError("MSF block count does not match file length")
        if dir_size > len(data):
            raise FormatError("MSF directory exceeds file")
        dir_blocks = (dir_size + self.block_size - 1) // self.block_size
        map_bytes = b"".join(
            self.block(block_map + i)
            for i in range((dir_blocks * 4 + self.block_size - 1) // self.block_size)
        )
        indices = [unpack("<I", map_bytes, i * 4)[0] for i in range(dir_blocks)]
        directory = b"".join(self.block(i) for i in indices)[:dir_size]
        count = unpack("<I", directory, 0)[0]
        if count > 1_000_000 or 4 + count * 4 > len(directory):
            raise FormatError("invalid MSF stream count")
        sizes = unpack(f"<{count}I", directory, 4)
        cursor = 4 + count * 4
        self.streams = []
        for size in sizes:
            if size == 0xFFFFFFFF:
                self.streams.append(None)
                continue
            n = (size + self.block_size - 1) // self.block_size
            if n > (len(directory) - cursor) // 4:
                raise FormatError("MSF stream block table is truncated")
            indices = unpack(f"<{n}I", directory, cursor) if n else ()
            cursor += n * 4
            self.streams.append((size, indices))
        if cursor > len(directory):
            raise FormatError("MSF stream block table is truncated")

    def block(self, index: int) -> bytes:
        if index >= len(self.data) // self.block_size:
            raise FormatError(f"MSF block {index} is outside the file")
        start = index * self.block_size
        return self.data[start:start + self.block_size]

    def stream(self, index: int) -> bytes:
        if index >= len(self.streams) or self.streams[index] is None:
            raise FormatError(f"missing PDB stream {index}")
        size, blocks = self.streams[index]
        return b"".join(self.block(i) for i in blocks)[:size]


def pdb_debug_id(data: bytes) -> str:
    msf = MSF(data)
    info = msf.stream(1)
    if len(info) < 28:
        raise FormatError("truncated PDB info stream")
    age = unpack("<I", info, 8)[0]
    return guid_age(info[12:28], age)


def pdb_publics(data: bytes, expected_id: str, pe: PE) -> list[tuple[int, str]]:
    msf = MSF(data)
    actual_id = pdb_debug_id(data)
    if actual_id != expected_id.upper():
        raise FormatError(f"PDB debug ID mismatch: expected {expected_id}, got {actual_id}")
    dbi = msf.stream(3)
    if len(dbi) < 64 or unpack("<i", dbi, 0)[0] != -1:
        raise FormatError("invalid PDB DBI header")
    sym_stream = unpack("<H", dbi, 20)[0]
    records = msf.stream(sym_stream)
    result = []
    cursor = 0
    while cursor < len(records):
        length = unpack("<H", records, cursor)[0]
        end = cursor + 2 + length
        if length < 2 or end > len(records):
            raise FormatError("truncated CodeView symbol record")
        kind = unpack("<H", records, cursor + 2)[0]
        if kind == 0x110E:  # S_PUB32: flags u32, offset u32, segment u16, NUL name
            if length < 13:
                raise FormatError("truncated S_PUB32 record")
            offset, segment = unpack("<IH", records, cursor + 8)
            name_bytes = records[cursor + 14:end].split(b"\0", 1)[0]
            if name_bytes and b"\0" in records[cursor + 14:end]:
                try:
                    rva = pe.symbol_rva(segment, offset)
                except FormatError:
                    pass  # Absolute or removed section: cannot be mapped to this image.
                else:
                    clean_name = "".join(
                        " " if ord(ch) < 32 or ord(ch) == 127 else ch
                        for ch in name_bytes.decode("utf-8", "replace")
                    )
                    result.append((rva, clean_name))
        cursor = end
    return sorted(set(result))


def fetch_pdb(server: str, cache: Path, name: str, debug_id: str) -> bytes:
    if not server.startswith(("https://", "http://")):
        raise FormatError("symbol server must be an HTTP(S) URL")
    target = cache / name / debug_id / name
    if target.is_file():
        cached = target.read_bytes()
        try:
            if pdb_debug_id(cached) == debug_id.upper():
                return cached
        except FormatError:
            pass  # Ignore a malformed or stale cache entry and fetch again.
    url = server.rstrip("/") + "/" + "/".join(
        quote(part, safe="") for part in (name, debug_id, name)
    )
    with urlopen(url, timeout=30) as response:
        chunks = []
        total = 0
        while chunk := response.read(1024 * 1024):
            total += len(chunk)
            if total > 512 * 1024 * 1024:
                raise FormatError("downloaded PDB exceeds 512 MiB")
            chunks.append(chunk)
    data = b"".join(chunks)
    actual_id = pdb_debug_id(data)
    if actual_id != debug_id.upper():
        raise FormatError(
            f"PDB debug ID mismatch: expected {debug_id}, got {actual_id}"
        )
    return data


def cache_pdb(cache: Path, name: str, debug_id: str, data: bytes) -> None:
    """Atomically keep a PDB after its ID and public records were validated."""
    target = cache / name / debug_id / name
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as tmp:
        tmp.write(data)
        temporary = Path(tmp.name)
    os.replace(temporary, target)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True, help="matching PE DLL or EXE")
    parser.add_argument("--pdb", type=Path, help="local PDB (omit to use --server)")
    parser.add_argument("--server", help="HTTP(S) symbol server root")
    parser.add_argument("--cache", type=Path, default=Path("_scratch/symbol-cache"))
    parser.add_argument("--output", type=Path, required=True, help="generated Breakpad .sym")
    args = parser.parse_args(argv)
    try:
        pe = PE(args.image.read_bytes())
        if args.pdb:
            data = args.pdb.read_bytes()
        elif args.server:
            data = fetch_pdb(args.server, args.cache, pe.pdb_name, pe.debug_id)
        else:
            parser.error("provide --pdb or --server")
        publics = pdb_publics(data, pe.debug_id, pe)
        if not publics:
            raise FormatError("matching PDB contains no mappable S_PUB32 symbols")
        arch = {0x8664: "x86_64", 0x14C: "x86", 0xAA64: "arm64"}.get(pe.machine)
        if arch is None:
            raise FormatError(f"unsupported PE machine {pe.machine:#x}")
        lines = [f"MODULE windows {arch} {pe.debug_id} {pe.pdb_name}"]
        lines += [f"PUBLIC {rva:x} 0 {name}" for rva, name in publics]
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text("\n".join(lines) + "\n", encoding="utf-8")
        if args.server and not args.pdb:
            cache_pdb(args.cache, pe.pdb_name, pe.debug_id, data)
        print(f"wrote {len(publics)} public symbols to {args.output}")
        return 0
    except (OSError, FormatError) as exc:
        print(f"pdb_to_sym: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
