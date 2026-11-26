#!/usr/bin/env python3
"""One-frame Windows x64 PE .pdata/.xdata unwinder.

Reads version-1 UNWIND_INFO from the matching image and stack values from a
caller-supplied reader. It covers prolog/body instructions and common epilogs;
unrecognized instructions fail rather than manufacturing a return address.
The caller is responsible for supplying the exact image and captured stack.

Source: Microsoft Learn, "x64 exception handling" (RUNTIME_FUNCTION,
UNWIND_INFO, UNWIND_CODE, and unwind procedure).
"""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Callable

from pdb_to_sym import FormatError, PE, unpack


REGS = (
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
)


@dataclass(frozen=True)
class Step:
    rip: int
    rsp: int
    registers: dict[str, int]
    return_slot: int
    source: str


class X64Image(PE):
    def __init__(self, data: bytes):
        super().__init__(data, require_rsds=False)
        if self.machine != 0x8664:
            raise FormatError("x64 unwind requires an AMD64 PE image")
        pe = unpack("<I", data, 0x3C)[0]
        optional = pe + 24
        self.exception_rva, self.exception_size = unpack(
            "<II", data, optional + 112 + 3 * 8
        )
        if self.exception_size % 12:
            raise FormatError("malformed PE exception directory size")

    def runtime_function(self, pc_rva: int) -> tuple[int, int, int] | None:
        if self.exception_size == 0:
            return None
        offset = self.file_offset(self.exception_rva, self.exception_size)
        for pos in range(offset, offset + self.exception_size, 12):
            begin, end, unwind_rva = unpack("<III", self.data, pos)
            if begin <= pc_rva < end:
                if begin == end or unwind_rva == 0:
                    raise FormatError("invalid RUNTIME_FUNCTION entry")
                return begin, end, unwind_rva
        return None

    def code(self, rva: int, length: int) -> bytes:
        pos = self.file_offset(rva, length)
        return self.data[pos:pos + length]

    def unwind_record(self, rva: int):
        pos = self.file_offset(rva, 4)
        header, prolog, count, frame = unpack("<BBBB", self.data, pos)
        version, flags = header & 7, header >> 3
        if version != 1 or flags & ~7:
            raise FormatError(f"unsupported UNWIND_INFO version/flags at {rva:#x}")
        if flags & 4 and flags & 3:
            raise FormatError("chained UNWIND_INFO also declares a handler")
        code_pos = self.file_offset(rva + 4, count * 2) if count else pos + 4
        raw = self.data[code_pos:code_pos + count * 2]
        codes = []
        i = 0
        previous_offset = 256
        while i < count:
            code_offset, packed = raw[i * 2:i * 2 + 2]
            if code_offset > prolog or code_offset > previous_offset:
                raise FormatError("UNWIND_CODE offsets are outside or out of prolog order")
            previous_offset = code_offset
            op, info = packed & 15, packed >> 4
            extra = 0
            if op in (1, 4, 8):
                extra = 2 if op == 1 and info == 1 else 1
            elif op in (5, 9):
                extra = 2
            if i + extra >= count:
                raise FormatError("truncated UNWIND_CODE operand")
            operands = raw[(i + 1) * 2:(i + extra + 1) * 2]
            value = int.from_bytes(operands, "little") if operands else 0
            codes.append((code_offset, op, info, value))
            i += 1 + extra
        chained = None
        if flags & 4:
            tail_rva = rva + 4 + ((count + 1) & ~1) * 2
            tail = self.file_offset(tail_rva, 12)
            chained = unpack("<III", self.data, tail)
        return prolog, frame & 15, frame >> 4, codes, chained


def _read_stack(read_u64: Callable[[int], int | None], address: int) -> int:
    if address < 0 or address > 0xFFFFFFFFFFFFFFFF - 8:
        raise FormatError("stack address overflow")
    value = read_u64(address)
    if value is None or not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise FormatError(f"stack slot {address:#x} was not captured")
    return value


def _epilog(
    image: X64Image, pc_rva: int, end_rva: int,
    regs: dict[str, int], read_u64: Callable[[int], int | None],
) -> Step | None:
    """Simulate a common x64 epilog from its current instruction to RET.

    Accepted forms: ADD RSP, imm8/imm32; LEA RSP,[RBP/R13+disp8/disp32];
    POP nonvolatile GPR; RET. Other control transfers are left to the normal
    UNWIND_INFO path only if they are not recognizably an epilog prefix.
    """
    try:
        code = image.code(pc_rva, min(64, end_rva - pc_rva))
    except FormatError:
        return None
    if not code:
        return None
    work = dict(regs)
    i = 0
    started = False
    while i < len(code):
        remain = code[i:]
        if remain.startswith(b"\x48\x83\xc4") and len(remain) >= 4:
            work["rsp"] += remain[3]
            i += 4
        elif remain.startswith(b"\x48\x81\xc4") and len(remain) >= 7:
            work["rsp"] += struct.unpack_from("<I", remain, 3)[0]
            i += 7
        elif (len(remain) >= 4 and
              remain[:2] in (b"\x48\x8d", b"\x49\x8d") and
              remain[2] == 0x65):
            frame_reg = "r13" if remain[0] == 0x49 else "rbp"
            if frame_reg not in work:
                raise FormatError("epilog frame register is unavailable")
            work["rsp"] = work[frame_reg] + struct.unpack_from("<b", remain, 3)[0]
            i += 4
        elif (len(remain) >= 7 and
              remain[:2] in (b"\x48\x8d", b"\x49\x8d") and
              remain[2] == 0xA5):
            frame_reg = "r13" if remain[0] == 0x49 else "rbp"
            if frame_reg not in work:
                raise FormatError("epilog frame register is unavailable")
            work["rsp"] = work[frame_reg] + struct.unpack_from("<i", remain, 3)[0]
            i += 7
        else:
            if (remain.startswith((b"\x48\x8d", b"\x48\x81\xc4",
                                   b"\x48\x83\xc4")) or
                    remain[0] in (0xC2, 0xE9, 0xEB) or
                    (len(remain) >= 2 and remain[0] == 0xFF and
                     ((remain[1] >> 3) & 7) in (4, 5))):
                raise FormatError("unsupported x64 epilog instruction")
            rex = 0
            if 0x40 <= remain[0] <= 0x4F and len(remain) >= 2:
                rex = remain[0]
            op = remain[1] if rex else remain[0]
            if 0x58 <= op <= 0x5F:
                reg = (op - 0x58) + (8 if rex & 1 else 0)
                if reg == 4:
                    raise FormatError("POP RSP in epilog is unsupported")
                work[REGS[reg]] = _read_stack(read_u64, work["rsp"])
                work["rsp"] += 8
                i += 2 if rex else 1
            elif op == 0xC3 and not rex:
                slot = work["rsp"]
                rip = _read_stack(read_u64, slot)
                work["rsp"] += 8
                return Step(rip, work["rsp"], work, slot, "epilog")
            else:
                if started:
                    raise FormatError("incomplete or unsupported x64 epilog")
                return None
        started = True
        if i > 48:
            raise FormatError("x64 epilog exceeds the supported length")
    if started:
        raise FormatError("truncated x64 epilog")
    return None


def unwind_one(
    image: X64Image,
    pc_rva: int,
    registers: dict[str, int],
    read_u64: Callable[[int], int | None],
) -> Step:
    """Recover one caller from a matching x64 image and captured stack."""
    if "rsp" not in registers:
        raise FormatError("RSP is unavailable")
    entry = image.runtime_function(pc_rva)
    regs = dict(registers)
    if entry is None:
        slot = regs["rsp"]
        rip = _read_stack(read_u64, slot)
        regs["rsp"] += 8
        return Step(rip, regs["rsp"], regs, slot, "leaf")
    begin, end, unwind_rva = entry
    epilog = _epilog(image, pc_rva, end, regs, read_u64)
    if epilog is not None:
        return epilog
    seen = set()
    first = True
    while True:
        if unwind_rva in seen or len(seen) >= 8:
            raise FormatError("cyclic or too-deep chained UNWIND_INFO")
        seen.add(unwind_rva)
        prolog, frame_reg, frame_off, codes, chained = image.unwind_record(unwind_rva)
        pc_offset = pc_rva - begin
        frame_base = None
        if frame_reg:
            reg = REGS[frame_reg]
            if reg not in regs:
                raise FormatError(f"frame register {reg} is unavailable")
            frame_base = regs[reg] - frame_off * 16
        for code_offset, op, info, value in codes:
            if first and pc_offset < prolog and code_offset > pc_offset:
                continue  # This prolog operation has not executed yet.
            rsp = regs["rsp"]
            if op == 0:  # UWOP_PUSH_NONVOL
                regs[REGS[info]] = _read_stack(read_u64, rsp)
                regs["rsp"] = rsp + 8
            elif op == 1:  # UWOP_ALLOC_LARGE
                if info not in (0, 1):
                    raise FormatError("invalid UWOP_ALLOC_LARGE op info")
                regs["rsp"] = rsp + (value * 8 if info == 0 else value)
            elif op == 2:  # UWOP_ALLOC_SMALL
                regs["rsp"] = rsp + info * 8 + 8
            elif op == 3:  # UWOP_SET_FPREG
                if frame_base is None or info != 0:
                    raise FormatError("invalid UWOP_SET_FPREG")
                regs["rsp"] = frame_base
            elif op in (4, 5):  # UWOP_SAVE_NONVOL(_FAR)
                base = frame_base if frame_base is not None else rsp
                regs[REGS[info]] = _read_stack(
                    read_u64, base + (value * 8 if op == 4 else value)
                )
            elif op in (8, 9):  # XMM restores do not affect RIP/RSP/GPRs.
                pass
            elif op == 10:  # UWOP_PUSH_MACHFRAME
                if info not in (0, 1):
                    raise FormatError("invalid UWOP_PUSH_MACHFRAME op info")
                slot = rsp + (8 if info else 0)
                rip = _read_stack(read_u64, slot)
                old_rsp = _read_stack(read_u64, slot + 24)
                if old_rsp <= registers["rsp"]:
                    raise FormatError("machine frame did not increase RSP")
                regs["rsp"] = old_rsp
                return Step(rip, old_rsp, regs, slot, "machine-frame")
            else:
                raise FormatError(f"unsupported x64 unwind opcode {op}")
            if regs["rsp"] > 0xFFFFFFFFFFFFFFFF:
                raise FormatError("unwound RSP overflow")
        if chained is None:
            break
        begin, end, unwind_rva = chained
        first = False
    slot = regs["rsp"]
    rip = _read_stack(read_u64, slot)
    regs["rsp"] += 8
    if regs["rsp"] <= registers["rsp"]:
        raise FormatError("UNWIND_INFO did not increase RSP")
    return Step(rip, regs["rsp"], regs, slot, "unwind-info")
