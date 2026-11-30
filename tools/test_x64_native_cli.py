"""End-to-end native MoonBit PE unwind against hand-authored dump/PE bytes."""

from pathlib import Path
import json
import struct
import subprocess
import tempfile
import unittest

from test_x64_stack import BASE, dump_fixture
from test_x64_unwind import image_fixture
from test_pdb_to_sym import pdb_fixture
from pdb_to_sym import main as convert_pdb


ROOT = Path(__file__).resolve().parents[1]


def complete_dump(data: bytes) -> bytes:
    """Add SDK MemoryList and SystemInfo streams to the minimal walker fixture."""
    b = bytearray(data)
    memory_at = len(b)
    stack_start, stack_size, stack_rva = struct.unpack_from("<QII", b, 60 + 24)
    b += struct.pack("<IQII", 1, stack_start, stack_size, stack_rva)
    system_at = len(b)
    b += bytes(56)
    struct.pack_into("<H", b, system_at, 9)  # PROCESSOR_ARCHITECTURE_AMD64.
    directory_at = len(b)
    b += b[32:56]
    b += struct.pack("<III", 5, 20, memory_at)
    b += struct.pack("<III", 7, 56, system_at)
    struct.pack_into("<II", b, 8, 4, directory_at)
    return bytes(b)


def run_cli(dump: bytes, image: bytes, *, as_json: bool = False) -> str:
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory)
        (folder / "crash.dmp").write_bytes(complete_dump(dump))
        (folder / "foo.dll").write_bytes(image)
        argv = ["moon", "run", "cmd/main", "--target", "native", "--",
                str(folder / "crash.dmp"), "--image", str(folder / "foo.dll"),
                "--no-scan"]
        if as_json:
            argv.append("--json")
        run = subprocess.run(
            argv,
            cwd=ROOT, text=True, encoding="utf-8", capture_output=True,
            check=True, timeout=60,
        )
        return run.stdout


class NativeX64CliTest(unittest.TestCase):
    def test_epilog_minimum_signed_displacement_does_not_overflow(self):
        image = bytearray(image_fixture())
        image[0x250:0x258] = b"\x48\x8d\xa5\x00\x00\x00\x80\xc3"
        dump = bytearray(dump_fixture())
        struct.pack_into("<Q", dump, 220 + 248, BASE + 0x1050)
        struct.pack_into("<Q", dump, 220 + 160, 0x80001028)
        struct.pack_into("<Q", dump, 220 + 1232 + 0x28, BASE + 0x1030)
        report = json.loads(run_cli(bytes(dump), bytes(image), as_json=True))
        frame = report["stacks"]["items"]["items"][0]["frames"][1]
        self.assertEqual(frame["kind"], "unwind-info")
        self.assertEqual(frame["ip"], "0x7ff000001030")
        self.assertEqual(frame["stack_slot"], "0x1028")

    def test_converted_pdb_public_is_resolved_by_moonbit_cli(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image = root / "foo.dll"
            pdb = root / "foo.pdb"
            symbols = root / "symbols" / "foo.sym"
            dump = root / "crash.dmp"
            image.write_bytes(image_fixture())
            pdb.write_bytes(pdb_fixture())
            dump.write_bytes(complete_dump(dump_fixture()))
            self.assertEqual(convert_pdb([
                "--image", str(image), "--pdb", str(pdb), "--output", str(symbols)
            ]), 0)
            run = subprocess.run([
                "moon", "run", "cmd/main", "--target", "native", "--", str(dump),
                "--symbols", str(symbols.parent), "--json", "--no-scan",
            ], cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                check=True, timeout=60)
            report = json.loads(run.stdout)
            frame = report["stacks"]["items"]["items"][0]["frames"][0]
            self.assertEqual(frame["symbol"]["name"], "hello")
            self.assertEqual(frame["symbol"]["kind"], "public")

    def test_oversized_codeview_record_cannot_authorize_binary_unwind(self):
        image = bytearray(image_fixture())
        struct.pack_into("<I", image, 0x310, 0xFFFFFFF8)
        dump = bytearray(dump_fixture())
        struct.pack_into("<Q", dump, 220 + 1232 + 0x28, BASE + 0x1050)
        report = json.loads(run_cli(bytes(dump), bytes(image), as_json=True))
        frames = report["stacks"]["items"]["items"][0]["frames"]
        self.assertFalse(any(f["kind"] == "unwind-info" for f in frames[1:]))

    def test_unsupported_version_and_chain_cycle_cannot_emit_caller(self):
        for version in (2, 0x21):
            with self.subTest(version=version):
                image = bytearray(image_fixture())
                image[0x360:0x364] = bytes([version, 0, 0, 0])
                if version == 0x21:
                    # CHAININFO refers to this same record; must terminate.
                    struct.pack_into("<III", image, 0x364, 0x1020, 0x1080, 0x1160)
                report = json.loads(run_cli(dump_fixture(), bytes(image), as_json=True))
                frames = report["stacks"]["items"]["items"][0]["frames"]
                self.assertFalse(any(f["kind"] == "unwind-info" for f in frames[1:]))

    def test_missing_return_slot_cannot_emit_binary_caller(self):
        dump = bytearray(dump_fixture())
        # Rule needs slot 0x1028, outside the captured 8-byte stack.
        struct.pack_into("<I", dump, 60 + 32, 8)
        report = json.loads(run_cli(bytes(dump), image_fixture(), as_json=True))
        frames = report["stacks"]["items"]["items"][0]["frames"]
        self.assertFalse(any(f["kind"] == "unwind-info" for f in frames[1:]))

    def test_matching_pe_unwinds_without_scan_or_frame_pointer(self):
        dump = bytearray(dump_fixture())
        stack_rva = 220 + 1232
        struct.pack_into("<Q", dump, stack_rva + 0x28, BASE + 0x1050)
        output = run_cli(bytes(dump), image_fixture())
        self.assertRegex(output, r"#1\s+0x7ff000001050\s+unwind-info\s+slot 0x1028")
        self.assertNotIn("  scan  slot", output)

    def test_wrong_rsds_age_cannot_drive_binary_unwind(self):
        image = bytearray(image_fixture())
        struct.pack_into("<I", image, 0x334, 2)
        output = run_cli(dump_fixture(), bytes(image))
        self.assertNotIn("unwind-info  slot", output)

    def test_epilog_uses_current_rsp_and_pop(self):
        dump = bytearray(dump_fixture())
        stack_rva = 220 + 1232
        struct.pack_into("<Q", dump, 220 + 248, BASE + 0x1050)
        struct.pack_into("<Q", dump, stack_rva + 0x28, BASE + 0x1030)
        output = run_cli(bytes(dump), image_fixture())
        self.assertRegex(output, r"#1\s+0x7ff000001030\s+unwind-info\s+slot 0x1028")

    def test_partial_prolog_uses_only_executed_codes(self):
        dump = bytearray(dump_fixture())
        stack_rva = 220 + 1232
        struct.pack_into("<Q", dump, 220 + 248, BASE + 0x1022)
        struct.pack_into("<Q", dump, stack_rva + 0x00, 0x7777)
        struct.pack_into("<Q", dump, stack_rva + 0x08, BASE + 0x1050)
        output = run_cli(bytes(dump), image_fixture())
        self.assertRegex(output, r"#1\s+0x7ff000001050\s+unwind-info\s+slot 0x1008")

    def test_large_allocation_uses_extra_unwind_code_slot(self):
        image = bytearray(image_fixture())
        image[0x360:0x368] = bytes([1, 4, 2, 0, 4, 0x01, 0x40, 0])
        dump = bytearray(dump_fixture())
        new_stack = len(dump)
        dump.extend(bytes(0x300))
        struct.pack_into("<QII", dump, 60 + 24, 0x1000, 0x300, new_stack)
        struct.pack_into("<Q", dump, new_stack + 0x200, BASE + 0x1050)
        output = run_cli(bytes(dump), bytes(image))
        self.assertRegex(output, r"#1\s+0x7ff000001050\s+unwind-info\s+slot 0x1200")

    def test_chained_unwind_info_applies_primary_rule(self):
        image = bytearray(image_fixture())
        image[0x360:0x364] = bytes([0x21, 0, 0, 0])
        struct.pack_into("<III", image, 0x364, 0x1020, 0x1080, 0x1180)
        image[0x380:0x388] = bytes([1, 4, 1, 0, 4, 0x32, 0, 0])
        dump = bytearray(dump_fixture())
        struct.pack_into("<Q", dump, 220 + 1232 + 0x20, BASE + 0x1050)
        output = run_cli(bytes(dump), bytes(image))
        self.assertRegex(output, r"#1\s+0x7ff000001050\s+unwind-info\s+slot 0x1020")

    def test_json_reports_same_binary_frame(self):
        dump = bytearray(dump_fixture())
        struct.pack_into("<Q", dump, 220 + 1232 + 0x28, BASE + 0x1050)
        report = json.loads(run_cli(bytes(dump), image_fixture(), as_json=True))
        frames = report["stacks"]["items"]["items"][0]["frames"]
        self.assertEqual(frames[1]["kind"], "unwind-info")
        self.assertEqual(frames[1]["ip"], "0x7ff000001050")
        self.assertEqual(frames[1]["stack_slot"], "0x1028")

    def test_machine_frame_reads_rip_and_old_rsp_from_declared_slots(self):
        image = bytearray(image_fixture())
        image[0x360:0x368] = bytes([1, 4, 1, 0, 4, 0x0A, 0, 0])
        dump = bytearray(dump_fixture())
        stack_rva = 220 + 1232
        struct.pack_into("<Q", dump, stack_rva, BASE + 0x1050)
        struct.pack_into("<Q", dump, stack_rva + 24, 0x1030)
        output = run_cli(bytes(dump), bytes(image))
        self.assertRegex(output, r"#1\s+0x7ff000001050\s+unwind-info\s+slot 0x1000")


if __name__ == "__main__":
    unittest.main()
