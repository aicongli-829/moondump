"""A minimal AMD64 minidump built from SDK structure sizes and offsets."""

import struct
import tempfile
import unittest
import uuid
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from test_pdb_to_sym import pdb_fixture
from test_x64_unwind import image_fixture
from pdb_to_sym import FormatError
from x64_stack import MiniDump, main, walk
from x64_unwind import X64Image


BASE = 0x7FF000000000


def dump_fixture():
    stack_rva = 220 + 1232
    cv_rva = stack_rva + 64
    b = bytearray(cv_rva + 32)
    b[:4] = b"MDMP"
    struct.pack_into("<II", b, 8, 2, 32)
    struct.pack_into("<III", b, 32, 3, 52, 56)    # ThreadListStream
    struct.pack_into("<III", b, 44, 4, 112, 108)  # ModuleListStream
    struct.pack_into("<I", b, 56, 1)
    thread = 60
    struct.pack_into("<I", b, thread, 123)
    struct.pack_into("<QII", b, thread + 24, 0x1000, 64, stack_rva)
    struct.pack_into("<II", b, thread + 40, 1232, 220)
    struct.pack_into("<I", b, 108, 1)
    module = 112
    struct.pack_into("<QI", b, module, BASE, 0x2000)
    struct.pack_into("<II", b, module + 76, 32, cv_rva)
    struct.pack_into("<I", b, 220 + 48, 0x0010003F)
    struct.pack_into("<Q", b, 220 + 152, 0x1000)  # RSP
    struct.pack_into("<Q", b, 220 + 160, 0)       # RBP
    struct.pack_into("<Q", b, 220 + 248, BASE + 0x1030)  # RIP
    struct.pack_into("<Q", b, stack_rva + 0x20, 0x7777)
    struct.pack_into("<Q", b, stack_rva + 0x28, 0x7FF100000500)
    b[cv_rva:cv_rva + 4] = b"RSDS"
    b[cv_rva + 4:cv_rva + 20] = uuid.UUID("12345678-1234-5678-9abc-def012345678").bytes_le
    struct.pack_into("<I", b, cv_rva + 20, 1)
    b[cv_rva + 24:cv_rva + 32] = b"foo.pdb\0"
    return bytes(b)


class X64StackTest(unittest.TestCase):
    def test_dump_to_binary_unwind_to_caller(self):
        thread, frames, reason, _ = walk(
            MiniDump(dump_fixture()), [X64Image(image_fixture())]
        )
        self.assertEqual(thread, 123)
        self.assertEqual(frames, [
            (BASE + 0x1030, "context", None),
            (0x7FF100000500, "unwind-info", 0x1028),
        ])
        self.assertIn("no exact matching supplied PE image", reason)

    def test_cli_reads_matching_pdb_for_public_name(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "crash.dmp").write_bytes(dump_fixture())
            (root / "foo.dll").write_bytes(image_fixture())
            (root / "foo.pdb").write_bytes(pdb_fixture())
            output = StringIO()
            with redirect_stdout(output):
                status = main([
                    "--dump", str(root / "crash.dmp"),
                    "--image", str(root / "foo.dll"),
                    "--pdb", str(root / "foo.pdb"),
                ])
            self.assertEqual(status, 0)
            self.assertIn("#0", output.getvalue())
            self.assertIn("unwind-info slot=0x1028", output.getvalue())

    def test_wrong_pe_build_cannot_drive_binary_unwind(self):
        image = bytearray(image_fixture())
        struct.pack_into("<I", image, 0x334, 2)  # RSDS age differs.
        with self.assertRaisesRegex(FormatError, "matches 0 dump modules"):
            walk(MiniDump(dump_fixture()), [X64Image(bytes(image))])

    def test_symbol_server_pdb_is_cached_after_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "crash.dmp").write_bytes(dump_fixture())
            (root / "foo.dll").write_bytes(image_fixture())
            output = StringIO()
            with patch("x64_stack.fetch_pdb", return_value=pdb_fixture()):
                with redirect_stdout(output):
                    status = main([
                        "--dump", str(root / "crash.dmp"),
                        "--image", str(root / "foo.dll"),
                        "--server", "https://symbols.example",
                        "--cache", str(root / "cache"),
                    ])
            self.assertEqual(status, 0)
            image = X64Image(image_fixture())
            self.assertEqual(
                (root / "cache" / "foo.pdb" / image.debug_id / "foo.pdb").read_bytes(),
                pdb_fixture(),
            )

    def test_x86_context_is_not_read_as_amd64(self):
        dump = bytearray(dump_fixture())
        struct.pack_into("<I", dump, 220 + 48, 0x0001003F)
        with self.assertRaisesRegex(FormatError, "AMD64 CONTEXT"):
            MiniDump(bytes(dump)).selected_thread()


if __name__ == "__main__":
    unittest.main()
