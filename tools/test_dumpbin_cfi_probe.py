"""Independent dumpbin text rows must select only real function entries."""

import unittest

from dumpbin_cfi_probe import cfi_probe, records
from test_x64_unwind import image_fixture
from x64_unwind import X64Image


class DumpbinCfiProbeTest(unittest.TestCase):
    def test_scope_table_rows_are_not_function_headers(self):
        output = (
            "  00000000 00001020 00001080 00001160\n"
            "    Size of prologue: 0x04\n"
            "    Count of codes: 1\n"
            "    Unwind codes:\n"
            "      04: ALLOC_SMALL, size=0x20\n"
            "      00001030 00001040 00008000 00001040\n"
        )
        rows = list(records(output))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["begin"], 0x1020)
        image = bytearray(image_fixture())
        image[0x360:0x368] = bytes([1, 4, 1, 0, 4, 0x32, 0, 0])
        self.assertEqual(
            cfi_probe(X64Image(bytes(image)), rows, 0x1030),
            "STACK CFI INIT 1030 1 .cfa: $rsp 40 + .ra: .cfa 8 - ^",
        )


if __name__ == "__main__":
    unittest.main()
