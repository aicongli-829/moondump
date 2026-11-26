"""Hand-authored PE .pdata/.xdata and stack values for x64 unwind rules."""

import struct
import unittest

from pdb_to_sym import FormatError
from test_pdb_to_sym import pe_fixture
from x64_unwind import X64Image, unwind_one


def image_fixture():
    b = bytearray(pe_fixture())
    optional = 0x98
    struct.pack_into("<II", b, optional + 112 + 3 * 8, 0x1140, 12)
    struct.pack_into("<III", b, 0x340, 0x1020, 0x1080, 0x1160)
    # Version 1, prolog 6 bytes, two UNWIND_CODE slots, no frame register.
    # Descending prolog offsets: ALLOC_SMALL 32 bytes, PUSH_NONVOL RBP.
    b[0x360:0x368] = bytes([1, 6, 2, 0, 4, 0x32, 1, 0x50])
    # A body instruction and a legal epilog: add rsp,32; pop rbp; ret.
    b[0x230] = 0x90
    b[0x250:0x256] = b"\x48\x83\xc4\x20\x5d\xc3"
    return bytes(b)


class X64UnwindTest(unittest.TestCase):
    def setUp(self):
        self.image = X64Image(image_fixture())
        self.stack = {0x1020: 0x7777, 0x1028: 0x7FF000005000}
        self.read = self.stack.get

    def test_body_restores_rsp_rbp_and_return_address(self):
        step = unwind_one(
            self.image, 0x1030, {"rsp": 0x1000, "rbp": 0}, self.read
        )
        self.assertEqual(step.source, "unwind-info")
        self.assertEqual((step.rip, step.rsp, step.return_slot),
                         (0x7FF000005000, 0x1030, 0x1028))
        self.assertEqual(step.registers["rbp"], 0x7777)

    def test_partial_prolog_applies_only_executed_operations(self):
        self.stack[0x1000] = 0x7777
        self.stack[0x1008] = 0x7FF000005000
        step = unwind_one(
            self.image, 0x1022, {"rsp": 0x1000, "rbp": 0}, self.read
        )
        self.assertEqual((step.rip, step.rsp, step.return_slot),
                         (0x7FF000005000, 0x1010, 0x1008))

    def test_epilog_uses_current_rsp(self):
        step = unwind_one(
            self.image, 0x1050, {"rsp": 0x1000, "rbp": 0}, self.read
        )
        self.assertEqual(step.source, "epilog")
        self.assertEqual((step.rip, step.rsp), (0x7FF000005000, 0x1030))

    def test_epilog_can_restore_rsp_from_r13_frame_register(self):
        image = bytearray(image_fixture())
        # LEA RSP,[R13+16]; POP RBP; RET.
        image[0x250:0x256] = b"\x49\x8d\x65\x10\x5d\xc3"
        step = unwind_one(X64Image(bytes(image)), 0x1050,
                          {"rsp": 0x1000, "r13": 0x1010}, self.read)
        self.assertEqual((step.rip, step.rsp, step.return_slot),
                         (0x7FF000005000, 0x1030, 0x1028))

    def test_truncated_stack_stops(self):
        with self.assertRaisesRegex(FormatError, "not captured"):
            unwind_one(self.image, 0x1030, {"rsp": 0x1000}, lambda _: None)

    def test_partial_epilog_cannot_fall_back_to_body_rule(self):
        image = bytearray(image_fixture())
        image[0x230:0x235] = b"\x48\x83\xc4\x20\x90"
        with self.assertRaisesRegex(FormatError, "incomplete or unsupported x64 epilog"):
            unwind_one(X64Image(bytes(image)), 0x1030,
                       {"rsp": 0x1000, "rbp": 0}, self.read)

    def test_alloc_large_uses_extra_code_slot(self):
        image = bytearray(image_fixture())
        # UWOP_ALLOC_LARGE form 0: next u16 records 0x200 / 8.
        image[0x360:0x368] = bytes([1, 4, 2, 0, 4, 0x01, 0x40, 0])
        stack = {0x1200: 0x7FF000005000}
        step = unwind_one(X64Image(bytes(image)), 0x1030,
                          {"rsp": 0x1000}, stack.get)
        self.assertEqual((step.rip, step.rsp, step.return_slot),
                         (0x7FF000005000, 0x1208, 0x1200))

    def test_save_nonvolatile_restores_register_from_frame_slot(self):
        image = bytearray(image_fixture())
        # SAVE_NONVOL RBX at RSP+16, then ALLOC_SMALL 32.
        image[0x360:0x36A] = bytes([1, 8, 3, 0, 8, 0x34, 2, 0, 4, 0x32])
        stack = {0x1010: 0xBEEF, 0x1020: 0x7FF000005000}
        step = unwind_one(X64Image(bytes(image)), 0x1030,
                          {"rsp": 0x1000, "rbx": 0}, stack.get)
        self.assertEqual(step.registers["rbx"], 0xBEEF)
        self.assertEqual((step.rsp, step.return_slot), (0x1028, 0x1020))

    def test_frame_register_resets_rsp_before_allocation_restore(self):
        image = bytearray(image_fixture())
        # FrameRegister=RBP, offset=16; SET_FPREG, ALLOC 32, PUSH RBP.
        image[0x360:0x36A] = bytes([1, 8, 3, 0x15, 8, 0x03, 4, 0x32, 1, 0x50])
        stack = {0x1020: 0x7777, 0x1028: 0x7FF000005000}
        step = unwind_one(X64Image(bytes(image)), 0x1030,
                          {"rsp": 0x1000, "rbp": 0x1010}, stack.get)
        self.assertEqual(step.registers["rbp"], 0x7777)
        self.assertEqual((step.rsp, step.return_slot), (0x1030, 0x1028))

    def test_chained_record_applies_primary_unwind_codes(self):
        image = bytearray(image_fixture())
        image[0x360:0x364] = bytes([0x21, 0, 0, 0])  # CHAININFO, no local codes.
        struct.pack_into("<III", image, 0x364, 0x1020, 0x1080, 0x1180)
        image[0x380:0x388] = bytes([1, 4, 1, 0, 4, 0x32, 0, 0])
        stack = {0x1020: 0x7FF000005000}
        step = unwind_one(X64Image(bytes(image)), 0x1030,
                          {"rsp": 0x1000}, stack.get)
        self.assertEqual((step.rip, step.rsp, step.return_slot),
                         (0x7FF000005000, 0x1028, 0x1020))


if __name__ == "__main__":
    unittest.main()
