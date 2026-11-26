"""Byte-level fixtures assembled from the published PE/MSF/PDB layouts."""

import struct
import tempfile
import unittest
import uuid
from io import BytesIO
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from unittest.mock import patch

from pdb_to_sym import FormatError, MSF, PE, fetch_pdb, main, pdb_publics


GUID = uuid.UUID("12345678-1234-5678-9abc-def012345678")
DEBUG_ID = GUID.hex.upper() + "1"


def pe_fixture():
    b = bytearray(0x400)
    b[:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x80)
    b[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", b, 0x84, 0x8664, 1)
    struct.pack_into("<H", b, 0x94, 0xF0)
    optional = 0x98
    struct.pack_into("<H", b, optional, 0x20B)
    struct.pack_into("<II", b, optional + 112 + 6 * 8, 0x1100, 28)
    section = optional + 0xF0
    b[section:section + 5] = b".text"
    struct.pack_into("<IIII", b, section + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<III", b, 0x300 + 12, 2, 32, 0x1120)
    struct.pack_into("<I", b, 0x300 + 24, 0x320)
    b[0x320:0x324] = b"RSDS"
    b[0x324:0x334] = GUID.bytes_le
    struct.pack_into("<I", b, 0x334, 1)
    b[0x338:0x340] = b"foo.pdb\0"
    return bytes(b)


def pdb_fixture():
    block_size = 512
    b = bytearray(block_size * 8)
    b[:32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
    # Superblock: directory block 4, block map 3, streams in 5..7.
    sym = struct.pack("<HHIIH", 18, 0x110E, 0, 0x20, 1) + b"hello\0"
    directory = struct.pack(
        "<I5I3I", 5, 0xFFFFFFFF, 28, 0xFFFFFFFF, 64, len(sym), 5, 6, 7
    )
    struct.pack_into("<6I", b, 32, 512, 1, 8, len(directory), 0, 3)
    struct.pack_into("<I", b, 3 * block_size, 4)
    b[4 * block_size:4 * block_size + len(directory)] = directory
    info = bytearray(28)
    struct.pack_into("<III", info, 0, 20000404, 0, 1)
    info[12:28] = GUID.bytes_le
    b[5 * block_size:5 * block_size + 28] = info
    dbi = bytearray(64)
    struct.pack_into("<iI", dbi, 0, -1, 20091201)
    struct.pack_into("<H", dbi, 20, 4)
    b[6 * block_size:6 * block_size + 64] = dbi
    b[7 * block_size:7 * block_size + len(sym)] = sym
    return bytes(b)


class PdbToSymTest(unittest.TestCase):
    def test_pe_rsds_and_public_symbol(self):
        pe = PE(pe_fixture())
        self.assertEqual(pe.debug_id, DEBUG_ID)
        self.assertEqual(pe.pdb_name, "foo.pdb")
        self.assertEqual(pdb_publics(pdb_fixture(), DEBUG_ID, pe), [(0x1020, "hello")])

    def test_wrong_build_is_rejected(self):
        with self.assertRaisesRegex(FormatError, "debug ID mismatch"):
            pdb_publics(pdb_fixture(), GUID.hex.upper() + "2", PE(pe_fixture()))

    def test_bad_stream_block_is_rejected(self):
        b = bytearray(pdb_fixture())
        struct.pack_into("<I", b, 3 * 512, 999)
        with self.assertRaisesRegex(FormatError, "outside the file"):
            MSF(bytes(b))

    def test_cli_writes_usable_public_record_and_caches_verified_download(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image = root / "foo.dll"
            output = root / "symbols" / "foo.sym"
            cache = root / "cache"
            image.write_bytes(pe_fixture())
            with patch("pdb_to_sym.fetch_pdb", return_value=pdb_fixture()) as fetch:
                status = main([
                    "--image", str(image), "--server", "https://symbols.example",
                    "--cache", str(cache), "--output", str(output),
                ])
            self.assertEqual(status, 0)
            fetch.assert_called_once_with(
                "https://symbols.example", cache, "foo.pdb", DEBUG_ID
            )
            self.assertEqual(
                output.read_text(encoding="utf-8"),
                f"MODULE windows x86_64 {DEBUG_ID} foo.pdb\n"
                "PUBLIC 1020 0 hello\n",
            )
            self.assertEqual(
                (cache / "foo.pdb" / DEBUG_ID / "foo.pdb").read_bytes(),
                pdb_fixture(),
            )

    def test_symbol_server_url_uses_pdb_name_and_debug_id(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch("pdb_to_sym.urlopen", return_value=BytesIO(pdb_fixture())) as open_url:
                data = fetch_pdb(
                    "https://symbols.example/root", Path(directory), "foo.pdb", DEBUG_ID
                )
            self.assertEqual(data, pdb_fixture())
            open_url.assert_called_once_with(
                f"https://symbols.example/root/foo.pdb/{DEBUG_ID}/foo.pdb",
                timeout=30,
            )

    def test_stale_cached_pdb_is_refetched(self):
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory)
            target = cache / "foo.pdb" / DEBUG_ID / "foo.pdb"
            target.parent.mkdir(parents=True)
            stale = bytearray(pdb_fixture())
            struct.pack_into("<I", stale, 5 * 512 + 8, 2)  # Wrong PDB age.
            target.write_bytes(stale)
            with patch("pdb_to_sym.urlopen", return_value=BytesIO(pdb_fixture())) as open_url:
                data = fetch_pdb("https://symbols.example", cache, "foo.pdb", DEBUG_ID)
            self.assertEqual(data, pdb_fixture())
            open_url.assert_called_once()

    def test_symbol_server_wrong_pdb_build_is_rejected(self):
        wrong = bytearray(pdb_fixture())
        struct.pack_into("<I", wrong, 5 * 512 + 8, 2)
        with tempfile.TemporaryDirectory() as directory:
            with patch("pdb_to_sym.urlopen", return_value=BytesIO(wrong)):
                with self.assertRaisesRegex(FormatError, "debug ID mismatch"):
                    fetch_pdb("https://symbols.example", Path(directory),
                              "foo.pdb", DEBUG_ID)

    def test_local_http_symbol_server_delivers_matching_pdb(self):
        expected_path = f"/foo.pdb/{DEBUG_ID}/foo.pdb"

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path != expected_path:
                    self.send_error(404)
                    return
                body = pdb_fixture()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                url = f"http://127.0.0.1:{server.server_port}"
                data = fetch_pdb(url, Path(directory), "foo.pdb", DEBUG_ID)
                self.assertEqual(data, pdb_fixture())
        finally:
            server.shutdown()
            thread.join(timeout=2)
            server.server_close()


if __name__ == "__main__":
    unittest.main()
