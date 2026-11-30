"""Exercise untrusted input through the actual native CLI and JSON encoder."""
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class CliInputTest(unittest.TestCase):
    def test_extreme_stream_and_header_fields_never_crash(self):
        original = (ROOT / "testdata/test.dmp").read_bytes()
        directory = struct.unpack_from("<I", original, 12)[0]
        count = struct.unpack_from("<I", original, 8)[0]
        offsets = [8, 12]
        for index in range(count):
            offsets.extend([directory + index * 12 + 4, directory + index * 12 + 8])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "mutated.dmp"
            for offset in offsets:
                for value in (0x80000000, 0xFFFFFFFF):
                    with self.subTest(offset=offset, value=value):
                        data = bytearray(original)
                        struct.pack_into("<I", data, offset, value)
                        path.write_bytes(data)
                        self.run_json(str(path))

    def run_json(self, *args):
        run = subprocess.run(
            ["moon", "run", "cmd/main", "--target", "native", "--", *args, "--json"],
            cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
            check=True, timeout=60,
        )
        # json.loads also rejects any extra terminal report on stdout.
        report = json.loads(run.stdout)
        self.assertEqual(report["schema"], "moondump/v1")
        return report

    def test_errors_are_one_json_document(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "缺失💥.dmp"
            self.assertIsNotNone(self.run_json(str(path))["error"])
            self.assertIsNotNone(self.run_json(str(path), "--max-frames", "-1")["error"])
            path.write_bytes(b"not a minidump")
            self.assertIsNotNone(self.run_json(str(path))["error"])

    def test_truncated_corpus_never_panics_or_emits_invalid_json(self):
        data = (ROOT / "testdata/test.dmp").read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "转储🚀.dmp"
            for size in [0, 1, 31, 32, 43, 139, 1024, len(data) - 1]:
                with self.subTest(size=size):
                    path.write_bytes(data[:size])
                    self.run_json(str(path))

    def test_oversized_directory_count_is_reported(self):
        data = bytearray((ROOT / "testdata/test.dmp").read_bytes())
        struct.pack_into("<I", data, 8, 0xFFFFFFFF)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.dmp"
            path.write_bytes(data)
            report = self.run_json(str(path))
            self.assertIn("malformed stream-directory", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
