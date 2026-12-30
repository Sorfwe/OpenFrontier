import io
import json
import struct
import tempfile
import unittest
from pathlib import Path

from inspect_disc import ROOT, inspect
from snr2 import symbols


def module():
    return (struct.pack("<15I", 0x32524e53, 68, 0, 68, 2, 0, 0, 0, 0, 0, 0, 92, 0, 0, 0)
            + b"one\0two\0" + struct.pack("<IIHBB", 60, 0, 0, 0, 0)
            + struct.pack("<IIHBB", 64, 60, 0, 0, 0))


class Tests(unittest.TestCase):
    def test_disc(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "system.cnf").write_bytes(b"BOOT2 = cdrom0:\\TEST.00;1\r\n")
            (root / "TEST.00").write_bytes(b"\x7fELF\x01\x01" + bytes(12) + b"\x08" + bytes(33))
            (root / "a.rel").write_bytes(module())
            (root / "b.rel").write_bytes(b"other")
            (root / "c.wad").write_bytes(b"HIG!")
            result = inspect(root, {"one", "other"})
            self.assertEqual(result["boot2"], "TEST.00")
            files = {item["path"]: item for item in result["candidates"]}
            self.assertEqual(files["a.rel"]["common_imports"], ["one"])
            self.assertEqual(files["a.rel"]["common_exports"], [])
            self.assertIsNone(files["b.rel"]["signature"])
            self.assertEqual(files["c.wad"]["signature"], "HIG!")
            self.assertEqual(files["TEST.00"]["machine"], 8)
            self.assertEqual(result, inspect(root, {"one", "other"}))

    def test_symbols(self):
        self.assertEqual(symbols(io.BytesIO(module()), 92), ({"one"}, {"two"}))

    def test_disc_alignment(self):
        data = module().ljust(32768, bytes(1))
        self.assertEqual(symbols(io.BytesIO(data), len(data)), ({"one"}, {"two"}))
        with self.assertRaises(ValueError):
            symbols(io.BytesIO(data[:-1]+b"x"), len(data))

    def test_relocations(self):
        for index in [1, 2, 256]:
            data = bytearray(module())
            data[68:68] = struct.pack("<IIi", 60, (index << 8) | 4, -8)
            struct.pack_into("<II", data, 8, 1, 80)
            struct.pack_into("<I", data, 44, len(data))
            if index == 1:
                self.assertEqual(symbols(io.BytesIO(data), len(data)), ({"one"}, {"two"}))
            else:
                with self.assertRaises(ValueError):
                    symbols(io.BytesIO(data), len(data))

    def test_truncation(self):
        for n in range(92):
            with self.assertRaises(ValueError):
                symbols(io.BytesIO(module()[:n]), n)

    def test_bad_offsets(self):
        for pos in [0, 4, 8, 12, 16, 44, 52, 68, 84]:
            data = bytearray(module())
            struct.pack_into("<I", data, pos, 0xffffffff)
            with self.assertRaises(ValueError):
                symbols(io.BytesIO(data), len(data))

    def test_empty(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(inspect(directory), dict(boot2=None, extensions={}, candidates=[]))

    def test_baseline(self):
        data = json.loads((ROOT / "baseline.json").read_text(encoding="utf8"))
        self.assertEqual(sorted(set(data["shared"])), data["shared"])
        self.assertGreater(data["shared_count"], 0)
        self.assertEqual(data["shared_count"], len(data["shared"]))
        self.assertEqual({k: v["revision"] for k, v in data["references"].items()},
                         json.loads((ROOT / "sources.json").read_text()))
