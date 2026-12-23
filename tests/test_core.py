"""Unit tests for carrier-carve (synthetic artifacts only, no malware)."""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from carrier_carve import scan_bytes, scan_path, list_plugins  # noqa: E402
from carrier_carve.core import rc4, xor_repeating  # noqa: E402
from carrier_carve.plugins.marker_rc4 import DEFAULT_KEY, DEFAULT_MARKER  # noqa: E402
from carrier_carve.plugins.image_tail_xor import ImageTailXor  # noqa: E402
from carrier_carve.plugins.dword_chain_xor import (  # noqa: E402
    DwordChainXor,
    encode_dword_chain,
)
from carrier_carve.plugins.ehost import Ehost, encode_ehost  # noqa: E402
from carrier_carve.plugins.tad import Tad, KEY32 as TAD_KEY32  # noqa: E402
from carrier_carve.plugins.single_byte_xor import SingleByteXor  # noqa: E402


def _by_plugin(cands, name):
    return [c for c in cands if c.plugin == name]


class TestMarkerRC4(unittest.TestCase):
    def test_roundtrip(self):
        payload = b"MZ" + b" stage2 payload http://example.com/drop " * 4
        art = b"MZ" + b"\x00" * 64 + DEFAULT_MARKER + rc4(DEFAULT_KEY, payload)
        cands = scan_bytes(art, plugins=["marker-rc4"])
        self.assertEqual(len(cands), 1)
        c = cands[0]
        self.assertEqual(c.payload, payload)
        self.assertTrue(c.to_dict()["is_pe"])
        self.assertIn("http://example.com/drop", c.to_dict()["iocs"]["url"])

    def test_no_marker(self):
        self.assertEqual(scan_bytes(b"A" * 128, plugins=["marker-rc4"]), [])


class TestImageTail(unittest.TestCase):
    def test_roundtrip(self):
        cover = b"\x89PNG\r\n\x1a\n" + bytes(range(64))
        payload = b"MZ" + b"\x90" * 200
        key = 0x5C
        ct = bytearray()
        k = key
        for b in payload:
            ct.append(b ^ k)
            k = (k + 1) & 0xFF
        art = cover + bytes(ct) + len(cover).to_bytes(4, "little") + bytes([key])
        cands = ImageTailXor().scan(art)
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].payload, payload)
        self.assertEqual(cands[0].offset, len(cover))
        self.assertEqual(cands[0].meta["key"], key)

    def test_bad_metadata(self):
        self.assertEqual(ImageTailXor().scan(b"short"), [])


class TestDwordChain(unittest.TestCase):
    def test_roundtrip(self):
        payload = b"http://example.com/a\x00\x00" + b"hello world!!" * 3
        art = encode_dword_chain(payload)
        cands = DwordChainXor().scan(art)
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].payload, payload)

    def test_non_multiple(self):
        self.assertEqual(DwordChainXor().scan(b"ABCDEF"), [])


class TestEhost(unittest.TestCase):
    def test_roundtrip(self):
        url = b"http://example.com/config"
        art = encode_ehost(url)
        cands = Ehost().scan(art)
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].payload, url)
        self.assertEqual(cands[0].meta["text"], url.decode())

    def test_tiny(self):
        self.assertEqual(Ehost().scan(b"\x00\x00"), [])


class TestTad(unittest.TestCase):
    def test_decode(self):
        payload = b"hello tad http://example.com/x" * 2
        body = xor_repeating(payload, TAD_KEY32)
        blob = body + b"\x00" * 64
        cands = Tad().scan(blob)
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].payload, payload)


class TestSingleByteXor(unittest.TestCase):
    def test_roundtrip(self):
        payload = b"http://example.com/path " * 3
        art = bytes(b ^ 0x5A for b in payload)
        cands = SingleByteXor().scan(art)
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].payload, payload)
        self.assertEqual(cands[0].meta["key"], 0x5A)


class TestFramework(unittest.TestCase):
    def test_plugins_listed(self):
        names = {p["name"] for p in list_plugins()}
        self.assertTrue({"marker-rc4", "image-tail", "dword-chain", "ehost", "tad",
                         "single-byte-xor"} <= names)

    def test_scan_path_and_cli(self):
        payload = b"MZ" + b"\x90" * 100
        cover = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
        key = 0x33
        ct = bytearray()
        k = key
        for b in payload:
            ct.append(b ^ k)
            k = (k + 1) & 0xFF
        art = cover + bytes(ct) + len(cover).to_bytes(4, "little") + bytes([key])
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "carrier.png"
            f.write_bytes(art)
            rep = scan_path(f, plugins=["image-tail"], min_confidence=0.5)
            self.assertEqual(len(rep["results"]), 1)
            self.assertEqual(len(rep["results"][0]["candidates"]), 1)

            out = pathlib.Path(td) / "report.json"
            p = subprocess.run(
                [sys.executable, "-m", "carrier_carve", "scan", str(f),
                 "--json", str(out), "--plugins", "image-tail"],
                cwd=str(REPO), capture_output=True, text=True,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            rep2 = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(len(rep2["results"][0]["candidates"]), 1)
            self.assertEqual(rep2["results"][0]["candidates"][0]["plugin"], "image-tail")


if __name__ == "__main__":
    unittest.main()
