"""single-byte-xor: best single-byte XOR key that makes a blob look like a PE or text.

A cheap generic fallback for obfuscated configs / shellcode stubs where the
whole blob is XORed with one key byte.  Reports at most one candidate (best
score) to keep noise low.
"""
from __future__ import annotations

from ..core import Candidate, Plugin, is_pe, printable_ratio

EVIDENCE = (b"http", b"://", b"MZ", b".exe", b".dll", b"cmd", b"powershell")


class SingleByteXor(Plugin):
    name = "single-byte-xor"
    description = "brute-force single-byte XOR producing MZ / printable text / URLs"

    def scan(self, data: bytes, options: dict | None = None) -> list[Candidate]:
        options = options or {}
        min_len = int(options.get("min_len", 32))
        if len(data) < min_len:
            return []
        sample = data[:4096]
        best = None
        for key in range(1, 256):
            dec = bytes(b ^ key for b in sample)
            ratio = printable_ratio(dec)
            hits = sum(1 for e in EVIDENCE if e in dec)
            score = ratio + 0.1 * hits
            if is_pe(dec):
                score += 0.5
            if score > 0.95 and (best is None or score > best[0]):
                best = (score, key)
        if best is None:
            return []
        _, key = best
        payload = bytes(b ^ key for b in data)
        ratio = printable_ratio(payload)
        conf = 0.35
        notes = [f"printable_ratio={ratio:.2f}", f"key=0x{key:02x}"]
        if is_pe(payload):
            conf = 0.8
            notes.append("decoded payload starts with MZ")
        elif ratio > 0.95 and any(e in payload[:4096] for e in EVIDENCE):
            conf = 0.55
        elif ratio > 0.95:
            conf = 0.4
        return [Candidate(
            plugin=self.name, offset=0, length=len(payload), payload=payload,
            confidence=conf, meta={"key": key}, notes=notes,
        )]
