"""dword-chain: config table where each DWORD is XORed with a chained key.

Encoding (file order): for DWORD i, key = last byte of previous *ciphertext*
DWORD (0 for the first).  A trailing partial group is copied as-is.

This plugin reports the decoded payload when it looks like text/URLs or a JSON
blob, and can also be used explicitly with `carrier-carve decode dword-chain`.
"""
from __future__ import annotations

from ..core import Candidate, Plugin, printable_ratio


def decode_dword_chain(data: bytes) -> tuple[bytes, int]:
    out = bytearray()
    prev_last = 0
    i = 0
    while i + 4 <= len(data):
        group = data[i:i + 4]
        out += bytes(b ^ prev_last for b in group)
        prev_last = group[3]
        i += 4
    out += data[i:]
    return bytes(out), i // 4


def encode_dword_chain(data: bytes) -> bytes:
    """Inverse helper (for tests / lab use)."""
    out = bytearray()
    prev_last = 0
    i = 0
    while i + 4 <= len(data):
        group = data[i:i + 4]
        enc = bytes(b ^ prev_last for b in group)
        out += enc
        prev_last = enc[3]
        i += 4
    out += data[i:]
    return bytes(out)


class DwordChainXor(Plugin):
    name = "dword-chain"
    description = "DWORD-table XOR chain (key = last byte of previous ciphertext DWORD)"

    def scan(self, data: bytes, options: dict | None = None) -> list[Candidate]:
        results: list[Candidate] = []
        if len(data) < 16:
            return results
        dec, groups = decode_dword_chain(data)
        ratio = printable_ratio(dec)
        texty = ratio > 0.85 or b"http" in dec or b"://" in dec
        if not texty:
            return results
        conf = 0.55 + (0.25 if ratio > 0.9 else 0.0)
        notes = [f"printable_ratio={ratio:.2f}"]
        results.append(Candidate(
            plugin=self.name, offset=0, length=len(data), payload=dec,
            confidence=conf, meta={"groups": groups}, notes=notes,
        ))
        return results
