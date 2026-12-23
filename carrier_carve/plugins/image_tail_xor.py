"""image-tail: payload hidden at the tail of an image file.

Layout: [cover][payload][u32 little-endian offset][u8 key]
payload[i] = cipher[offset + i] ^ ((key + i) & 0xFF)

Options:
  min_payload: int (default 16) - ignore shorter payloads
"""
from __future__ import annotations

from ..core import Candidate, Plugin, is_pe, printable_ratio


class ImageTailXor(Plugin):
    name = "image-tail"
    description = "rolling-XOR payload at the tail of an image with [u32 offset][u8 key] metadata"

    def scan(self, data: bytes, options: dict | None = None) -> list[Candidate]:
        options = options or {}
        min_payload = int(options.get("min_payload", 16))
        results: list[Candidate] = []
        if len(data) < 5 + min_payload:
            return results
        offset = int.from_bytes(data[-5:-1], "little")
        key = data[-1]
        if not (0 < offset < len(data) - 5):
            return results
        body = data[offset:-5]
        if len(body) < min_payload:
            return results
        k = key
        dec = bytearray(len(body))
        for i in range(len(body)):
            dec[i] = body[i] ^ k
            k = (k + 1) & 0xFF
        dec_b = bytes(dec)
        conf = 0.15
        notes = []
        if is_pe(dec_b):
            conf = 0.9
            notes.append("decoded payload starts with MZ")
        elif printable_ratio(dec_b) > 0.85:
            conf = 0.5
            notes.append("decoded payload mostly printable")
        if conf < 0.3 and len(dec_b) < 64:
            return results
        results.append(Candidate(
            plugin=self.name, offset=offset, length=len(body), payload=dec_b,
            confidence=conf, meta={"key": key}, notes=notes,
        ))
        return results
