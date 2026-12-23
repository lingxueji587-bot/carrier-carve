"""ehost: registry value blob [DWORD len][XOR(data, KEY32)].

Options:
  key: 32-byte hex key (default KEY32 from the SilverFox / ValleyRAT chain)
"""
from __future__ import annotations

from ..core import Candidate, Plugin, printable_ratio, xor_repeating

KEY32 = bytes.fromhex("0cab45c1ce622564c8c22cff925fa44d500d7627209e2f5479154463a9e26d9b")


def decode_ehost(blob: bytes, key: bytes = KEY32) -> dict:
    if len(blob) < 4:
        raise ValueError("ehost blob too small")
    declared = int.from_bytes(blob[:4], "little")
    plain = xor_repeating(blob[4:], key)
    return {
        "declared_len": declared,
        "payload": plain[:declared],
        "text": plain[:declared].rstrip(b"\x00").decode("utf-8", "replace"),
    }


def encode_ehost(value: bytes, key: bytes = KEY32) -> bytes:
    return len(value).to_bytes(4, "little") + xor_repeating(value, key)


class Ehost(Plugin):
    name = "ehost"
    description = "registry value blob: [DWORD len][XOR(data, key32)]"

    def scan(self, data: bytes, options: dict | None = None) -> list[Candidate]:
        options = options or {}
        key = bytes.fromhex(str(options.get("key", KEY32.hex())))
        results: list[Candidate] = []
        if len(data) < 12:
            return results
        declared = int.from_bytes(data[:4], "little")
        if declared < 4 or declared > len(data) - 4:
            return results
        try:
            r = decode_ehost(data, key)
        except ValueError:
            return results
        payload = r["payload"]
        ratio = printable_ratio(payload)
        if ratio < 0.85:
            return results
        conf = 0.6 + (0.2 if ratio > 0.95 else 0.0)
        results.append(Candidate(
            plugin=self.name, offset=4, length=len(payload), payload=payload,
            confidence=conf, meta={"declared_len": declared, "text": r["text"]},
            notes=[f"printable_ratio={ratio:.2f}"],
        ))
        return results
