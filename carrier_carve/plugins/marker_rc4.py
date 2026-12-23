"""marker-rc4: payload after a magic marker, RC4 encrypted.

Pattern seen in SilverFox host exe: the loader appends a stage-2 blob after a
4/8-byte marker and encrypts it with RC4. Options (all optional):
  marker: hex string of the marker (default 2dc4bace4f6afceb)
  key:    RC4 key as UTF-8 text (default NYGpuKKiU7?[0kt)
"""
from __future__ import annotations

from ..core import Candidate, Plugin, is_pe, printable_ratio, rc4

DEFAULT_MARKER = bytes.fromhex("2dc4bace4f6afceb")
DEFAULT_KEY = b"NYGpuKKiU7?[0kt"


class MarkerRC4(Plugin):
    name = "marker-rc4"
    description = "RC4-encrypted payload appended after a magic marker"

    def scan(self, data: bytes, options: dict | None = None) -> list[Candidate]:
        options = options or {}
        marker = bytes.fromhex(str(options.get("marker", DEFAULT_MARKER.hex())))
        key = str(options.get("key", DEFAULT_KEY.decode())).encode()
        results: list[Candidate] = []
        start = 0
        if not marker:
            return results
        while True:
            i = data.find(marker, start)
            if i < 0:
                break
            body = data[i + len(marker):]
            if len(body) >= 16:
                dec = rc4(key, body)
                conf = 0.35
                notes = []
                if is_pe(dec):
                    conf = 0.95
                    notes.append("decoded payload starts with MZ")
                elif printable_ratio(dec) > 0.85:
                    conf = 0.7
                    notes.append("decoded payload mostly printable")
                if b"http" in dec or b"://" in dec:
                    conf = min(0.98, conf + 0.1)
                    notes.append("decoded payload contains URL")
                results.append(Candidate(
                    plugin=self.name,
                    offset=i + len(marker),
                    length=len(body),
                    payload=dec,
                    confidence=conf,
                    meta={"marker": marker.hex(), "key_len": len(key)},
                    notes=notes,
                ))
            start = i + 1
        return results
