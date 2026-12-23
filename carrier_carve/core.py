"""carrier_carve — pluggable hidden-payload carrier decoder.

The framework gives plugins a uniform way to inspect bytes and emit
:class:`Candidate` results. Plugins do not depend on each other and can be
added by users via :func:`register_plugin`.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import pathlib
import re
from typing import Iterable

VERSION = "0.1.0"

# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
_IOC_RE = {
    "ipv4": re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "domain": re.compile(
        rb"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        rb"(?:com|net|org|cn|cc|io|top|xyz|info|ru|su|me)\b",
        re.I,
    ),
    "url": re.compile(rb"https?://[^\s\"'<>\\]+", re.I),
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_pe(data: bytes) -> bool:
    return len(data) >= 4 and data[:2] == b"MZ"


def printable_ratio(data: bytes, sample: int = 4096) -> float:
    chunk = data[:sample]
    if not chunk:
        return 0.0
    printable = sum(1 for b in chunk if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(chunk)


def preview_ascii(data: bytes, limit: int = 120) -> str:
    out = []
    for b in data[:limit]:
        out.append(chr(b) if 32 <= b < 127 else ".")
    return "".join(out)


def extract_iocs(data: bytes, limit: int = 200) -> dict:
    out = {}
    for name, rx in _IOC_RE.items():
        hits: list[str] = []
        for m in rx.findall(data):
            s = m.decode("latin-1").split("\x00")[0].strip(".,;:)")
            if name == "ipv4" and any(int(p) > 255 for p in s.split(".")):
                continue
            if s not in hits:
                hits.append(s)
                if len(hits) >= limit:
                    break
        out[name] = hits
    return out


def xor_repeating(data: bytes, key: bytes) -> bytes:
    if not key:
        return data
    klen = len(key)
    return bytes(b ^ key[i % klen] for i, b in enumerate(data))


def rc4(key: bytes, data: bytes) -> bytes:
    """Standard RC4 (KSA + PRGA)."""
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for n, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[n] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


# --------------------------------------------------------------------------- #
# result type
# --------------------------------------------------------------------------- #
@dataclasses.dataclass
class Candidate:
    plugin: str
    offset: int
    length: int
    payload: bytes
    confidence: float = 0.0
    meta: dict = dataclasses.field(default_factory=dict)
    notes: list = dataclasses.field(default_factory=list)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.payload).hexdigest()

    def to_dict(self, include_payload: bool = False) -> dict:
        d = {
            "plugin": self.plugin,
            "offset": self.offset,
            "length": self.length,
            "sha256": self.sha256,
            "confidence": round(float(self.confidence), 3),
            "is_pe": is_pe(self.payload),
            "preview_ascii": preview_ascii(self.payload),
            "meta": self.meta,
            "notes": list(self.notes),
            "iocs": extract_iocs(self.payload),
        }
        if include_payload:
            d["payload_hex"] = self.payload.hex()
        return d


# --------------------------------------------------------------------------- #
# plugin framework
# --------------------------------------------------------------------------- #
class Plugin:
    """Base class. Plugins implement :meth:`scan` and return Candidates."""

    name: str = ""
    description: str = ""

    def scan(self, data: bytes, options: dict | None = None) -> list[Candidate]:
        raise NotImplementedError

    def info(self) -> dict:
        return {"name": self.name, "description": self.description}


_REGISTRY: dict[str, Plugin] = {}


def register_plugin(plugin: Plugin) -> Plugin:
    if not plugin.name:
        raise ValueError("plugin.name must be set")
    _REGISTRY[plugin.name] = plugin
    return plugin


def unregister_plugin(name: str) -> None:
    _REGISTRY.pop(name, None)


def get_plugin(name: str) -> Plugin:
    try:
        return _REGISTRY[name]
    except KeyError as exc:
        raise KeyError(f"unknown plugin '{name}' (known: {', '.join(sorted(_REGISTRY))})") from exc


def list_plugins() -> list[dict]:
    return [p.info() for _, p in sorted(_REGISTRY.items())]


def scan_bytes(
    data: bytes,
    plugins: Iterable[str] | None = None,
    options: dict | None = None,
    min_confidence: float = 0.0,
) -> list[Candidate]:
    names = list(plugins) if plugins else sorted(_REGISTRY)
    results: list[Candidate] = []
    for name in names:
        plugin = get_plugin(name)
        for c in plugin.scan(data, options or {}):
            if c.confidence >= min_confidence:
                results.append(c)
    return results


def scan_path(
    path: str | pathlib.Path,
    plugins: Iterable[str] | None = None,
    options: dict | None = None,
    min_confidence: float = 0.0,
    recursive: bool = False,
    max_size: int | None = None,
    include_payload: bool = False,
) -> dict:
    p = pathlib.Path(path)
    files = [p] if p.is_file() else sorted(
        (f for f in (p.rglob("*") if recursive else p.iterdir()) if f.is_file())
    )
    entries = []
    for f in files:
        if max_size and f.stat().st_size > max_size:
            entries.append({"file": str(f), "size": f.stat().st_size, "skipped": "max_size",
                            "candidates": []})
            continue
        data = f.read_bytes()
        cands = scan_bytes(data, plugins=plugins, options=options, min_confidence=min_confidence)
        entries.append({
            "file": str(f),
            "size": len(data),
            "sha256": sha256(data),
            "candidates": [c.to_dict(include_payload=include_payload) for c in cands],
        })
    return {"tool": "carrier-carve", "version": VERSION, "results": entries}


# --------------------------------------------------------------------------- #
# STIX 2.1 output (indicators from extracted IOCs)
# --------------------------------------------------------------------------- #
def to_stix(candidates: list[Candidate], name: str = "carrier-carve") -> dict:
    import uuid

    ns = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
    objects = []
    for i, c in enumerate(candidates):
        iocs = extract_iocs(c.payload)
        for kind in ("url", "domain", "ipv4"):
            for val in iocs[kind]:
                pattern = {
                    "url": f"[url:value = '{val}']",
                    "domain": f"[domain-name:value = '{val}']",
                    "ipv4": f"[ipv4-addr:value = '{val}']",
                }[kind]
                oid = "indicator--" + str(uuid.uuid5(ns, f"{name}:{c.sha256}:{kind}:{val}"))
                objects.append({
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": oid,
                    "created": "2026-01-01T00:00:00.000Z",
                    "modified": "2026-01-01T00:00:00.000Z",
                    "name": f"{kind}: {val}",
                    "pattern": pattern,
                    "pattern_type": "stix",
                    "valid_from": "2026-01-01T00:00:00.000Z",
                })
    return {
        "type": "bundle",
        "id": "bundle--" + str(uuid.uuid5(ns, name)),
        "objects": objects,
    }
