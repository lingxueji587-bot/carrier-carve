"""/tad: XOR(body, KEY32) + 64-byte Ed25519 signature.

Options:
  key: 32-byte hex key (default KEY32)
  body_len: if the blob has no signature, not used — signature is always last 64 bytes
"""
from __future__ import annotations

import hashlib

from ..core import Candidate, Plugin, is_pe, printable_ratio, xor_repeating

KEY32 = bytes.fromhex("0cab45c1ce622564c8c22cff925fa44d500d7627209e2f5479154463a9e26d9b")


def decode_tad(blob: bytes, key: bytes = KEY32) -> dict:
    if len(blob) <= 64:
        raise ValueError("tad blob too small")
    body, sig = blob[:-64], blob[-64:]
    payload = xor_repeating(body, key)
    info = {
        "payload": payload,
        "body_len": len(body),
        "sig_len": len(sig),
        "signature_valid": None,
        "note": "signature verification needs cryptography",
    }
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except Exception:  # optional
        return info
    try:
        pub = Ed25519PublicKey.from_public_bytes(key)
        pub.verify(sig, hashlib.sha256(body).digest())
        info["signature_valid"] = True
        info["note"] = "Ed25519 over SHA-256(body) OK"
    except Exception as exc:  # invalid signature / bad key
        info["signature_valid"] = False
        info["note"] = f"Ed25519 verification failed: {exc}"
    return info


class Tad(Plugin):
    name = "tad"
    description = "XOR(body, key32) + 64-byte Ed25519 signature (config response)"

    def scan(self, data: bytes, options: dict | None = None) -> list[Candidate]:
        options = options or {}
        key = bytes.fromhex(str(options.get("key", KEY32.hex())))
        results: list[Candidate] = []
        if len(data) <= 64:
            return results
        try:
            r = decode_tad(data, key)
        except ValueError:
            return results
        payload = r["payload"]
        ratio = printable_ratio(payload)
        conf = 0.0
        notes = [r["note"]]
        if r["signature_valid"] is True:
            conf = 0.98
            notes.append("signature verified")
        elif is_pe(payload):
            conf = 0.6
            notes.append("decoded payload starts with MZ")
        elif ratio > 0.85 or b"http" in payload:
            conf = 0.45
            notes.append(f"printable_ratio={ratio:.2f}")
        if conf == 0.0:
            return results
        results.append(Candidate(
            plugin=self.name, offset=0, length=len(payload), payload=payload,
            confidence=conf,
            meta={"body_len": r["body_len"], "signature_valid": r["signature_valid"]},
            notes=notes,
        ))
        return results
