# carrier-carve

[![ci](https://github.com/lingxueji587-bot/carrier-carve/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/carrier-carve/actions/workflows/ci.yml)

Pluggable decoder for hidden payloads carried in files: RC4 payloads after a
magic marker, rolling-XOR payloads at the tail of an image, DWORD-chain XOR
config tables, XOR-encoded registry blobs and signed config responses.

The tool only transforms bytes **you** supply — no malware is embedded or
downloaded. It is meant for incident-response triage, malware analysis labs and
CTF-style carving.

## Install

```bash
# from a checkout
python -m pip install -e ".[verify]"     # cryptography enables Ed25519 check for /tad
# or run without installing
python -m carrier_carve --version
```

## Quick start

```bash
# list plugins
carrier-carve plugins

# scan one file or a directory with every plugin, write JSON + decode payloads
carrier-carve scan ./samples --recursive --json report.json --out-dir decoded/

# run one plugin explicitly with custom parameters
carrier-carve decode marker-rc4 host.exe --out tail.bin
carrier-carve decode tad tad.bin --out payload.bin

# feed everything into STIX 2.1 (indicators from extracted IOCs)
carrier-carve scan ./samples --stix out.stix.json

# include payload_hex in the JSON report
carrier-carve scan ./samples --include-payload --json report.json
```

Library use:

```python
from carrier_carve import scan_bytes, scan_path

cands = scan_bytes(open("host.exe", "rb").read(), plugins=["marker-rc4"])
for c in cands:
    print(c.plugin, c.confidence, c.sha256, c.to_dict()["iocs"])
```

## Built-in plugins

| Name | Carrier | Decoding | Confidence drivers |
|---|---|---|---|
| `marker-rc4` | payload appended after a marker (default `2d c4 ba ce 4f 6a fc eb`) | RC4 with the configured key (default `NYGpuKKiU7?[0kt`) | PE magic, printable text, URL |
| `image-tail` | `[cover][payload][u32 LE offset][u8 key]` at end of file | `payload[i] ^= (key + i) & 0xFF` | PE magic, printable text |
| `dword-chain` | DWORD table (4-byte groups, tail kept as-is) | each DWORD XOR last byte of previous **ciphertext** DWORD | printable text / URL |
| `ehost` | `[DWORD len][XOR(url, KEY32)]` registry value | repeating XOR with 32-byte key | printable text |
| `tad` | `/tad` response: `XOR(body, KEY32) + 64-byte Ed25519 sig` | repeating XOR, optional signature verify | signature OK, PE, printable |
| `single-byte-xor` | whole blob XOR one byte | brute force 1..255 | PE magic, printable + evidence strings |

Options can be passed with `--option key=value` (CLI) or `options={"key": "..."}`
(library), e.g. `--option key=<hex>` for `marker-rc4`/`ehost`/`tad` or
`--option marker=<hex>` for `marker-rc4`.

## Output schema

`scan --json` writes:

```json
{
  "tool": "carrier-carve",
  "version": "0.1.0",
  "results": [
    {
      "file": "samples\\host.exe",
      "size": 123456,
      "sha256": "...",
      "candidates": [
        {
          "plugin": "marker-rc4",
          "offset": 1234,
          "length": 5678,
          "sha256": "...",
          "confidence": 0.95,
          "is_pe": true,
          "preview_ascii": "MZ...........",
          "meta": {"marker": "2dc4bace4f6afceb", "key_len": 16},
          "notes": ["decoded payload starts with MZ"],
          "iocs": {"url": ["http://example.com/a"], "domain": ["example.com"], "ipv4": []}
        }
      ]
    }
  ]
}
```

## Writing a plugin

```python
from carrier_carve import Plugin, register_plugin, Candidate

class MyCarrier(Plugin):
    name = "my-carrier"
    description = "what this decodes"

    def scan(self, data, options=None):
        return [Candidate(plugin=self.name, offset=0, length=len(data),
                          payload=data, confidence=0.5, notes=["demo"])]

register_plugin(MyCarrier())
```

Plugin modules under `carrier_carve/plugins/` are imported (and registered) by
`carrier_carve.plugins`; third-party users can call `register_plugin()` in
their own code before calling `scan_bytes`/`scan_path`.

## Validation on reference artifacts

Run against the two artifacts from the SilverFox loader chain (hashes below;
the binaries themselves are not distributed):

| carrier | carrier sha256 | plugin | offset | decoded length | decoded sha256 | confidence |
|---|---|---|---|---|---|---|
| `dpr8q2.exe` | `6d6ba2bc9ad414837826f7278bc3e0116f1aeda02d0c2284ed65819f5d9180a8` | `marker-rc4` | 143680 | 5640 | `8d0379b49e1bef29fce65cf3313739ea818dbd90fa3f87775dd20c3ced6a7370` | 0.35 |
| `image.png` | `8359c28362f9b1361f0768d930508845d0b13615b8246a145fdcd4c6229cb95b` | `image-tail` | 1488 | 5122560 | `310a1b9d63aef275c93b3387a2652ee2261dc1a8e4a8b4537dbe03dbae79b955` | 0.9 |

Both decoded payload hashes match the reference extraction
(`dpr8q2_tail_rc4.bin`, `image.dll`). `XPSPLOG.dll` (carrier
`afbaa946f34da2a41218d288461eea42cb8991f3172b2a3811981061ebf3ef2d`) yields no
candidate, as expected — it is not a carrier file.

## Scope and caution

- Confidence scores are heuristic. Review candidates before acting on them and
  treat extracted payloads as untrusted input.
- The `single-byte-xor` and `image-tail` plugins can produce false positives on
  random binary data; raise `--min-confidence` for clean results.
- `marker-rc4`, `image-tail`, `dword-chain` and `tad` defaults come from
  publicly documented SilverFox / ValleyRAT loader-chain analysis; see
  [silverfox](https://github.com/lingxueji587-bot/silverfox) for the full
  write-up (the key material is not a secret).

## License

[Apache-2.0](LICENSE)
