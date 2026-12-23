"""Command line interface for carrier-carve."""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

from . import VERSION
from . import core
from . import plugins  # noqa: F401  (ensures built-in plugins are registered)


def _parse_options(pairs: list[str]) -> dict:
    opts: dict = {}
    for item in pairs or []:
        if "=" not in item:
            raise SystemExit(f"bad --option '{item}', expected key=value")
        k, v = item.split("=", 1)
        opts[k.strip()] = v
    return opts


def _write_payloads(results: dict, out_dir: str) -> list[str]:
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for entry in results["results"]:
        stem = pathlib.Path(entry["file"]).stem or "artifact"
        for i, c in enumerate(entry.get("candidates", [])):
            name = f"{stem}.{c['plugin']}.{i}.{c['sha256'][:12]}.bin"
            # payload bytes are re-derived by the caller before calling this helper
            written.append(name)
    return written


def cmd_scan(args) -> int:
    names = [x.strip() for x in args.plugins.split(",")] if args.plugins else None
    if names:
        for n in names:
            if n not in {p["name"] for p in core.list_plugins()}:
                print(f"[-] unknown plugin: {n}", file=sys.stderr)
                return 2

    combined = {"tool": "carrier-carve", "version": VERSION, "results": []}
    candidates_flat: list[core.Candidate] = []
    for path in args.paths:
        r = core.scan_path(
            path,
            plugins=names,
            min_confidence=args.min_confidence,
            recursive=args.recursive,
            max_size=args.max_size,
            include_payload=args.include_payload,
        )
        for entry in r["results"]:
            combined["results"].append(entry)

    # re-run to get payload bytes for --out-dir (only when requested)
    if args.out_dir:
        out = pathlib.Path(args.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        for entry in combined["results"]:
            f = pathlib.Path(entry["file"])
            if not f.exists():
                continue
            data = f.read_bytes()
            cands = core.scan_bytes(
                data, plugins=names, min_confidence=args.min_confidence
            )
            written = []
            for i, c in enumerate(cands):
                name = f"{f.stem}.{c.plugin}.{i}.{c.sha256[:12]}.bin"
                (out / name).write_bytes(c.payload)
                written.append(name)
            entry["written"] = written

    text = json.dumps(combined, ensure_ascii=False, indent=2, default=str)
    if args.json_out:
        pathlib.Path(args.json_out).write_text(text + "\n", encoding="utf-8")
        print(f"[+] JSON written to {args.json_out}", file=sys.stderr)
    else:
        print(text)

    if args.stix_out:
        # build STIX from all candidates (payloads re-derived)
        for entry in combined["results"]:
            f = pathlib.Path(entry["file"])
            if not f.exists():
                continue
            data = f.read_bytes()
            cands = core.scan_bytes(
                data, plugins=names, min_confidence=args.min_confidence
            )
            candidates_flat.extend(cands)
        stix = core.to_stix(candidates_flat)
        pathlib.Path(args.stix_out).write_text(
            json.dumps(stix, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        print(f"[+] STIX written to {args.stix_out}", file=sys.stderr)

    total = sum(len(e.get("candidates", [])) for e in combined["results"])
    print(f"[+] scanned {len(combined['results'])} file(s), {total} candidate(s)",
          file=sys.stderr)
    return 0


def cmd_decode(args) -> int:
    try:
        plugin = core.get_plugin(args.plugin)
    except KeyError as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 2
    data = pathlib.Path(args.file).read_bytes()
    cands = [c for c in plugin.scan(data, _parse_options(args.option))
             if c.confidence >= args.min_confidence]
    payloads = []
    for i, c in enumerate(cands):
        d = c.to_dict(include_payload=False)
        payloads.append(d)
        if args.out:
            out_name = args.out if len(cands) == 1 else f"{args.out}.{i}.bin"
            pathlib.Path(out_name).write_bytes(c.payload)
            d["written"] = out_name
    print(json.dumps({"plugin": plugin.name, "file": args.file,
                      "candidates": payloads}, ensure_ascii=False, indent=2))
    return 0


def cmd_plugins(args) -> int:
    for p in core.list_plugins():
        print(f"{p['name']:<16} {p['description']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="carrier-carve",
        description="Pluggable hidden-payload carrier decoder (defensive analysis tool).",
    )
    ap.add_argument("--version", action="version", version=f"carrier-carve {VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("scan", help="scan files/directories with all (or selected) plugins")
    ps.add_argument("paths", nargs="+")
    ps.add_argument("--json", dest="json_out", help="write JSON report here")
    ps.add_argument("--stix", dest="stix_out", help="write STIX 2.1 bundle here")
    ps.add_argument("--out-dir", help="write decoded payloads here")
    ps.add_argument("--plugins", help="comma-separated plugin names (default: all)")
    ps.add_argument("--min-confidence", type=float, default=0.0)
    ps.add_argument("--recursive", action="store_true")
    ps.add_argument("--max-size", type=int, default=None)
    ps.add_argument("--include-payload", action="store_true")
    ps.set_defaults(func=cmd_scan)

    pd = sub.add_parser("decode", help="run one plugin explicitly")
    pd.add_argument("plugin")
    pd.add_argument("file")
    pd.add_argument("--out")
    pd.add_argument("--option", action="append", default=[], metavar="KEY=VALUE")
    pd.add_argument("--min-confidence", type=float, default=0.0)
    pd.set_defaults(func=cmd_decode)

    pp = sub.add_parser("plugins", help="list plugins")
    pp.set_defaults(func=cmd_plugins)

    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
