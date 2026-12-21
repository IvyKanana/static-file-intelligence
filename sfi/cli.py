"""Command-line interface.

    sfi suspicious.bin                 # readable summary to the terminal
    sfi suspicious.bin --json out.json # full machine-readable report
    sfi suspicious.bin --md report.md  # full Markdown report
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .analyzer import analyze
from .report import to_markdown


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sfi", description="Static malware triage. The file is read, never executed.")
    p.add_argument("file", type=Path, help="file to analyse")
    p.add_argument("--json", type=Path, metavar="PATH", help="write the JSON report here ('-' for stdout)")
    p.add_argument("--md", type=Path, metavar="PATH", help="write the Markdown report here")
    p.add_argument("--rules", type=Path, metavar="PATH", help="YARA rule file or folder (default: bundled rules)")
    p.add_argument("--min-string", type=int, default=5, metavar="N", help="minimum string length (default 5)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.file.is_file():
        print(f"sfi: no such file: {args.file}", file=sys.stderr)
        return 2
    try:
        result = analyze(args.file, rules=args.rules, min_string=args.min_string)
    except (OSError, ValueError) as exc:
        print(f"sfi: {exc}", file=sys.stderr)
        return 2

    if args.json:
        text = json.dumps(result, indent=2)
        if str(args.json) == "-":
            print(text)
        else:
            args.json.write_text(text, encoding="utf-8")
    if args.md:
        args.md.write_text(to_markdown(result), encoding="utf-8")

    if not args.json or str(args.json) != "-":
        a, f = result["assessment"], result["file"]
        print(f"{f['name']}  ·  {result['identification']['type']}  ·  {f['size_bytes']:,} bytes")
        print(f"sha256 {f['sha256']}")
        print(f"\nVerdict: {a['verdict']} (score {a['score']}/100)")
        for r in a["reasons"]:
            print(f"  +{r['points']:<3} {r['finding']}")
        if result["yara"]["status"] != "ok":
            print(f"\nYARA {result['yara']['status']}: {result['yara']['detail']}")
        print(f"\n{a['disclaimer']}")
    # Exit code reflects the verdict so the tool can gate pipelines.
    return {"No strong indicators": 0, "Suspicious": 1, "Highly suspicious": 3}[result["assessment"]["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
