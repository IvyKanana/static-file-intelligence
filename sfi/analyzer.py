"""Orchestrates analysis and produces a transparent, reason-by-reason verdict.

Safety: the target is opened read-only and handled purely as bytes. Nothing
here executes, imports, unpacks or opens the sample with another program.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .entropy import HIGH_ENTROPY, shannon_entropy
from .identify import identify
from .pe import PACKER_SECTIONS, PEFormatError, looks_like_pe, parse_pe
from .strings import classify, extract_strings
from .yara_scan import scan as yara_scan

MAX_FILE_SIZE = 200 * 1024 * 1024  # 200 MB

VERDICTS = [
    (50, "Highly suspicious"),
    (20, "Suspicious"),
    (0, "No strong indicators"),
]

DISCLAIMER = (
    "Static analysis only: the file was never executed. A low score is not proof that a file is safe, "
    "and a high score is not proof that it is malicious. Treat findings as leads for further investigation."
)


@dataclass
class Reason:
    points: int
    finding: str

    def to_dict(self) -> dict:
        return {"points": self.points, "finding": self.finding}


@dataclass
class Score:
    reasons: list[Reason] = field(default_factory=list)

    def add(self, points: int, finding: str) -> None:
        self.reasons.append(Reason(points, finding))

    @property
    def total(self) -> int:
        return min(100, sum(r.points for r in self.reasons))

    @property
    def verdict(self) -> str:
        return next(label for floor, label in VERDICTS if self.total >= floor)


def hashes(data: bytes) -> dict[str, str]:
    return {
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
        "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def analyze(path: str | Path, *, rules: Path | None = None, min_string: int = 5) -> dict:
    path = Path(path)
    size = path.stat().st_size
    if size > MAX_FILE_SIZE:
        raise ValueError(f"{path.name} is {size} bytes; the limit is {MAX_FILE_SIZE} bytes")
    with path.open("rb") as fh:  # read-only, bytes only
        data = fh.read()

    score = Score()
    ident = identify(data, path)
    overall_entropy = shannon_entropy(data)

    # --- PE ------------------------------------------------------------------
    pe_info = None
    imported: set[str] = set()
    if looks_like_pe(data):
        try:
            pe = parse_pe(data)
            pe_info = pe.to_dict()
            imported = {f for funcs in pe.imports.values() for f in funcs}
            for s in pe.sections:
                if s.writable_and_executable:
                    score.add(20, f"Section {s.name or '(unnamed)'} is both writable and executable ({s.permissions})")
                if s.entropy >= HIGH_ENTROPY and s.raw_size >= 512:
                    score.add(15, f"Section {s.name or '(unnamed)'} has high entropy ({s.entropy:.2f}), suggesting packed or encrypted content")
                if s.name.lower() in PACKER_SECTIONS:
                    score.add(10, f"Section name {s.name!r} is associated with a known packer")
            now = _dt.datetime.now(_dt.timezone.utc).timestamp()
            if pe.timestamp == 0:
                score.add(5, "Compile timestamp is zeroed, which is sometimes done to hide build time")
            elif pe.timestamp > now + 86400:
                score.add(5, f"Compile timestamp is in the future ({pe.timestamp_utc})")
            if pe.sections and not pe.imports:
                score.add(5, "No import table, common in packed executables that resolve APIs at runtime")
        except PEFormatError as exc:
            pe_info = {"error": str(exc)}
            score.add(10, f"PE headers are malformed: {exc}")

    if ident.extension_mismatch:
        score.add(25, f"File is a {ident.label} but is named with the extension {ident.extension!r}")
    if overall_entropy >= HIGH_ENTROPY and ident.family in {"executable", "unknown"}:
        score.add(10, f"Whole-file entropy is high ({overall_entropy:.2f} bits per byte)")

    # --- Strings ----------------------------------------------------------------
    strings = extract_strings(data, min_string)
    found = classify(strings, imported)
    apis = found.apis
    if "process_injection" in apis and len(apis["process_injection"]) >= 3:
        score.add(25, "Process-injection API set present: " + ", ".join(apis["process_injection"]))
    other_api_count = sum(len(v) for k, v in apis.items() if k != "process_injection")
    if other_api_count:
        score.add(min(20, 4 * other_api_count), f"{other_api_count} other suspicious API name(s) referenced")
    if "download_execute" in apis and found.urls:
        score.add(15, "Download/execute APIs appear alongside embedded URLs")
    if found.run_keys:
        score.add(15, "References a registry autorun key (possible persistence)")
    if found.powershell_encoded:
        score.add(20, "Contains a PowerShell command with an encoded payload")

    # --- YARA ---------------------------------------------------------------------
    yr = yara_scan(data, rules)
    for m in yr.matches:
        score.add(m["weight"], f"YARA rule {m['rule']} matched: {m['description']}")

    return {
        "tool": {"name": "Static File Intelligence", "version": __version__},
        "analysed_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "file": {"name": path.name, "size_bytes": size, **hashes(data)},
        "identification": ident.to_dict(),
        "entropy": round(overall_entropy, 3),
        "pe": pe_info,
        "strings": found.to_dict(),
        "yara": yr.to_dict(),
        "assessment": {
            "score": score.total,
            "verdict": score.verdict,
            "reasons": [r.to_dict() for r in sorted(score.reasons, key=lambda r: -r.points)],
            "disclaimer": DISCLAIMER,
        },
    }
