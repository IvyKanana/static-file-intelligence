"""Optional YARA integration. A missing engine means 'skipped', never 'clean'.

Supports either engine:
  - yara-python  (classic libyara bindings)   pip install yara-python
  - yara-x       (VirusTotal's Rust rewrite)   pip install yara-x
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_RULES = Path(__file__).with_name("rules")
TIMEOUT_SECONDS = 30


@dataclass
class YaraResult:
    status: str  # "ok", "skipped", "error"
    detail: str = ""
    engine: str = ""
    rules_loaded: list[str] = field(default_factory=list)
    matches: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "engine": self.engine or None,
            "detail": self.detail,
            "rule_files": self.rules_loaded,
            "matches": self.matches,
        }


def _rule_files(rules: Path) -> list[Path]:
    if rules.is_file():
        return [rules]
    return sorted(p for p in rules.glob("*") if p.suffix.lower() in {".yar", ".yara"})


def _match(rule: str, namespace: str, meta: dict) -> dict:
    return {
        "rule": rule,
        "namespace": namespace,
        "description": str(meta.get("description", "")),
        "weight": int(meta.get("weight", 10)),
    }


def _scan_yara_python(yara, data: bytes, files: list[Path]) -> YaraResult:
    names = [f.name for f in files]
    try:
        compiled = yara.compile(filepaths={f.stem: str(f) for f in files})
        hits = compiled.match(data=data, timeout=TIMEOUT_SECONDS)
    except yara.Error as exc:
        return YaraResult("error", str(exc), "yara-python", names)
    return YaraResult("ok", "", "yara-python", names, [_match(m.rule, m.namespace, dict(m.meta)) for m in hits])


def _scan_yara_x(yara_x, data: bytes, files: list[Path]) -> YaraResult:
    names = [f.name for f in files]
    try:
        compiler = yara_x.Compiler()
        for f in files:
            compiler.new_namespace(f.stem)
            compiler.add_source(f.read_text(encoding="utf-8"))
        scanner = yara_x.Scanner(compiler.build())
        scanner.set_timeout(TIMEOUT_SECONDS)
        results = scanner.scan(data)
    except Exception as exc:  # yara-x raises several exception types
        return YaraResult("error", str(exc), "yara-x", names)
    return YaraResult(
        "ok", "", "yara-x", names,
        [_match(r.identifier, r.namespace, dict(r.metadata)) for r in results.matching_rules],
    )


def scan(data: bytes, rules: Path | None = None) -> YaraResult:
    rules = rules or DEFAULT_RULES
    files = _rule_files(rules)
    if not files:
        return YaraResult("skipped", f"no .yar files found in {rules}")
    try:
        import yara  # type: ignore[import-not-found]

        return _scan_yara_python(yara, data, files)
    except ImportError:
        pass
    try:
        import yara_x  # type: ignore[import-not-found]

        return _scan_yara_x(yara_x, data, files)
    except ImportError:
        return YaraResult("skipped", "no YARA engine installed (pip install yara-python, or pip install yara-x)")
