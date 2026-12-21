"""Regenerate the example reports in examples/ from harmless fixtures.

Binary fixtures are written to a temporary folder and deleted afterwards:
only the reports are kept in the repository.

    python -m scripts.make_examples
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from sfi.analyzer import analyze
from sfi.report import to_markdown
from tests.fixtures import INDICATOR_TEXT, INJECTOR_IMPORTS, build_pe

OUT = Path(__file__).resolve().parent.parent / "examples"

CASES = {
    "benign-notes": ("meeting-notes.txt", b"Agenda: budget review, site visit on Thursday, staff training.\n" * 30),
    "plain-executable": ("hello.exe", build_pe()),
    "disguised-injector": (
        "invoice.pdf",
        build_pe(imports=INJECTOR_IMPORTS, packed_section=True, extra_strings=[INDICATOR_TEXT]),
    ),
}


def main() -> None:
    OUT.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        for slug, (name, data) in CASES.items():
            path = Path(tmp) / name
            path.write_bytes(data)
            result = analyze(path)
            (OUT / f"{slug}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
            (OUT / f"{slug}.md").write_text(to_markdown(result), encoding="utf-8")
            print(f"{slug:20} {result['assessment']['verdict']:22} score {result['assessment']['score']}")


if __name__ == "__main__":
    main()
