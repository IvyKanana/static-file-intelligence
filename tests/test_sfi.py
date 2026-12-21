from __future__ import annotations

import hashlib
import json
import random
from pathlib import Path

import pytest

from sfi.analyzer import analyze, hashes
from sfi.cli import main
from sfi.entropy import shannon_entropy
from sfi.identify import identify
from sfi.pe import PEFormatError, parse_pe
from sfi.report import to_markdown
from sfi.strings import classify, extract_strings
from sfi.yara_scan import scan

from .fixtures import INDICATOR_TEXT, INJECTOR_IMPORTS, build_pe

import importlib.util

HAVE_YARA = any(importlib.util.find_spec(m) for m in ("yara", "yara_x"))


def write(tmp_path: Path, name: str, data: bytes) -> Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


# --- hashing and entropy -------------------------------------------------------

def test_hashes_match_hashlib():
    data = b"static file intelligence"
    h = hashes(data)
    assert h["sha256"] == hashlib.sha256(data).hexdigest()
    assert h["md5"] == hashlib.md5(data).hexdigest()
    assert len(h["sha1"]) == 40


def test_entropy_bounds():
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"A" * 1000) == 0.0
    assert shannon_entropy(bytes(range(256)) * 4) == pytest.approx(8.0)
    assert shannon_entropy(random.Random(1).randbytes(65536)) > 7.9


# --- identification -------------------------------------------------------------

@pytest.mark.parametrize(
    "data,label",
    [
        (b"%PDF-1.7\n...", "PDF document"),
        (b"PK\x03\x04rest", "ZIP archive (also DOCX/XLSX/JAR/APK)"),
        (b"\x7fELF\x02\x01", "ELF executable"),
        (b"plain readable text\n", "ASCII text"),
    ],
)
def test_identify_by_magic(tmp_path, data, label):
    assert identify(data, tmp_path / "x.bin").label == label


def test_executable_disguised_as_pdf_is_flagged(tmp_path):
    ident = identify(build_pe(), tmp_path / "invoice.pdf")
    assert ident.family == "executable"
    assert ident.extension_mismatch


def test_real_extension_not_flagged(tmp_path):
    assert not identify(build_pe(), tmp_path / "tool.exe").extension_mismatch


# --- PE parsing ------------------------------------------------------------------

def test_parse_pe_headers_sections_and_imports():
    pe = parse_pe(build_pe(imports=INJECTOR_IMPORTS, packed_section=True))
    assert not pe.is_64bit
    assert pe.machine.startswith("x86")
    assert pe.timestamp_utc.startswith("2023-11-14")
    names = [s.name for s in pe.sections]
    assert names == [".text", ".idata", "UPX1"]
    assert pe.sections[0].permissions == "r-x"
    upx = pe.sections[2]
    assert upx.writable_and_executable and upx.entropy > 7.5
    assert pe.imports["KERNEL32.dll"][:4] == ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]
    assert pe.imports["URLMON.dll"] == ["URLDownloadToFileA"]


def test_dll_flag():
    assert parse_pe(build_pe(dll=True)).is_dll


def test_truncated_pe_does_not_crash():
    data = build_pe(imports=INJECTOR_IMPORTS)
    for cut in (0x90, 0x150, 0x300, 0x500):
        try:
            parse_pe(data[:cut])
        except PEFormatError:
            pass  # a clean, typed error is the acceptable failure


def test_not_pe_raises():
    with pytest.raises(PEFormatError):
        parse_pe(b"MZ" + b"\x00" * 100)


def test_fuzzed_headers_never_crash():
    base = bytearray(build_pe(imports=INJECTOR_IMPORTS))
    rng = random.Random(7)
    for _ in range(300):
        data = bytearray(base)
        for _ in range(8):
            data[rng.randrange(0x80, 0x400)] = rng.randrange(256)
        try:
            parse_pe(bytes(data))
        except PEFormatError:
            pass


# --- strings and indicators --------------------------------------------------------

def test_extract_ascii_and_utf16():
    data = b"\x00\x01hello world\x00\x00\x01" + "wide string here".encode("utf-16-le") + b"\x00\x00ab\x00"
    s = extract_strings(data, 5)
    assert "hello world" in s and "wide string here" in s
    assert "ab" not in s


def test_indicator_classification():
    found = classify(INDICATOR_TEXT.splitlines())
    assert found.urls == ["http://update-check.example.net/gate.php"]
    assert found.ips == ["8.8.8.8"]  # documentation and private ranges filtered
    assert found.emails == ["operator@example.org"]
    assert any("CurrentVersion\\Run" in k for k in found.run_keys)
    assert found.powershell_encoded


def test_imported_apis_are_grouped():
    found = classify([], imported={"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "ExitProcess"})
    assert found.apis == {"process_injection": ["CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory"]}


# --- whole analysis -----------------------------------------------------------------

def test_benign_text_scores_low(tmp_path):
    p = write(tmp_path, "notes.txt", b"Meeting notes: review the quarterly figures on Friday.\n" * 20)
    r = analyze(p)
    assert r["assessment"]["verdict"] == "No strong indicators"
    assert r["pe"] is None


def test_plain_exe_scores_low(tmp_path):
    r = analyze(write(tmp_path, "hello.exe", build_pe()))
    assert r["assessment"]["score"] < 20


def test_injector_scores_high_with_reasons(tmp_path):
    data = build_pe(imports=INJECTOR_IMPORTS, packed_section=True, extra_strings=[INDICATOR_TEXT])
    r = analyze(write(tmp_path, "invoice.pdf", data))
    a = r["assessment"]
    assert a["verdict"] == "Highly suspicious"
    text = " ".join(x["finding"] for x in a["reasons"])
    for expected in ("writable and executable", "high entropy", "packer", "Process-injection", "extension", "autorun", "PowerShell"):
        assert expected in text, expected
    assert a["reasons"] == sorted(a["reasons"], key=lambda x: -x["points"])


def test_report_is_json_serialisable_and_markdown_renders(tmp_path):
    r = analyze(write(tmp_path, "s.exe", build_pe(imports=INJECTOR_IMPORTS, packed_section=True)))
    json.dumps(r)
    md = to_markdown(r)
    assert "## Why" in md and "UPX1" in md and r["file"]["sha256"] in md


def test_file_is_only_read(tmp_path):
    p = write(tmp_path, "s.exe", build_pe(imports=INJECTOR_IMPORTS))
    before = (p.read_bytes(), p.stat().st_mtime_ns)
    analyze(p)
    assert (p.read_bytes(), p.stat().st_mtime_ns) == before


# --- YARA -------------------------------------------------------------------------------

@pytest.mark.skipif(not HAVE_YARA, reason="yara-python not installed")
def test_bundled_rules_match_fixture():
    data = build_pe(imports=INJECTOR_IMPORTS, packed_section=True, extra_strings=[INDICATOR_TEXT])
    res = scan(data)
    assert res.status == "ok"
    hit = {m["rule"] for m in res.matches}
    assert {"UPX_Packed", "Process_Injection_APIs", "Autorun_Persistence", "Encoded_PowerShell"} <= hit


@pytest.mark.skipif(not HAVE_YARA, reason="yara-python not installed")
def test_bundled_rules_quiet_on_benign():
    assert scan(b"just some ordinary text " * 50).matches == []


def test_missing_yara_is_skipped_not_clean(monkeypatch):
    import builtins

    real_import = builtins.__import__

    def fake(name, *a, **k):
        if name in ("yara", "yara_x"):
            raise ImportError
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", fake)
    res = scan(b"anything")
    assert res.status == "skipped"


# --- CLI ----------------------------------------------------------------------------------

def test_cli_writes_reports_and_sets_exit_code(tmp_path, capsys):
    sample = write(tmp_path, "invoice.pdf", build_pe(imports=INJECTOR_IMPORTS, packed_section=True, extra_strings=[INDICATOR_TEXT]))
    out_json, out_md = tmp_path / "r.json", tmp_path / "r.md"
    code = main([str(sample), "--json", str(out_json), "--md", str(out_md)])
    assert code == 3
    assert json.loads(out_json.read_text())["assessment"]["verdict"] == "Highly suspicious"
    assert out_md.read_text(encoding="utf-8").startswith("# Static analysis report")
    assert "Verdict: Highly suspicious" in capsys.readouterr().out


def test_cli_missing_file(tmp_path):
    assert main([str(tmp_path / "nope.bin")]) == 2
