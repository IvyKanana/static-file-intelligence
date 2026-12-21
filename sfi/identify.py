"""File identification from magic bytes, never from the file name."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .pe import looks_like_pe

# (offset, signature, label, family)
SIGNATURES: list[tuple[int, bytes, str, str]] = [
    (0, b"\x7fELF", "ELF executable", "executable"),
    (0, b"\xcf\xfa\xed\xfe", "Mach-O executable (64-bit)", "executable"),
    (0, b"\xce\xfa\xed\xfe", "Mach-O executable (32-bit)", "executable"),
    (0, b"%PDF-", "PDF document", "document"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE2 compound file (legacy Office, MSI)", "document"),
    (0, b"PK\x03\x04", "ZIP archive (also DOCX/XLSX/JAR/APK)", "archive"),
    (0, b"Rar!\x1a\x07", "RAR archive", "archive"),
    (0, b"7z\xbc\xaf\x27\x1c", "7-Zip archive", "archive"),
    (0, b"\x1f\x8b", "gzip data", "archive"),
    (0, b"\x89PNG\r\n\x1a\n", "PNG image", "image"),
    (0, b"\xff\xd8\xff", "JPEG image", "image"),
    (0, b"GIF8", "GIF image", "image"),
    (0, b"#!", "Script with shebang", "script"),
    (0, b"{\\rtf", "Rich Text Format document", "document"),
]

EXTENSION_FAMILIES = {
    "executable": {".exe", ".dll", ".sys", ".scr", ".com", ".elf", ".bin", ".so", ".dylib", ".cpl", ".ocx"},
    "document": {".pdf", ".doc", ".xls", ".ppt", ".msi", ".rtf"},
    "archive": {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".rar", ".7z", ".gz", ".tgz"},
    "image": {".png", ".jpg", ".jpeg", ".gif"},
    "script": {".sh", ".py", ".pl", ".rb"},
}


@dataclass
class Identification:
    label: str
    family: str
    extension: str
    extension_mismatch: bool

    def to_dict(self) -> dict:
        return {
            "type": self.label,
            "family": self.family,
            "extension": self.extension or None,
            "extension_mismatch": self.extension_mismatch,
        }


def identify(data: bytes, path: Path) -> Identification:
    ext = path.suffix.lower()
    if looks_like_pe(data):
        is_dll = False
        try:
            from .pe import parse_pe

            is_dll = parse_pe(data).is_dll
        except ValueError:
            pass
        label, family = ("Windows PE DLL" if is_dll else "Windows PE executable"), "executable"
    elif data[:2] == b"MZ":
        label, family = "DOS MZ executable (no valid PE header)", "executable"
    else:
        label, family = "Unknown or plain data", "unknown"
        for off, sig, lbl, fam in SIGNATURES:
            if data[off : off + len(sig)] == sig:
                label, family = lbl, fam
                break
        else:
            sample = data[:4096]
            if sample and all(b in b"\t\n\r" or 32 <= b < 127 for b in sample):
                label, family = "ASCII text", "text"

    # An executable wearing a non-executable name is the classic disguise.
    # (The reverse, e.g. a self-extracting archive named .exe, is normal.)
    mismatch = family == "executable" and bool(ext) and ext not in EXTENSION_FAMILIES["executable"]
    return Identification(label, family, ext, mismatch)
