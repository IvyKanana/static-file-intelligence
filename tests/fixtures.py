"""Harmless test fixtures, generated at test time.

Nothing here is malware. The PE builder writes a structurally valid Windows
executable header whose "code" section is filled with zero bytes and a
single RET instruction; it imports suspicious-sounding API *names* only so
the analyser has something to detect. It has never been, and need never be,
executed: analysis is purely static.
"""

from __future__ import annotations

import random
import struct

FILE_ALIGN = 0x200
SECT_ALIGN = 0x1000

R, W, X = 0x40000000, 0x80000000, 0x20000000
CODE, IDATA = 0x00000020, 0x00000040


def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a


def build_pe(
    *,
    imports: dict[str, list[str]] | None = None,
    packed_section: bool = False,
    timestamp: int = 1_700_000_000,
    extra_strings: list[str] | None = None,
    dll: bool = False,
) -> bytes:
    """Return the bytes of a minimal PE32 executable."""
    imports = imports if imports is not None else {"KERNEL32.dll": ["ExitProcess", "GetModuleHandleA"]}

    sections: list[tuple[bytes, bytes, int]] = []  # (name, body, characteristics)

    text = b"\xc3" + b"\x00" * 15  # RET, then padding
    if extra_strings:
        text += b"\x00".join(s.encode("ascii") for s in extra_strings) + b"\x00"
    sections.append((b".text", text, CODE | R | X))

    idata_index = len(sections)
    sections.append((b".idata", b"", IDATA | R | W))  # body filled below once RVA is known

    if packed_section:
        # Deterministic pseudo-random bytes: high entropy, harmless.
        rnd = random.Random(42).randbytes(4096)
        sections.append((b"UPX1", rnd, CODE | R | W | X))

    # Layout: headers in the first 0x400 bytes, then each section.
    n = len(sections)
    rvas = [SECT_ALIGN * (i + 1) for i in range(n)]
    idata_rva = rvas[idata_index]

    # Build the import table now that we know its RVA.
    dlls = list(imports.items())
    desc_size = 20 * (len(dlls) + 1)
    cursor = desc_size
    layout = []
    for name, funcs in dlls:
        int_off = cursor
        cursor += 4 * (len(funcs) + 1)
        iat_off = cursor
        cursor += 4 * (len(funcs) + 1)
        layout.append((name, funcs, int_off, iat_off))
    blob = bytearray(cursor)
    descriptors = bytearray()
    for name, funcs, int_off, iat_off in layout:
        name_off = len(blob)
        blob += name.encode("ascii") + b"\x00"
        if len(blob) % 2:
            blob += b"\x00"
        hint_offs = []
        for fn in funcs:
            hint_offs.append(len(blob))
            blob += struct.pack("<H", 0) + fn.encode("ascii") + b"\x00"
            if len(blob) % 2:
                blob += b"\x00"
        for k, ho in enumerate(hint_offs):
            struct.pack_into("<I", blob, int_off + 4 * k, idata_rva + ho)
            struct.pack_into("<I", blob, iat_off + 4 * k, idata_rva + ho)
        descriptors += struct.pack("<IIIII", idata_rva + int_off, 0, 0, idata_rva + name_off, idata_rva + iat_off)
    descriptors += b"\x00" * 20
    blob[:desc_size] = descriptors
    sections[idata_index] = (b".idata", bytes(blob), sections[idata_index][2])

    headers_size = 0x400
    raw_offsets, raw = [], headers_size
    for _, body, _ in sections:
        raw_offsets.append(raw)
        raw += _align(max(len(body), 1), FILE_ALIGN)

    out = bytearray(raw)
    # DOS header + stub
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, 0x80)
    out[0x40:0x40 + 39] = b"This program cannot be run in DOS mode."
    # PE signature + COFF header
    pe = 0x80
    out[pe:pe + 4] = b"PE\x00\x00"
    chars = 0x0102 | (0x2000 if dll else 0)
    struct.pack_into("<HHIIIHH", out, pe + 4, 0x014C, n, timestamp, 0, 0, 0xE0, chars)
    # Optional header (PE32)
    opt = pe + 24
    size_of_image = SECT_ALIGN * (n + 1)
    struct.pack_into("<HBBIIIIII", out, opt, 0x10B, 14, 0, 0, 0, 0, rvas[0], rvas[0], 0)
    struct.pack_into("<I", out, opt + 28, 0x400000)  # ImageBase
    struct.pack_into("<II", out, opt + 32, SECT_ALIGN, FILE_ALIGN)
    struct.pack_into("<HH", out, opt + 40, 6, 0)  # OS version
    struct.pack_into("<HH", out, opt + 48, 6, 0)  # subsystem version
    struct.pack_into("<II", out, opt + 56, size_of_image, headers_size)
    struct.pack_into("<HH", out, opt + 68, 3, 0)  # console subsystem
    struct.pack_into("<I", out, opt + 92, 16)  # NumberOfRvaAndSizes
    struct.pack_into("<II", out, opt + 96 + 8, idata_rva, len(sections[idata_index][1]))  # import dir
    # Section table
    st = opt + 0xE0
    for i, (name, body, ch) in enumerate(sections):
        so = st + i * 40
        out[so:so + 8] = name.ljust(8, b"\x00")
        struct.pack_into("<IIII", out, so + 8, len(body), rvas[i], _align(max(len(body), 1), FILE_ALIGN), raw_offsets[i])
        struct.pack_into("<I", out, so + 36, ch)
        out[raw_offsets[i]:raw_offsets[i] + len(body)] = body
    return bytes(out)


INJECTOR_IMPORTS = {
    "KERNEL32.dll": ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "IsDebuggerPresent"],
    "URLMON.dll": ["URLDownloadToFileA"],
    "SHELL32.dll": ["ShellExecuteA"],
}

INDICATOR_TEXT = (
    "config:\n"
    "  beacon = http://update-check.example.net/gate.php\n"
    "  fallback = 8.8.8.8\n"  # public resolver: benign, used only as a detectable public IP
    "  ignored = 203.0.113.50 and 192.168.1.10\n"  # documentation and private ranges: filtered out
    "  contact = operator@example.org\n"
    "  persist = HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater\n"
    "  launch = powershell.exe -NoP -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=\n"
)
