"""Minimal, defensive PE (Portable Executable) parser.

Reads headers, sections and imports directly with ``struct`` so the tool has
no hard dependency on third-party parsers. Every read is bounds-checked and
every count is capped: malformed or hostile files must never crash analysis
or make it loop forever. The file is only ever read, never loaded or run.
"""

from __future__ import annotations

import datetime as _dt
import struct
from dataclasses import dataclass, field

from .entropy import shannon_entropy

MAX_SECTIONS = 96
MAX_DLLS = 512
MAX_FUNCS_PER_DLL = 4096

MACHINES = {
    0x014C: "x86 (i386)",
    0x8664: "x64 (AMD64)",
    0x01C0: "ARM",
    0xAA64: "ARM64",
}
SUBSYSTEMS = {1: "Native", 2: "Windows GUI", 3: "Windows console", 9: "Windows CE", 10: "EFI application"}

SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_READ = 0x40000000
SCN_MEM_WRITE = 0x80000000

PACKER_SECTIONS = {"upx0", "upx1", "upx2", ".aspack", ".adata", ".mpress1", ".mpress2", ".petite", ".packed", ".themida", ".vmp0", ".vmp1"}


class PEFormatError(ValueError):
    """Raised when a file starts like a PE but its headers are invalid."""


@dataclass
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_size: int
    raw_offset: int
    characteristics: int
    entropy: float

    @property
    def permissions(self) -> str:
        c = self.characteristics
        return ("r" if c & SCN_MEM_READ else "-") + ("w" if c & SCN_MEM_WRITE else "-") + ("x" if c & SCN_MEM_EXECUTE else "-")

    @property
    def writable_and_executable(self) -> bool:
        return bool(self.characteristics & SCN_MEM_WRITE and self.characteristics & SCN_MEM_EXECUTE)


@dataclass
class PEInfo:
    is_64bit: bool
    machine: str
    timestamp: int
    timestamp_utc: str | None
    characteristics: int
    is_dll: bool
    entry_point: int
    image_base: int
    subsystem: str
    sections: list[Section] = field(default_factory=list)
    imports: dict[str, list[str]] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "format": "PE32+" if self.is_64bit else "PE32",
            "machine": self.machine,
            "timestamp": self.timestamp,
            "timestamp_utc": self.timestamp_utc,
            "is_dll": self.is_dll,
            "entry_point": hex(self.entry_point),
            "image_base": hex(self.image_base),
            "subsystem": self.subsystem,
            "sections": [
                {
                    "name": s.name,
                    "virtual_address": hex(s.virtual_address),
                    "virtual_size": s.virtual_size,
                    "raw_size": s.raw_size,
                    "permissions": s.permissions,
                    "entropy": round(s.entropy, 3),
                }
                for s in self.sections
            ],
            "imports": self.imports,
            "warnings": self.warnings,
        }


def _u16(b: bytes, o: int) -> int:
    if o < 0 or o + 2 > len(b):
        raise PEFormatError(f"read past end of file at {o:#x}")
    return struct.unpack_from("<H", b, o)[0]


def _u32(b: bytes, o: int) -> int:
    if o < 0 or o + 4 > len(b):
        raise PEFormatError(f"read past end of file at {o:#x}")
    return struct.unpack_from("<I", b, o)[0]


def _u64(b: bytes, o: int) -> int:
    if o < 0 or o + 8 > len(b):
        raise PEFormatError(f"read past end of file at {o:#x}")
    return struct.unpack_from("<Q", b, o)[0]


def _cstr(b: bytes, o: int, limit: int = 256) -> str:
    if o < 0 or o >= len(b):
        raise PEFormatError(f"string offset {o:#x} outside file")
    end = b.find(b"\x00", o, min(len(b), o + limit))
    raw = b[o:end] if end != -1 else b[o : o + limit]
    return raw.decode("ascii", errors="replace")


def looks_like_pe(data: bytes) -> bool:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    try:
        off = _u32(data, 0x3C)
        return data[off : off + 4] == b"PE\x00\x00"
    except PEFormatError:
        return False


def _rva_to_offset(rva: int, sections: list[Section]) -> int | None:
    for s in sections:
        span = max(s.virtual_size, s.raw_size)
        if s.virtual_address <= rva < s.virtual_address + span:
            delta = rva - s.virtual_address
            if delta >= s.raw_size:
                return None  # lives in uninitialised memory, nothing on disk
            return s.raw_offset + delta
    return None


def parse_pe(data: bytes) -> PEInfo:
    if not looks_like_pe(data):
        raise PEFormatError("not a PE file (missing MZ/PE signatures)")

    pe_off = _u32(data, 0x3C)
    coff = pe_off + 4
    machine = _u16(data, coff)
    n_sections = _u16(data, coff + 2)
    timestamp = _u32(data, coff + 4)
    opt_size = _u16(data, coff + 16)
    characteristics = _u16(data, coff + 18)

    opt = coff + 20
    magic = _u16(data, opt)
    if magic == 0x10B:
        is64 = False
    elif magic == 0x20B:
        is64 = True
    else:
        raise PEFormatError(f"unknown optional-header magic {magic:#x}")

    entry = _u32(data, opt + 16)
    image_base = _u64(data, opt + 24) if is64 else _u32(data, opt + 28)
    subsystem = _u16(data, opt + 68)
    dd_count_off = opt + (108 if is64 else 92)
    dd_count = min(_u32(data, dd_count_off), 16)
    dd_base = dd_count_off + 4

    info = PEInfo(
        is_64bit=is64,
        machine=MACHINES.get(machine, f"unknown ({machine:#06x})"),
        timestamp=timestamp,
        timestamp_utc=None,
        characteristics=characteristics,
        is_dll=bool(characteristics & 0x2000),
        entry_point=entry,
        image_base=image_base,
        subsystem=SUBSYSTEMS.get(subsystem, f"other ({subsystem})"),
    )
    if timestamp:
        info.timestamp_utc = _dt.datetime.fromtimestamp(timestamp, _dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # --- Sections -----------------------------------------------------------
    if n_sections > MAX_SECTIONS:
        info.warnings.append(f"section count {n_sections} exceeds {MAX_SECTIONS}; truncated")
    sec_table = opt + opt_size
    for i in range(min(n_sections, MAX_SECTIONS)):
        so = sec_table + i * 40
        if so + 40 > len(data):
            info.warnings.append("section table runs past end of file")
            break
        name = data[so : so + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        vsize, va, rsize, roff = struct.unpack_from("<IIII", data, so + 8)
        chars = _u32(data, so + 36)
        body = data[roff : roff + rsize] if roff < len(data) else b""
        if roff + rsize > len(data):
            info.warnings.append(f"section {name!r} raw data extends past end of file")
        info.sections.append(Section(name, va, vsize, rsize, roff, chars, shannon_entropy(body)))

    # --- Imports ------------------------------------------------------------
    if dd_count > 1:
        imp_rva = _u32(data, dd_base + 8)
        if imp_rva:
            try:
                info.imports = _parse_imports(data, imp_rva, info.sections, is64)
            except PEFormatError as exc:
                info.warnings.append(f"import table unreadable: {exc}")

    return info


def _parse_imports(data: bytes, imp_rva: int, sections: list[Section], is64: bool) -> dict[str, list[str]]:
    off = _rva_to_offset(imp_rva, sections)
    if off is None:
        raise PEFormatError("import directory RVA does not map to file data")

    imports: dict[str, list[str]] = {}
    thunk_size = 8 if is64 else 4
    ordinal_flag = 1 << 63 if is64 else 1 << 31

    for i in range(MAX_DLLS):
        d = off + i * 20
        if d + 20 > len(data):
            break
        oft, _ts, _fwd, name_rva, ft = struct.unpack_from("<IIIII", data, d)
        if not (oft or name_rva or ft):
            break  # null terminator descriptor
        name_off = _rva_to_offset(name_rva, sections)
        dll = _cstr(data, name_off) if name_off is not None else f"<unmapped {name_rva:#x}>"
        funcs: list[str] = []
        thunk_off = _rva_to_offset(oft or ft, sections)
        if thunk_off is not None:
            for j in range(MAX_FUNCS_PER_DLL):
                t = thunk_off + j * thunk_size
                if t + thunk_size > len(data):
                    break
                val = _u64(data, t) if is64 else _u32(data, t)
                if val == 0:
                    break
                if val & ordinal_flag:
                    funcs.append(f"ordinal {val & 0xFFFF}")
                    continue
                hn = _rva_to_offset(val & 0x7FFFFFFF, sections)
                funcs.append(_cstr(data, hn + 2) if hn is not None else f"<unmapped {val:#x}>")
        imports.setdefault(dll, []).extend(funcs)
    return imports
