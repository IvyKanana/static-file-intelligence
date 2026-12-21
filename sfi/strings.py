"""String extraction and indicator classification."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

# Windows API names commonly abused, grouped by behaviour.
SUSPICIOUS_APIS: dict[str, set[str]] = {
    "process_injection": {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection",
                          "QueueUserAPC", "SetThreadContext", "NtWriteVirtualMemory", "RtlCreateUserThread"},
    "download_execute": {"URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenUrlA", "InternetOpenUrlW",
                         "WinExec", "ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW"},
    "keylogging": {"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState"},
    "anti_analysis": {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugStringA"},
    "crypto": {"CryptEncrypt", "CryptGenKey", "BCryptEncrypt", "CryptAcquireContextA", "CryptAcquireContextW"},
}
ALL_APIS = {api: group for group, apis in SUSPICIOUS_APIS.items() for api in apis}

RE_URL = re.compile(r"\b(?:https?|ftp)://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,}")
RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
RE_REGISTRY = re.compile(r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU)\\[^\x00\r\n\"']{3,}", re.IGNORECASE)
RE_RUN_KEY = re.compile(r"\\CurrentVersion\\(?:Run|RunOnce|Winlogon)\b", re.IGNORECASE)
RE_PS_ENCODED = re.compile(r"powershell(?:\.exe)?[^\r\n]{0,60}\s-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", re.IGNORECASE)

MAX_STRINGS = 20000


@dataclass
class StringFindings:
    total: int = 0
    truncated: bool = False
    urls: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    registry: list[str] = field(default_factory=list)
    run_keys: list[str] = field(default_factory=list)
    apis: dict[str, list[str]] = field(default_factory=dict)
    powershell_encoded: list[str] = field(default_factory=list)
    sample: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "total_extracted": self.total,
            "truncated": self.truncated,
            "indicators": {
                "urls": self.urls,
                "ip_addresses": self.ips,
                "email_addresses": self.emails,
                "registry_paths": self.registry,
                "autorun_registry_keys": self.run_keys,
                "suspicious_apis": self.apis,
                "encoded_powershell": self.powershell_encoded,
            },
            "sample": self.sample,
        }


def extract_strings(data: bytes, min_len: int = 5) -> list[str]:
    """Printable ASCII and UTF-16LE strings, in file order, de-duplicated."""
    ascii_re = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    wide_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    seen: set[str] = set()
    out: list[str] = []
    for m in ascii_re.finditer(data):
        s = m.group().decode("ascii")
        if s not in seen:
            seen.add(s)
            out.append(s)
    for m in wide_re.finditer(data):
        s = m.group().decode("utf-16-le", errors="ignore")
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _valid_public_ip(s: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(s)
    except ValueError:
        return False
    # Version numbers like 1.0.0.1 and private ranges are noise in most reports.
    return not (ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_reserved or ip.is_multicast)


def _add(lst: list[str], value: str, cap: int = 50) -> None:
    if value not in lst and len(lst) < cap:
        lst.append(value)


def classify(strings: list[str], imported: set[str] | None = None) -> StringFindings:
    f = StringFindings(total=len(strings), truncated=len(strings) > MAX_STRINGS)
    imported = imported or set()
    api_hits: dict[str, set[str]] = {}

    for s in strings[:MAX_STRINGS]:
        for m in RE_URL.finditer(s):
            _add(f.urls, m.group().rstrip(".,;)"))
        for m in RE_IPV4.finditer(s):
            if _valid_public_ip(m.group()):
                _add(f.ips, m.group())
        for m in RE_EMAIL.finditer(s):
            _add(f.emails, m.group())
        for m in RE_REGISTRY.finditer(s):
            _add(f.registry, m.group())
        if RE_RUN_KEY.search(s):
            _add(f.run_keys, s[:200])
        for m in RE_PS_ENCODED.finditer(s):
            _add(f.powershell_encoded, m.group()[:200])
        for token in re.findall(r"[A-Za-z_][A-Za-z0-9_]{5,}", s):
            if token in ALL_APIS:
                api_hits.setdefault(ALL_APIS[token], set()).add(token)

    for api in imported:
        if api in ALL_APIS:
            api_hits.setdefault(ALL_APIS[api], set()).add(api)

    f.apis = {group: sorted(names) for group, names in sorted(api_hits.items())}
    f.sample = [s for s in strings[:60] if len(s) <= 120][:25]
    return f
