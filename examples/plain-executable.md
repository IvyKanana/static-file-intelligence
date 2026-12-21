# Static analysis report: `hello.exe`

**Verdict: No strong indicators** (score 0 / 100)

> Static analysis only: the file was never executed. A low score is not proof that a file is safe, and a high score is not proof that it is malicious. Treat findings as leads for further investigation.

## Why

No scoring rules fired.

## File

| Property | Value |
|---|---|
| Size | 2,048 bytes |
| Type (from content) | Windows PE executable |
| Extension | .exe |
| Entropy | 0.751 bits/byte |
| MD5 | `c00379e4878065494b293b0b4617c198` |
| SHA1 | `673d67e2f5e157c2d80629ba91467bcc375ed057` |
| SHA256 | `a6db7d57a84ebfd9d55fc50757717aea69104ace631475f4d65f80216216bd24` |

## PE headers

PE32 · x86 (i386) · Windows console · EXE  
Compiled: 2023-11-14 22:13:20 UTC · Entry point: `0x1000` · Image base: `0x400000`

| Section | Virtual size | Raw size | Permissions | Entropy |
|---|---:|---:|---|---:|
| `.text` | 16 | 512 | r-x | 0.02 |
| `.idata` | 112 | 512 | rw- | 0.96 |

### Imports

- **KERNEL32.dll**: ExitProcess, GetModuleHandleA

## Indicators from strings

6 strings extracted.

No network, persistence or API indicators found.

## YARA

Rule files: default.yar

No rules matched.

---
Static File Intelligence 1.0.0 · analysed 2026-12-21T08:20:25Z
