# Static analysis report: `invoice.pdf`

**Verdict: Highly suspicious** (score 100 / 100)

> Static analysis only: the file was never executed. A low score is not proof that a file is safe, and a high score is not proof that it is malicious. Treat findings as leads for further investigation.

## Why

| Points | Finding |
|---:|---|
| +25 | File is a Windows PE executable but is named with the extension '.pdf' |
| +25 | Process-injection API set present: CreateRemoteThread, VirtualAllocEx, WriteProcessMemory |
| +20 | Section UPX1 is both writable and executable (rwx) |
| +20 | Contains a PowerShell command with an encoded payload |
| +20 | YARA rule Process_Injection_APIs matched: API names used together for injecting code into another process |
| +20 | YARA rule Encoded_PowerShell matched: PowerShell launched with an encoded command |
| +15 | Section UPX1 has high entropy (7.95), suggesting packed or encrypted content |
| +15 | Download/execute APIs appear alongside embedded URLs |
| +15 | References a registry autorun key (possible persistence) |
| +15 | YARA rule Downloader_Pattern matched: Download-and-execute API alongside a URL |
| +15 | YARA rule Autorun_Persistence matched: References a registry autorun key used for persistence |
| +12 | 3 other suspicious API name(s) referenced |
| +10 | Section name 'UPX1' is associated with a known packer |
| +10 | YARA rule UPX_Packed matched: Section names or markers left by the UPX packer |

## File

| Property | Value |
|---|---|
| Size | 6,144 bytes |
| Type (from content) | Windows PE executable |
| Extension | .pdf **(mismatch)** |
| Entropy | 6.815 bits/byte |
| MD5 | `e7a90b5bf786464750c3de4908c1c05b` |
| SHA1 | `5a14146dd4bf4a8d35aa79d8182ac88d8071b3e5` |
| SHA256 | `d564b76281b9a163b18c00cc171f6d47ca3980f39f59543a1f6e55c2b291f41b` |

## PE headers

PE32 · x86 (i386) · Windows console · EXE  
Compiled: 2023-11-14 22:13:20 UTC · Entry point: `0x1000` · Image base: `0x400000`

| Section | Virtual size | Raw size | Permissions | Entropy |
|---|---:|---:|---|---:|
| `.text` | 335 | 512 | r-x | 4.25 |
| `.idata` | 332 | 512 | rw- | 2.892 |
| `UPX1` | 4,096 | 4,096 | rwx ⚠ | 7.95 |

### Imports

- **KERNEL32.dll**: OpenProcess, VirtualAllocEx, WriteProcessMemory, CreateRemoteThread, IsDebuggerPresent
- **URLMON.dll**: URLDownloadToFileA
- **SHELL32.dll**: ShellExecuteA

## Indicators from strings

41 strings extracted.

**URLs**

- `http://update-check.example.net/gate.php`

**Public IP addresses**

- `8.8.8.8`

**Email addresses**

- `operator@example.org`

**Registry paths**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater`

**Autorun keys**

- `  persist = HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater`

**Encoded PowerShell**

- `powershell.exe -NoP -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=`

**Suspicious API names**

- anti analysis: IsDebuggerPresent
- download execute: ShellExecuteA, URLDownloadToFileA
- process injection: CreateRemoteThread, VirtualAllocEx, WriteProcessMemory

## YARA

Rule files: default.yar

- **UPX_Packed** (+10): Section names or markers left by the UPX packer
- **Process_Injection_APIs** (+20): API names used together for injecting code into another process
- **Downloader_Pattern** (+15): Download-and-execute API alongside a URL
- **Autorun_Persistence** (+15): References a registry autorun key used for persistence
- **Encoded_PowerShell** (+20): PowerShell launched with an encoded command

---
Static File Intelligence 1.0.0 · analysed 2026-12-21T08:20:25Z
