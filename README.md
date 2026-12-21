# Static File Intelligence

Static malware triage for a single suspicious file. It identifies the file, measures it, pulls out indicators and explains its verdict, **without ever executing it**.

```
$ sfi invoice.pdf
invoice.pdf  ·  Windows PE executable  ·  6,144 bytes
sha256 d564b76281b9a163b18c00cc171f6d47ca3980f39f59543a1f6e55c2b291f41b

Verdict: Highly suspicious (score 100/100)
  +25  File is a Windows PE executable but is named with the extension '.pdf'
  +25  Process-injection API set present: CreateRemoteThread, VirtualAllocEx, WriteProcessMemory
  +20  Section UPX1 is both writable and executable (rwx)
  ...
```

The sample above is a **harmless test fixture**, not malware: see [Safety](#safety).

## What it checks

| Area | What happens |
|---|---|
| Hashes | MD5, SHA-1 and SHA-256, for lookups in threat-intelligence sources |
| File identification | Type from magic bytes, not the extension. Flags executables disguised as documents. |
| Entropy | Whole-file and per-section Shannon entropy. High values suggest packing or encryption. |
| Strings | ASCII and UTF-16LE extraction, classified into URLs, public IPs, emails, registry paths, autorun keys, encoded PowerShell and suspicious Windows API names |
| PE headers | Machine, compile time, entry point, subsystem, sections with permissions and entropy, imported DLLs and functions. Its own bounds-checked parser, no `pefile` dependency. |
| YARA | Bundled rule set in `sfi/rules/`, or your own rules with `--rules`. Works with **yara-python** or **YARA-X**. |
| Verdict | A 0 to 100 score with **every contributing reason listed**, so an analyst can check or reject the reasoning |

## Supported file types

Any file can be analysed: hashing, entropy, string extraction and YARA matching work on raw bytes. Identification comes from magic bytes, never from the file name.

| Depth | Types |
|---|---|
| Full structural parsing | Windows PE: EXE and DLL, 32-bit (PE32) and 64-bit (PE32+) |
| Identified, then scanned as bytes | ELF, Mach-O (32/64-bit), DOS MZ, PDF, OLE2 (legacy Office, MSI), RTF, ZIP (and DOCX/XLSX/JAR/APK), RAR, 7-Zip, gzip, PNG, JPEG, GIF, shebang scripts, plain ASCII text |
| Anything else | Reported as "Unknown or plain data" and scanned as bytes |

Archives are **not** extracted, so a file hidden inside a ZIP is only seen through strings and YARA.

## Architecture

```
            file path
                │  opened read-only, size-checked (200 MB limit)
                ▼
          analyzer.analyze()
   ┌────────┬────────┼─────────┬──────────┐
   ▼        ▼        ▼         ▼          ▼
 hashes  identify  entropy  strings   pe (if PE)
                                         │
                yara_scan (yara-python → YARA-X → none)
                          │
                          ▼
            scoring: each finding adds points
            and a written reason (capped at 100)
                          │
              ┌───────────┴───────────┐
              ▼                       ▼
         JSON report           Markdown report (report.py)
                                      │
                               cli.py prints a summary
                               and sets the exit code
```

Each module takes bytes and returns plain data, so modules can be tested on their own with synthetic input. Nothing in the pipeline writes to, runs or unpacks the sample.

## Install and run

Requires Python 3.10 or newer.

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[yarax]"        # or ".[yara]" for yara-python, or "." with no YARA

sfi suspicious.bin                          # summary in the terminal
sfi suspicious.bin --json report.json       # full machine-readable report
sfi suspicious.bin --md report.md           # full human-readable report
sfi suspicious.bin --rules ./my-rules/      # use your own YARA rules
sfi suspicious.bin --json -                 # JSON to stdout, for piping
```

Exit codes: `0` no strong indicators · `1` suspicious · `3` highly suspicious · `2` error. This lets the tool act as a gate in scripts.

## Example reports

Generated from the test fixtures by `python -m scripts.make_examples`:

| Example | Verdict | Report |
|---|---|---|
| Plain-text notes | No strong indicators (0) | [Markdown](examples/benign-notes.md) · [JSON](examples/benign-notes.json) |
| Minimal, ordinary executable | No strong indicators (0) | [Markdown](examples/plain-executable.md) · [JSON](examples/plain-executable.json) |
| Executable posing as `invoice.pdf` with injection imports, a packed RWX section and planted indicators | Highly suspicious (100) | [Markdown](examples/disguised-injector.md) · [JSON](examples/disguised-injector.json) |

## Safety

- **Samples are never executed.** The target is opened read-only and handled purely as bytes. There is no `subprocess`, no dynamic loading, and nothing is decompressed or unpacked. A test asserts that the file's bytes and modification time are unchanged after analysis.
- **No real malware in this repository.** `tests/fixtures.py` builds structurally valid but inert files at test time. The "injector" is a PE whose code section is a single `RET` instruction. It *names* suspicious APIs in its import table, so there is something to detect, but contains no logic. Binary fixtures are written to a temporary folder and deleted afterwards. Only text reports are committed.
- **Hostile input is expected.** Every PE read is bounds-checked and every count is capped. A fuzz test mutates header bytes hundreds of times and requires the parser to either succeed or raise a typed `PEFormatError`, never crash or hang. Files over 200 MB are refused.
- **Analysing real samples:** work inside an isolated virtual machine with networking disabled, keep samples in password-protected archives, and never store them in this repository (`.gitignore` excludes the usual names).

## Limitations and false positives

- **Packed is not malicious.** Installers, games and commercial software are often compressed or protected. High entropy and packer section names are reported as findings, not convictions.
- **Strings can mislead in both directions.** Legitimate software is full of URLs and API names. Malware often encrypts its strings, so a clean string scan proves nothing.
- **Signals overlap.** Some traits are counted by both the built-in checks and a YARA rule (process injection, for example), so the score saturates quickly. The reasons list matters more than the number.
- **Static analysis has a ceiling.** It cannot observe runtime behaviour, decrypted payloads or network activity. That requires dynamic analysis in a sandbox, which is deliberately out of scope here.
- **The bundled rules are broad.** They're written to surface traits worth a second look. Expect hits on developer tools, installers and security software.
- **PE focus.** Deep structural parsing covers Windows PE files only. ELF, Mach-O, Office and PDF files are identified, scanned for strings and matched against YARA rules, but their internal structure isn't parsed.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

The 26 tests cover hashing, entropy, magic-byte identification, PE headers, sections and imports, truncated and fuzzed input, string extraction (ASCII and UTF-16), indicator classification and IP filtering, scoring, report rendering, the YARA rules against positive and benign input, the "no YARA engine" path, read-only handling and the CLI.

## Project layout

```
sfi/
  analyzer.py    orchestration and transparent scoring
  pe.py          bounds-checked PE parser
  identify.py    magic-byte identification
  strings.py     extraction and indicator classification
  entropy.py     Shannon entropy
  yara_scan.py   yara-python / YARA-X integration
  report.py      Markdown report
  cli.py         command-line interface
  rules/         bundled YARA rules
tests/           fixtures and test suite
examples/        generated example reports
```

## Licence

MIT © Ivy Kanana
