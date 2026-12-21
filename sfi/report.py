"""Human-readable Markdown report from an analysis result."""

from __future__ import annotations


def _esc(s: object) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def to_markdown(r: dict) -> str:
    f, a, ident = r["file"], r["assessment"], r["identification"]
    out: list[str] = []
    w = out.append

    w(f"# Static analysis report: `{f['name']}`\n")
    w(f"**Verdict: {a['verdict']}** (score {a['score']} / 100)\n")
    w(f"> {a['disclaimer']}\n")

    w("## Why\n")
    if a["reasons"]:
        w("| Points | Finding |\n|---:|---|")
        for reason in a["reasons"]:
            w(f"| +{reason['points']} | {_esc(reason['finding'])} |")
    else:
        w("No scoring rules fired.")
    w("")

    w("## File\n")
    w("| Property | Value |\n|---|---|")
    w(f"| Size | {f['size_bytes']:,} bytes |")
    w(f"| Type (from content) | {_esc(ident['type'])} |")
    w(f"| Extension | {ident['extension'] or 'none'}{' **(mismatch)**' if ident['extension_mismatch'] else ''} |")
    w(f"| Entropy | {r['entropy']} bits/byte |")
    for k in ("md5", "sha1", "sha256"):
        w(f"| {k.upper()} | `{f[k]}` |")
    w("")

    pe = r.get("pe")
    if pe and "error" not in pe:
        w("## PE headers\n")
        w(f"{pe['format']} · {pe['machine']} · {pe['subsystem']} · {'DLL' if pe['is_dll'] else 'EXE'}  ")
        w(f"Compiled: {pe['timestamp_utc'] or 'zeroed'} · Entry point: `{pe['entry_point']}` · Image base: `{pe['image_base']}`\n")
        w("| Section | Virtual size | Raw size | Permissions | Entropy |\n|---|---:|---:|---|---:|")
        for s in pe["sections"]:
            flag = " ⚠" if "w" in s["permissions"] and "x" in s["permissions"] else ""
            w(f"| `{_esc(s['name'])}` | {s['virtual_size']:,} | {s['raw_size']:,} | {s['permissions']}{flag} | {s['entropy']} |")
        w("")
        if pe["imports"]:
            w("### Imports\n")
            for dll, funcs in pe["imports"].items():
                w(f"- **{_esc(dll)}**: {', '.join(funcs[:40])}{' …' if len(funcs) > 40 else ''}")
            w("")
        for warn in pe["warnings"]:
            w(f"- Parser warning: {_esc(warn)}")
    elif pe:
        w(f"## PE headers\n\nCould not parse: {_esc(pe['error'])}\n")

    ind = r["strings"]["indicators"]
    w("## Indicators from strings\n")
    w(f"{r['strings']['total_extracted']:,} strings extracted.\n")
    labels = [("urls", "URLs"), ("ip_addresses", "Public IP addresses"), ("email_addresses", "Email addresses"),
              ("registry_paths", "Registry paths"), ("autorun_registry_keys", "Autorun keys"), ("encoded_powershell", "Encoded PowerShell")]
    any_ind = False
    for key, label in labels:
        if ind[key]:
            any_ind = True
            w(f"**{label}**\n")
            for v in ind[key][:20]:
                w(f"- `{_esc(v)}`")
            w("")
    if ind["suspicious_apis"]:
        any_ind = True
        w("**Suspicious API names**\n")
        for group, names in ind["suspicious_apis"].items():
            w(f"- {group.replace('_', ' ')}: {', '.join(names)}")
        w("")
    if not any_ind:
        w("No network, persistence or API indicators found.\n")

    y = r["yara"]
    w("## YARA\n")
    if y["status"] == "ok":
        w(f"Rule files: {', '.join(y['rule_files'])}\n")
        if y["matches"]:
            for m in y["matches"]:
                w(f"- **{m['rule']}** (+{m['weight']}): {_esc(m['description'])}")
        else:
            w("No rules matched.")
    else:
        w(f"YARA scan {y['status']}: {_esc(y['detail'])}")
    w("")
    w(f"---\n{r['tool']['name']} {r['tool']['version']} · analysed {r['analysed_at']}\n")
    return "\n".join(out)
