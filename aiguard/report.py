import json
from collections import Counter


def to_json(findings, warnings):
    return json.dumps({"findings": [f.to_dict() for f in findings], "warnings": warnings}, indent=2)


def to_markdown(findings, warnings, files_scanned):
    counts = Counter(f.severity for f in findings)
    out = ["# AI Code Guard report", "",
           f"Files scanned: {files_scanned} | High: {counts['high']} | "
           f"Medium: {counts['medium']} | Low: {counts['low']}", ""]
    if warnings:
        out += ["## Checks that did not fully run"] + [f"- {w}" for w in warnings] + [""]
    if not findings:
        out.append("No findings. This does not prove the code is secure.")
    for i, f in enumerate(findings, 1):
        out += [f"## {i}. [{f.severity.upper()}] {f.rule}",
                f"`{f.file}:{f.line}` (found by {f.tool})", "", f.message]
        if f.verdict:
            out += ["", f"**AI verdict:** {f.verdict}", "", f.explanation]
        if f.fix:
            out += ["", "**Suggested fix:**", "", *("    " + l for l in f.fix.splitlines())]
        out.append("")
    return "\n".join(out)
