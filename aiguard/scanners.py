"""Wrappers around Semgrep, Bandit and pip-audit, plus a small secret scanner."""
import json
import math
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from .files import JS
from .models import Finding

RULES = Path(__file__).parent / "rules"


def _run(cmd, cwd=None):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=600, cwd=cwd)


def _json(tool, proc, warnings):
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        warnings.append(f"{tool} failed: {proc.stderr.strip()[-300:] or 'no output'}")
        return None


def _batches(items, size=100):
    # Windows limits how long a command can be, so large projects are scanned in parts
    for i in range(0, len(items), size):
        yield items[i:i + size]


def semgrep(files, warnings):
    targets = [str(f) for f in files if f.suffix == ".py" or f.suffix in JS]
    if not targets:
        return []
    if not shutil.which("semgrep"):
        warnings.append("semgrep not installed, skipped")
        return []
    results = []
    for batch in _batches(targets):
        # --disable-nosem: a "nosemgrep" comment in AI code must not hide a problem
        data = _json("semgrep", _run(["semgrep", "scan", "--config", str(RULES), "--json",
                                      "--metrics=off", "--disable-version-check",
                                      "--disable-nosem", *batch]), warnings)
        results += (data or {}).get("results", [])
    levels = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    return [Finding("semgrep", r["check_id"].split(".")[-1],
                    levels.get(r["extra"]["severity"], "medium"), r["path"],
                    r["start"]["line"], r["extra"]["message"]) for r in results]


def bandit(files, warnings):
    targets = [str(f) for f in files if f.suffix == ".py"]
    if not targets:
        return []
    if not shutil.which("bandit"):
        warnings.append("bandit not installed, skipped")
        return []
    results = []
    for batch in _batches(targets):
        data = _json("bandit", _run(["bandit", "-f", "json", "-q", "--ignore-nosec", *batch]),
                     warnings) or {}
        for err in data.get("errors", []):
            warnings.append(f"bandit could not read {err.get('filename')}: {err.get('reason')}")
        results += data.get("results", [])
    # B105-B107 quote the password in their message, so it is replaced
    return [Finding("bandit", r["test_id"], r["issue_severity"].lower(), r["filename"],
                    r["line_number"],
                    "Possible hardcoded password." if r["test_id"] in {"B105", "B106", "B107"}
                    else r["issue_text"]) for r in results]


# ---------- secrets ----------
SECRET_PATTERNS = {
    "aws-access-key": r"\bAKIA[0-9A-Z]{16}\b",
    "github-token": r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
    "private-key": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "openai-style-key": r"\bsk-[A-Za-z0-9_-]{20,}\b",
    "db-url-with-password": r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^\s:@/]+:[^\s@/]+@",
}
ASSIGNMENT = re.compile(
    r"""(?i)\b\w*(?:password|passwd|secret|token|api_?key)\w*["']?\s*[:=]\s*["']([^"']{8,})["']""")
PLACEHOLDER = re.compile(r"(?i)example|change.?me|your[_-]|xxx|<.*>|\$\{|dummy")


def _entropy(s):
    return -sum(n / len(s) * math.log2(n / len(s)) for n in Counter(s).values())


def redact(line):
    """Hide secret values so they never reach the report or the LLM."""
    for pattern in SECRET_PATTERNS.values():
        line = re.sub(pattern, "[REDACTED]", line)
    return ASSIGNMENT.sub(lambda m: m.group(0).replace(m.group(1), "[REDACTED]"), line)


def secrets(files, warnings):
    out = []
    for f in files:
        try:
            text = f.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            name = next((n for n, p in SECRET_PATTERNS.items() if re.search(p, line)), None)
            if not name:
                m = ASSIGNMENT.search(line)
                if m and not PLACEHOLDER.search(m.group(1)) and _entropy(m.group(1)) >= 2.5:
                    name = "hardcoded-credential"
            if name:
                out.append(Finding("secrets", name, "high", str(f), number,
                                   "Secret written directly in the code. Move it to an "
                                   "environment variable and change the leaked value."))
    return out


# ---------- known-vulnerable libraries ----------
PINNED = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.+!-]+)")


def vulnerable_deps(files, warnings):
    out = []
    for req in (f for f in files if f.name.startswith("requirements") and f.suffix == ".txt"):
        lines = req.read_text(errors="ignore").splitlines()
        pins = {m.group(1).lower(): (f"{m.group(1)}=={m.group(2)}", i)
                for i, line in enumerate(lines, 1) if (m := PINNED.match(line))}
        if not pins:
            continue
        if not shutil.which("pip-audit"):
            warnings.append("pip-audit not installed, skipped")
            return out
        # Only clean "name==version" lines are passed on, and nothing gets installed or built
        with tempfile.TemporaryDirectory() as tmp:
            clean = Path(tmp) / "pins.txt"
            clean.write_text("\n".join(spec for spec, _ in pins.values()))
            data = _json("pip-audit", _run(["pip-audit", "-r", str(clean), "--no-deps",
                                            "--disable-pip", "-f", "json"], cwd=tmp), warnings)
        for dep in (data or {}).get("dependencies", []):
            if dep.get("vulns"):
                _, line = pins.get(dep["name"].lower(), ("", 1))
                ids = ", ".join(sorted({v["id"] for v in dep["vulns"]})[:5])
                fixes = sorted({x for v in dep["vulns"] for x in v.get("fix_versions", [])})
                out.append(Finding("pip-audit", "vulnerable-dependency", "high", str(req), line,
                                   f"{dep['name']} {dep['version']} has known vulnerabilities: {ids}. "
                                   f"Fixed versions: {', '.join(fixes) or 'none listed'}"))
    return out
