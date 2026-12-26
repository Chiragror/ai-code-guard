"""One function that runs the whole pipeline. Used by the CLI and the MCP server."""
from pathlib import Path

from . import packages, review, scanners
from .files import collect
from .models import SEVERITY


def scan(path, use_llm=True, check_network=True, exclude=(), model=review.MODEL):
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(f"No such file or folder: {path}")
    files, warnings, findings = collect(root, exclude), [], []
    checks = [scanners.semgrep, scanners.bandit, scanners.secrets]
    if check_network:
        checks += [scanners.vulnerable_deps, packages.check]
    for check in checks:
        try:
            findings += check(files, warnings)
        except Exception as e:  # one broken scanner must not hide the others' results
            warnings.append(f"{check.__module__}.{check.__name__} crashed: {e}")
    findings.sort(key=lambda f: (-SEVERITY[f.severity], f.file, f.line))
    if use_llm:
        review.review(findings, warnings, model)
    return findings, warnings, len(files)
