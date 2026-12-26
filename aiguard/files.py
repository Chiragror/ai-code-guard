"""Collect the files to scan. Nothing here ever imports or runs the scanned code."""
from pathlib import Path

SKIP = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"}
JS = {".js", ".jsx", ".ts", ".tsx"}
MAX_BYTES = 1_000_000


def collect(root: Path, exclude=()):
    root = root.resolve()
    candidates = [root] if root.is_file() else sorted(root.rglob("*"))
    out = []
    for p in candidates:
        # symlinks could point outside the project, so they are skipped
        if p.is_symlink() or not p.is_file() or p.stat().st_size > MAX_BYTES:
            continue
        parts = p.relative_to(root).parts if p != root else (p.name,)
        if SKIP.intersection(parts) or set(exclude).intersection(parts):
            continue
        out.append(p)
    return out
