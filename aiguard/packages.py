"""Catch libraries that AI invented ("slopsquatting") or that look like typos."""
import ast
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from difflib import SequenceMatcher

from .models import Finding

POPULAR = {
    "pypi": {"requests", "numpy", "pandas", "flask", "django", "fastapi", "pydantic", "sqlalchemy",
             "boto3", "pytest", "scipy", "pillow", "pyyaml", "cryptography", "playwright",
             "beautifulsoup4", "selenium", "psycopg2", "uvicorn", "httpx", "openai", "langchain"},
    "npm": {"react", "express", "lodash", "axios", "next", "vue", "webpack", "typescript",
            "mongoose", "dotenv", "jsonwebtoken", "bcrypt", "cors", "eslint", "moment"},
}
# import name -> name on PyPI, where the two differ
IMPORT_NAMES = {"yaml": "pyyaml", "PIL": "pillow", "bs4": "beautifulsoup4", "cv2": "opencv-python",
                "sklearn": "scikit-learn", "dotenv": "python-dotenv", "jwt": "pyjwt",
                "Crypto": "pycryptodome", "docx": "python-docx", "fitz": "pymupdf"}


def lookup(ecosystem, name):
    """Return (exists, first_release_datetime_or_None). Raises OSError if offline."""
    quoted = urllib.parse.quote(name, safe="@")
    url = (f"https://pypi.org/pypi/{quoted}/json" if ecosystem == "pypi"
           else f"https://registry.npmjs.org/{quoted}")
    try:
        with urllib.request.urlopen(url, timeout=15) as resp:
            data = json.load(resp)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False, None
        raise
    if ecosystem == "pypi":
        dates = [f["upload_time_iso_8601"] for files in data["releases"].values() for f in files]
    else:
        dates = [data.get("time", {}).get("created")]
    dates = [datetime.fromisoformat(d.replace("Z", "+00:00")) for d in dates if d]
    return True, min(dates) if dates else None


def declared(files):
    """Yield (ecosystem, package, file, line, source) without running any code."""
    local = {f.stem for f in files if f.suffix == ".py"} | {p.name for f in files for p in f.parents}
    for f in files:
        text = f.read_text(errors="ignore")
        if f.name.startswith("requirements") and f.suffix == ".txt":
            for i, line in enumerate(text.splitlines(), 1):
                m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[|[=<>~!;#]|$)", line)
                if m:
                    yield "pypi", m.group(1).lower(), f, i, "requirements"
        elif f.name == "package.json":
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue
            for key in ("dependencies", "devDependencies"):
                for name, spec in data.get(key, {}).items():
                    if str(spec).startswith(("file:", "workspace:", "link:")):
                        continue
                    line = next((i for i, l in enumerate(text.splitlines(), 1) if f'"{name}"' in l), 1)
                    yield "npm", name, f, line, "requirements"
        elif f.suffix == ".py":
            try:
                tree = ast.parse(text)
            except (SyntaxError, ValueError):
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    names = [node.module]
                else:
                    continue
                for full in names:
                    top = full.split(".")[0]
                    if top not in sys.stdlib_module_names and top not in local:
                        yield "pypi", IMPORT_NAMES.get(top, top).lower(), f, node.lineno, "import"


def check(files, warnings, lookup=lookup):
    out, seen = [], set()
    for eco, name, f, line, source in declared(files):
        if (eco, name) in seen:
            continue
        seen.add((eco, name))
        close = next((p for p in POPULAR[eco] if p != name
                      and SequenceMatcher(None, name, p).ratio() >= 0.85), None)
        if close:
            out.append(Finding("packages", "possible-typosquat", "medium", str(f), line,
                               f"'{name}' looks very like the popular package '{close}'. "
                               "Check the spelling."))
        try:
            exists, first = lookup(eco, name)
        except OSError as e:
            warnings.append(f"package check stopped, could not reach the registry: {e}")
            break
        if not exists:
            severity = "high" if source == "requirements" else "medium"
            out.append(Finding("packages", "package-not-found", severity, str(f), line,
                               f"'{name}' is not on {eco}. AI may have invented it, or it is private. "
                               "Do not install it until you have checked."))
        elif first and (datetime.now(timezone.utc) - first).days < 90:
            out.append(Finding("packages", "very-new-package", "medium", str(f), line,
                               f"'{name}' was first published less than 90 days ago."))
    return out
