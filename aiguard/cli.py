import argparse
import sys
from pathlib import Path

from .engine import scan
from .models import SEVERITY
from .report import to_json, to_markdown
from .review import MODEL


def main(argv=None):
    p = argparse.ArgumentParser(prog="aiguard", description="Find security problems in AI-written code")
    p.add_argument("path")
    p.add_argument("--no-llm", action="store_true", help="skip the Ollama review")
    p.add_argument("--offline", action="store_true", help="skip library and package checks")
    p.add_argument("--model", default=MODEL)
    p.add_argument("--exclude", action="append", default=[], help="folder or file name to skip")
    p.add_argument("--format", choices=["md", "json"], default="md")
    p.add_argument("-o", "--output")
    p.add_argument("--fail-on", choices=list(SEVERITY), default="high")
    a = p.parse_args(argv)
    try:
        findings, warnings, count = scan(a.path, not a.no_llm, not a.offline, a.exclude, a.model)
    except FileNotFoundError as e:
        print(e, file=sys.stderr)
        return 2
    text = to_json(findings, warnings) if a.format == "json" else to_markdown(findings, warnings, count)
    if a.output:
        Path(a.output).write_text(text, encoding="utf-8")
        print(f"{len(findings)} findings, {len(warnings)} warnings. Report: {a.output}")
    else:
        print(text)
    # the LLM verdict never changes the exit code, so injected text cannot pass a build
    return 1 if any(SEVERITY[f.severity] >= SEVERITY[a.fail_on] for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
