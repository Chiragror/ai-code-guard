# AI Code Guard

Finds security problems in AI-written code (Python and JavaScript/TypeScript).

```
files -> Semgrep + Bandit + secrets + pip-audit + package check -> Ollama review -> report
```

## Setup
Needs Python 3.10+. In the project folder:

    python -m venv .venv
    .venv\Scripts\activate        # Windows
    source .venv/bin/activate     # Linux / macOS
    pip install -r requirements.txt

For the AI review, install Ollama and run `ollama pull gemma4:e2b`.
To use another model, add `--model NAME`.

## Use

    python -m aiguard.cli samples --no-llm            # quick first run
    python -m aiguard.cli samples -o report.md        # with AI review
    python -m aiguard.cli path/to/project -o report.md

Exit code: 0 = nothing at or above `--fail-on` (default high), 1 = found, 2 = bad path.
Read the "Checks that did not fully run" section before trusting a clean result.

## MCP server
Add to your MCP client's config, using full paths:

    {"mcpServers": {"ai-code-guard": {
      "command": "/path/to/ai-code-guard/.venv/bin/python",
      "args": ["-m", "aiguard.mcp_server"],
      "env": {"PYTHONPATH": "/path/to/ai-code-guard", "AIGUARD_ROOT": "/path/to/your/project"}}}}

On Windows the command ends in `.venv\\Scripts\\python.exe`.

## GitHub Action
`.github/workflows/security.yml` scans this repo on every push and pull request.

## Safety design
- Scanned code is never imported, run or installed.
- `nosec` / `nosemgrep` comments are ignored.
- Secrets are redacted before reaching the LLM or report.
- The LLM only adds comments. It cannot delete findings or change the exit code.
- The package check sends package and import names to PyPI/npm. Use `--offline` for private code.

## Limits
Pattern-based, so it misses logic flaws such as broken access control. Vulnerable-library
checks cover pinned Python requirements only. A clean report does not prove code is secure.

## Test

    python -m pytest -q
