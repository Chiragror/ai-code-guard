"""MCP server: lets an AI coding assistant check its own code."""
import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from .engine import scan
from .report import to_markdown

ROOT = Path(os.environ.get("AIGUARD_ROOT", ".")).resolve()
mcp = FastMCP("ai-code-guard")


@mcp.tool()
def scan_code(path: str = ".", use_llm: bool = False) -> str:
    """Scan a file or folder inside the project for security problems."""
    target = (ROOT / path).resolve()
    if not target.is_relative_to(ROOT):
        return "Refused: path is outside the project folder."
    try:
        findings, warnings, count = scan(target, use_llm=use_llm)
    except FileNotFoundError as e:
        return str(e)
    return to_markdown(findings, warnings, count)


if __name__ == "__main__":
    mcp.run()
