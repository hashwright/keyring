"""`keyring-scan agents`: find live-looking keys saved in AI agent and MCP config files.

Coding agents and MCP servers keep config in small JSON/TOML files next to the code.
Keys end up there in two ways: pasted into an MCP server's `env`, or captured when a
command containing a key is approved with "don't ask again" (Claude Code saves it to
.claude/settings.local.json). If that file is committed, everyone with repo access
has the key.

Local only: reads files, runs `git` to see if a file is tracked, makes no network call.
Only the key's type and last 4 characters are ever shown.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Any

from .spend import SCHEMA_VERSION

# Config files written by agents and MCP clients, relative to a repo root.
REPO_FILES = [
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".codex/config.toml",
    ".gemini/settings.json",
    ".windsurf/mcp_config.json",
]

# The same tools' per-user files (checked with --home).
HOME_FILES = [
    ".claude.json",
    ".claude/settings.json",
    ".cursor/mcp.json",
    ".codex/config.toml",
    ".gemini/settings.json",
    ".codeium/windsurf/mcp_config.json",
    "Library/Application Support/Claude/claude_desktop_config.json",
    ".config/Claude/claude_desktop_config.json",
]

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".mypy_cache"}

# High-confidence key formats only. Order matters: specific prefixes before generic ones.
PATTERNS = [
    ("Anthropic", re.compile(r"sk-ant-[a-z]+\d*-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI", re.compile(r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI", re.compile(r"sk-(?!ant-)[A-Za-z0-9]{40,}")),
    ("GitHub", re.compile(r"github_pat_[A-Za-z0-9_]{50,}")),
    ("GitHub", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}")),
    ("AWS", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("Google", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("Slack", re.compile(r"xox[abposr]-[A-Za-z0-9\-]{10,}")),
    ("Stripe", re.compile(r"(?:sk|rk)_live_[A-Za-z0-9]{20,}")),
]


def mask(secret: str) -> str:
    """Type prefix + last 4 characters, e.g. 'sk-proj-...a1b2'."""
    prefix = re.match(r"[A-Za-z]+[-_](?:[a-z]+\d*[-_])?", secret)
    return f"{prefix.group(0) if prefix else secret[:4]}...{secret[-4:]}"


def _context(line: str) -> str:
    if "Bash(" in line or "Shell(" in line or "PowerShell(" in line:
        return "inside a saved 'always allow' command"
    if re.search(r'"(env|headers)"|_KEY|TOKEN|Authorization', line, re.I):
        return "in an MCP server / tool setting"
    return "in the file"


def _git_state(path: Path) -> str:
    """tracked | ignored | untracked | not in git | unknown."""
    folder = str(path.parent)
    try:
        inside = subprocess.run(["git", "-C", folder, "rev-parse", "--is-inside-work-tree"],
                                capture_output=True, text=True, timeout=10)
        if inside.returncode != 0:
            return "not in git"
        if subprocess.run(["git", "-C", folder, "ls-files", "--error-unmatch", path.name],
                          capture_output=True, timeout=10).returncode == 0:
            return "tracked"
        if subprocess.run(["git", "-C", folder, "check-ignore", "-q", path.name],
                          capture_output=True, timeout=10).returncode == 0:
            return "ignored"
        return "untracked"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


RISK = {
    "tracked": "COMMITTED: anyone with the repo (and its history) has this key. Rotate it.",
    "untracked": "not gitignored: one `git add .` from being committed. Move it out, or gitignore the file.",
    "ignored": "local only (gitignored). Still readable by any tool or agent on this machine.",
    "not in git": "local only. Still readable by any tool or agent on this machine.",
    "unknown": "could not check git status.",
}


def find_config_files(roots: list[str], home: bool) -> list[Path]:
    wanted = {Path(f).as_posix() for f in REPO_FILES}
    found: list[Path] = []
    for root in roots:
        base = Path(root).resolve()
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in filenames:
                full = Path(dirpath) / name
                rel = full.relative_to(base).as_posix()
                if any(rel == w or rel.endswith("/" + w) for w in wanted):
                    found.append(full)
    if home:
        user = Path.home()
        candidates = [user / f for f in HOME_FILES]
        appdata = os.environ.get("APPDATA")
        if appdata:
            candidates.append(Path(appdata) / "Claude" / "claude_desktop_config.json")
        found += [c for c in candidates if c.is_file()]
    # De-duplicate, keep order.
    seen, unique = set(), []
    for f in found:
        if f not in seen:
            seen.add(f)
            unique.append(f)
    return unique


def scan_file(path: Path) -> list[dict[str, Any]]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    findings, seen = [], set()
    for number, line in enumerate(text.splitlines(), start=1):
        for provider, pattern in PATTERNS:
            for match in pattern.finditer(line):
                secret = match.group(0)
                if secret in seen:
                    continue
                seen.add(secret)
                findings.append({"line": number, "provider": provider, "hint": mask(secret), "context": _context(line)})
    return findings


def scan(roots: list[str], home: bool = False) -> dict[str, Any]:
    files = find_config_files(roots, home)
    findings = []
    for path in files:
        hits = scan_file(path)
        if not hits:
            continue
        state = _git_state(path)
        for hit in hits:
            findings.append({"file": str(path), "git": state, "risk": RISK[state], **hit})
    order = {"tracked": 0, "untracked": 1, "unknown": 2, "ignored": 3, "not in git": 4}
    findings.sort(key=lambda f: (order[f["git"]], f["file"], f["line"]))
    return {"schema_version": SCHEMA_VERSION, "report": "agents", "files_checked": [str(f) for f in files],
            "findings": findings}


def to_text(result: dict[str, Any]) -> str:
    files, findings = result["files_checked"], result["findings"]
    committed = sum(1 for f in findings if f["git"] == "tracked")
    head = (f"Agents: {len(findings)} key{'' if len(findings) == 1 else 's'} in {len(files)} agent/MCP config "
            f"file{'' if len(files) == 1 else 's'}" + (f", {committed} COMMITTED to git" if committed else "") + "."
            if findings else f"Agents: no keys found in {len(files)} agent/MCP config file{'' if len(files) == 1 else 's'}.")
    out = ["keyring-scan: keys saved in AI agent and MCP config files", head, ""]
    for f in findings:
        out.append(f"  {f['provider']:<9} {f['hint']:<22} {f['file']}:{f['line']}  ({f['context']})")
        out.append(f"  {'':<9} {f['risk']}")
    if findings:
        out += ["", "Fix: replace the value with an environment variable reference (e.g. \"${OPENAI_API_KEY}\"),",
                "rotate any key that was ever committed, and gitignore .claude/settings.local.json."]
    if not files:
        out.append("  No agent/MCP config files found here. Add --home to check your user-level configs too.")
    return "\n".join(out).rstrip() + "\n"
