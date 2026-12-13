"""Turn scan results into a readable table or JSON."""

from __future__ import annotations

import json
from typing import Any

SECTIONS = [
    ("members", "Members"),
    ("outside_collaborators", "Outside collaborators"),
    ("deploy_keys", "Deploy keys (machine access to repos)"),
    ("app_installations", "Installed GitHub Apps"),
]


def to_json(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2)


def _table(rows: list[dict]) -> str:
    columns = list(rows[0].keys())
    widths = {c: max(len(c), *(len(str(r.get(c, ""))) for r in rows)) for c in columns}
    line = "  ".join(c.upper().ljust(widths[c]) for c in columns)
    out = [line, "  ".join("-" * widths[c] for c in columns)]
    for r in rows:
        out.append("  ".join(str(r.get(c, "")).ljust(widths[c]) for c in columns))
    return "\n".join(out)


def to_text(result: dict[str, Any]) -> str:
    parts = [f"keyring-scan: GitHub org '{result['org']}'", ""]
    for key, title in SECTIONS:
        section = result[key]
        count = len(section["items"])
        parts.append(f"== {title} ({count}) ==")
        if section["error"]:
            parts.append(f"  ! Could not read this section. {section['error']}")
        elif count == 0:
            parts.append("  (none found)")
        else:
            parts.append(_table(section["items"]))
        parts.append("")
    return "\n".join(parts).rstrip() + "\n"
