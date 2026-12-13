"""Turn scan results into a readable table or JSON."""

from __future__ import annotations

import json
from typing import Any

from .spend import money, note

SECTIONS = [
    ("org_settings", "Org settings"),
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
    line = "  ".join(c.upper().ljust(widths[c]) for c in columns).rstrip()
    out = [line, "  ".join("-" * widths[c] for c in columns)]
    for r in rows:
        out.append("  ".join(str(r.get(c, "")).ljust(widths[c]) for c in columns).rstrip())
    return "\n".join(out)


def github_summary(result: dict[str, Any]) -> str:
    def count(key: str, noun: str) -> str:
        section = result.get(key, {"items": [], "error": None})
        if section["error"]:
            return f"? {noun}s"
        n = len(section["items"])
        return f"{n} {noun}{'' if n == 1 else 's'}"

    members = result["members"]
    admins = sum(1 for m in members["items"] if m.get("role") == "admin")
    keys = result["deploy_keys"]
    writable = sum(1 for k in keys["items"] if k.get("write_access"))
    parts = [
        count("members", "member") + ("" if members["error"] else f" ({admins} admin{'' if admins == 1 else 's'})"),
        count("outside_collaborators", "outside collaborator"),
        count("deploy_keys", "deploy key") + ("" if keys["error"] or not writable else f" ({writable} can write)"),
        count("app_installations", "installed app"),
    ]
    settings = result.get("org_settings", {"items": [], "error": "missing"})
    if not settings["error"] and settings["items"]:
        parts.append(f"deploy keys {settings['items'][0]['meaning']}")
    return "GitHub: " + ", ".join(parts) + "."


def to_text(result: dict[str, Any]) -> str:
    parts = [f"keyring-scan: GitHub org '{result['org']}'", github_summary(result), ""]
    for key, title in SECTIONS:
        section = result[key]
        count = len(section["items"])
        parts.append(f"== {title} ({count}) ==" if key != "org_settings" else f"== {title} ==")
        if section["error"]:
            parts.append(f"  ! Could not read this section. {section['error']}")
        elif count == 0:
            parts.append("  (none found)")
        else:
            parts.append(_table(section["items"]))
        parts.append("")
    return "\n".join(parts).rstrip() + "\n"


def _ai_rows(provider: str, items: list[dict]) -> list[dict]:
    rows = []
    for i in items:
        row = {"project": i["project"]} if provider == "openai" else {"workspace": i["workspace"]}
        row.update({"name": i["name"], "owner": i["owner"], "created": i["created"]})
        if provider == "openai":
            row["last used"] = i["last_used"]
        else:
            row["status"] = i["status"]
            row["last spend"] = i["last_spend"]
        row.update({"spend 7d": money(i["spend_7d_usd"]), "spend 30d": money(i["spend_30d_usd"]), "note": note(i)})
        rows.append(row)
    return rows


def ai_to_text(result: dict[str, Any]) -> str:
    label = {"openai": "OpenAI organization", "anthropic": "Anthropic organization"}[result["provider"]]
    keys, spend = result["keys"], result["spend"]
    parts = [f"keyring-scan: {label}", result["summary"], "", f"== API keys ({len(keys['items'])}) =="]
    if keys["error"]:
        parts.append(f"  ! Could not list keys. {keys['error']}")
    elif not keys["items"]:
        parts.append("  (none found)")
    else:
        parts.append(_table(_ai_rows(result["provider"], keys["items"])))
    parts.append("")
    if spend["error"]:
        parts.append(f"  ! Could not read spend. {spend['error']}")
    else:
        parts.append(
            f"Spend is per key over whole UTC days since {spend['window_start'][:10]}, as billed by the "
            "provider; today may be incomplete."
        )
    return "\n".join(parts).rstrip() + "\n"
