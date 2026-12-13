"""Time windows, money formatting and the one-line summary shared by the AI connectors."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

DAY = 86400
SCHEMA_VERSION = 1  # Bump only for breaking changes. We only ever add fields.


def windows(now: float) -> tuple[int, int]:
    """Start of the 30-day and 7-day windows (UTC midnights, today included)."""
    today = int(now // DAY * DAY)
    return today - 29 * DAY, today - 6 * DAY


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def date_of(ts: float | None) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d") if ts else ""


def parse_iso(value: str | None) -> float | None:
    """RFC 3339 string -> unix seconds. Handles the trailing Z on Python 3.10."""
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def money(value: float | None) -> str:
    return "n/a" if value is None else f"${value:,.2f}"


def note(item: dict[str, Any]) -> str:
    if item.get("status", "active") != "active":
        return ""
    notes = []
    if item.get("no_owner"):
        notes.append("no human owner")
    if item.get("unused_30d"):
        notes.append("unused 30d+")
    return "; ".join(notes)


def summary_line(label: str, result: dict[str, Any]) -> str:
    keys, spend = result["keys"], result["spend"]
    if keys["error"]:
        return f"{label}: could not list keys (see below)."
    items = keys["items"]
    active = [i for i in items if i.get("status", "active") == "active"]
    head = f"{len(items)} key{'' if len(items) == 1 else 's'}"
    if len(active) != len(items):
        head += f" ({len(active)} active)"
    parts = [head]

    no_owner = sum(1 for i in active if i.get("no_owner"))
    if no_owner:
        parts.append(f"{no_owner} with no human owner")
    unused = sum(1 for i in active if i.get("unused_30d"))
    if unused:
        parts.append(f"{unused} unused for 30+ days")

    if spend["error"]:
        parts.append("spend unavailable (see below)")
    else:
        spenders = [i for i in items if (i.get("spend_7d_usd") or 0) > 0]
        if spenders:
            top = max(spenders, key=lambda i: i["spend_7d_usd"])
            parts.append(f"top spend {money(top['spend_7d_usd'] / 7)}/day on '{top['name']}' (last 7 days)")
        else:
            parts.append("no spend on any key in the last 7 days")
        other = spend.get("not_tied_to_listed_key_30d_usd") or 0
        if other >= 0.01:
            parts.append(f"{money(other)} in 30 days not tied to a listed key")
    return f"{label}: " + ", ".join(parts) + "."
