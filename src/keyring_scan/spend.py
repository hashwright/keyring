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
    """Short risk labels for one key, most serious first."""
    if item.get("status", "active") != "active":
        return ""
    notes = []
    if item.get("creator_left"):
        notes.append("creator left")
    if item.get("owner_lost_access"):
        notes.append("owner lost access")
    if item.get("key_type") == "legacy":
        notes.append("legacy: outlives everyone")
    if item.get("no_owner") and item.get("key_type") != "legacy":
        notes.append("no human owner")
    if item.get("unused_30d"):
        notes.append("unused 30d+")
    if item.get("expires") == "never":
        notes.append("never expires")
    if item.get("spend_cap") == "none":
        notes.append("no spend cap")
    return ", ".join(notes)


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

    def count(test) -> int:
        return sum(1 for i in active if test(i))

    for n, text in (
        (count(lambda i: i.get("creator_left")), "created by someone who has left"),
        (count(lambda i: i.get("owner_lost_access")), "whose owner lost project access"),
        (count(lambda i: i.get("key_type") == "legacy"), "legacy (outlive{s} every leaver)"),
        (count(lambda i: i.get("no_owner") and i.get("key_type") != "legacy"), "with no human owner"),
        (count(lambda i: i.get("unused_30d")), "unused for 30+ days"),
        (count(lambda i: i.get("expires") == "never"), "never expire{s}"),
        (count(lambda i: i.get("spend_cap") == "none"), "with no spend cap"),
    ):
        if n:
            parts.append(f"{n} {text.format(s='s' if n == 1 else '')}")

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
