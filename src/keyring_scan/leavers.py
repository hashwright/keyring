"""Leaver report: a pre-offboarding safety check, run BEFORE (or after) removing someone.

Since mid-2026, providers tie most new keys to a person: Anthropic personal keys "stop working
when you leave the organization", OpenAI user-owned keys act as their owner, and GitHub tokens
act as their user. So for each thing a person has, the useful question is what removing them does:

  access    they can still get in: remove them
  breaks    acts as them AND was used in the last 7 days: removing them will break it,
            so move it to a service account first
  stops     acts as them, unused lately: it ends when they're removed, nothing to do
  survives  outlives them (deploy keys, legacy keys, service-account keys they created):
            clean it up, because removing the person won't

Matching is exact (case-insensitive) on an alias, never partial: a false alarm costs a
security tool its trust.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .spend import SCHEMA_VERSION, money

EFFECTS = [
    ("access", "Still has access: remove them"),
    ("breaks", "Will break when you remove them: move these to a service account first"),
    ("survives", "Will survive them: clean these up, removing the person won't"),
    ("stops", "Stops when you remove them: nothing to do"),
]
RECENT_DAYS = 7


def parse_people(values: list[str] | None, file: str | None = None) -> list[list[str]]:
    """Each --person value (or file line) is one person: aliases separated by commas."""
    lines = list(values or [])
    if file:
        lines += Path(file).read_text(encoding="utf-8-sig").splitlines()
    people = []
    for line in lines:
        line = line.split("#", 1)[0]
        aliases = [a.strip() for a in line.split(",") if a.strip()]
        if aliases:
            people.append(aliases)
    return people


def _is(aliases: list[str], *candidates: Any) -> bool:
    wanted = {a.casefold() for a in aliases}
    return any(isinstance(c, str) and c.strip().casefold() in wanted for c in candidates)


def _recent(day: str | None, now: float) -> bool:
    """day is YYYY-MM-DD (or 'never', 'none in 30d', ...)."""
    try:
        ts = datetime.strptime((day or "")[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return False
    return ts >= now - RECENT_DAYS * 86400


def _github(aliases: list[str], scan: dict, now: float) -> list[dict]:
    org = scan["org"]
    found = []
    for m in scan["members"]["items"]:
        if _is(aliases, m["login"]):
            article = "an" if m["role"] == "admin" else "a"
            found.append({"source": "github", "kind": "org member", "name": m["login"], "effect": "access",
                          "detail": f"still {article} {m['role']} of {org}"})
    for c in scan["outside_collaborators"]["items"]:
        if _is(aliases, c["login"]):
            found.append({"source": "github", "kind": "outside collaborator", "name": c["login"], "effect": "access",
                          "detail": f"still an outside collaborator on {org} repos"})
    for k in scan["deploy_keys"]["items"]:
        if _is(aliases, k["added_by"]):
            access = "can write" if k["write_access"] else "read-only"
            used = k["last_used"][:10] if k["last_used"][:2] == "20" else "never"
            found.append({"source": "github", "kind": "deploy key", "name": k["title"], "effect": "survives",
                          "detail": f"on {k['repo']}, {access}, last used {used}; deploy keys belong to no one"})
    for t in (scan.get("fine_grained_tokens") or {}).get("items", []):
        if _is(aliases, t["owner"]) and t["expires"] != "EXPIRED":
            found.append({"source": "github", "kind": "fine-grained token", "name": t["token_name"],
                          "effect": "breaks" if _recent(t["last_used"], now) else "stops",
                          "detail": f"acts as them; {t['permissions']} permissions on {t['repos']} repos, "
                                    f"expires {t['expires']}, last used {t['last_used']}"})
    return found


def _ai(aliases: list[str], scan: dict, now: float) -> list[dict]:
    provider = scan["provider"]
    found = []
    for k in scan["keys"]["items"]:
        if k.get("status", "active") != "active":
            continue
        key_type = k.get("key_type", "")
        # OpenAI user-owned keys act as their owner; Anthropic says who a key acts as in `acts_as`.
        acts_as = k.get("acts_as") if provider == "anthropic" else (k["owner"] if key_type == "personal" else None)
        acts_as_them = key_type == "personal" and _is(aliases, acts_as)
        made_by_them = _is(aliases, k["owner"])
        if not (acts_as_them or made_by_them):
            continue
        spend = "spend unknown" if k["spend_7d_usd"] is None else f"{money(k['spend_7d_usd'])} last 7 days"
        last = k["last_used"] if provider == "openai" else k["last_spend"]
        used = f"last used {last}" if provider == "openai" else f"last spend {last}"
        if acts_as_them:
            effect = "breaks" if (k["spend_7d_usd"] or 0) > 0 or _recent(last, now) else "stops"
            why = "acts as them"
        else:
            effect = "survives"
            why = f"{key_type} key they created" if key_type else "a key they created"
        found.append({"source": provider, "kind": f"{key_type} key".strip(), "name": k["name"],
                      "id": f"{provider}:{k['id']}", "effect": effect,
                      "detail": f"{why}; {spend}, {used}" + (f", expires {k['expires']}" if k.get("expires") else "")})
    return found


def build_report(people: list[list[str]], sources: dict[str, dict], now: float | None = None) -> dict[str, Any]:
    """sources: {"github": {...}, "openai": {...}, "anthropic": {...}}; each is
    {"scan": result or None, "error": str or None, "skipped": reason or None}."""
    now = time.time() if now is None else now
    report_people = []
    for aliases in people:
        findings: list[dict] = []
        for name, src in sources.items():
            scan = src.get("scan")
            if not scan:
                continue
            findings += _github(aliases, scan, now) if name == "github" else _ai(aliases, scan, now)
        report_people.append({"person": aliases[0], "aliases": aliases, "findings": findings})
    return {
        "schema_version": SCHEMA_VERSION,
        "report": "leavers",
        "people": report_people,
        "sources": {
            name: {"checked": bool(src.get("scan")), "error": src.get("error"), "skipped": src.get("skipped")}
            for name, src in sources.items()
        },
    }


LABELS = {"github": "GitHub", "openai": "OpenAI", "anthropic": "Anthropic"}


def to_text(report: dict[str, Any]) -> str:
    out = []
    for p in report["people"]:
        n = len(p["findings"])
        aka = f" ({', '.join(p['aliases'][1:])})" if len(p["aliases"]) > 1 else ""
        if not n:
            out += [f"{p['person']}{aka}: nothing found in the sources checked.", ""]
            continue
        out.append(f"{p['person']}{aka}: {n} finding{'' if n == 1 else 's'}.")
        for effect, heading in EFFECTS:
            group = [f for f in p["findings"] if f["effect"] == effect]
            if not group:
                continue
            out.append(f"  {heading}")
            for f in group:
                out.append(f"    {LABELS[f['source']]:<10} {f['kind']:<22} {f['name']:<16} {f['detail']}")
                if f.get("id", "").startswith("anthropic:") and effect == "survives":
                    out.append(f"    {'':<10} switch it off (reversible): keyring-scan disable {f['id']}")
        out.append("")
    for name, src in report["sources"].items():
        if src["error"]:
            out.append(f"! {LABELS[name]} could not be checked: {src['error']}")
        elif src["skipped"]:
            out.append(f"- {LABELS[name]} not checked: {src['skipped']}")
    checked = [LABELS[n] for n, s in report["sources"].items() if s["checked"]]
    out.append(f"Checked: {', '.join(checked) or 'nothing'}.")
    title = "keyring-scan: leaver report (what removing someone breaks, and what survives them)"
    return title + "\n\n" + "\n".join(out).rstrip() + "\n"
