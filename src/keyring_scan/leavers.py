"""Leaver report: everything a departed person still has live, across every connected source.

A person is a set of aliases (email, GitHub login, name). A finding only counts
when one of its owner fields equals an alias exactly (case-insensitive): no
substring or fuzzy matching, because a false alarm costs a security tool its trust.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .spend import SCHEMA_VERSION, money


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


def _github(aliases: list[str], scan: dict) -> list[dict]:
    org = scan["org"]
    found = []
    for m in scan["members"]["items"]:
        if _is(aliases, m["login"]):
            found.append({"source": "github", "kind": "org_member", "name": m["login"],
                          "detail": f"still {'an' if m['role'] == 'admin' else 'a'} {m['role']} of {org}"})
    for c in scan["outside_collaborators"]["items"]:
        if _is(aliases, c["login"]):
            found.append({"source": "github", "kind": "outside_collaborator", "name": c["login"],
                          "detail": f"still an outside collaborator on {org} repos"})
    for k in scan["deploy_keys"]["items"]:
        if _is(aliases, k["added_by"]):
            access = "can write" if k["write_access"] else "read-only"
            found.append({"source": "github", "kind": "deploy_key", "name": k["title"],
                          "detail": f"deploy key on {k['repo']}, {access}, last used {k['last_used'][:10] if k['last_used'][:2] == '20' else 'never'}"})
    for t in (scan.get("fine_grained_tokens") or {}).get("items", []):
        if _is(aliases, t["owner"]) and t["expires"] != "EXPIRED":
            found.append({"source": "github", "kind": "fine_grained_token", "name": t["token_name"],
                          "detail": f"{t['permissions']} permissions on {t['repos']} repos, expires {t['expires']}, last used {t['last_used']}"})
    return found


def _ai(aliases: list[str], scan: dict) -> list[dict]:
    provider = scan["provider"]
    found = []
    for k in scan["keys"]["items"]:
        if k.get("status", "active") != "active" or not _is(aliases, k["owner"]):
            continue
        if provider == "openai":
            used = f"last used {k['last_used']}"
            where = f"project {k['project']}"
        else:
            used = f"last spend {k['last_spend']}"
            where = f"workspace {k['workspace']}"
        spend = "spend unknown" if k["spend_7d_usd"] is None else f"{money(k['spend_7d_usd'])} last 7 days"
        found.append({"source": provider, "kind": "api_key", "name": k["name"], "id": f"{provider}:{k['id']}",
                      "detail": f"{where}, {spend}, {used}"})
    return found


def build_report(people: list[list[str]], sources: dict[str, dict]) -> dict[str, Any]:
    """sources: {"github": {...}, "openai": {...}, "anthropic": {...}}; each is
    {"scan": result or None, "error": str or None, "skipped": reason or None}."""
    report_people = []
    for aliases in people:
        findings: list[dict] = []
        for name, src in sources.items():
            scan = src.get("scan")
            if not scan:
                continue
            findings += _github(aliases, scan) if name == "github" else _ai(aliases, scan)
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
        out.append(f"{p['person']}{aka}: {n} thing{'' if n == 1 else 's'} still live." if n
                   else f"{p['person']}{aka}: nothing still live in the sources checked.")
        for f in p["findings"]:
            out.append(f"  {LABELS[f['source']]:<10} {f['kind'].replace('_', ' '):<21} {f['name']:<20} {f['detail']}")
            if f.get("id", "").startswith("anthropic:"):
                out.append(f"  {'':<10} switch it off (reversible): keyring-scan disable {f['id']}")
        out.append("")
    for name, src in report["sources"].items():
        if src["error"]:
            out.append(f"! {LABELS[name]} could not be checked: {src['error']}")
        elif src["skipped"]:
            out.append(f"- {LABELS[name]} not checked: {src['skipped']}")
    checked = [LABELS[n] for n, s in report["sources"].items() if s["checked"]]
    out.append(f"Checked: {', '.join(checked) or 'nothing'}.")
    return "keyring-scan: leaver report\n\n" + "\n".join(out).rstrip() + "\n"
